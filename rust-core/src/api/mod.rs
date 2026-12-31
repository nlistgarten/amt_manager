//! Public API surface exposed to Flutter via `flutter_rust_bridge`.

use flutter_rust_bridge::frb;

pub mod stop;

use crate::amt;
use crate::db;

pub use crate::db::secrets::CredentialEntry;
use crate::{discover, h264, ider, kvm};
use serde::{Deserialize, Serialize};

// ============================================================================
// Data Types
// ============================================================================

/// Information about a discovered AMT device
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub version: String,
    pub mode: String,   // "Out-of-band", "In-band"
    pub status: String, // "Locked", "Unlocked", "Not configured"
    pub mac_address: String,
    pub serial_number: String,
    pub manufacturer: String,
    pub model: String,
    pub firmware_version: String,
    pub cert_fingerprint: String,
    /// Whether credentials are already stored for this device
    pub has_credentials: bool,
}

/// KVM session information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvmSession {
    pub session_id: String,
    pub device_id: String,
    pub ws_url: String, // WebSocket URL for KVM stream
    /// Opaque JSON configuration for the KVM stream (e.g. mux type, codec).
    pub rtc_config: Option<String>,
}

/// IDER (media redirection) session
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IderSession {
    pub session_id: String,
    pub device_id: String,
    pub iso_path: String,
    pub status: String, // "Attached", "Detached", "Error"
}

/// Serial-over-LAN session
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerialSession {
    pub session_id: String,
    pub device_id: String,
    pub baud_rate: u32,
    pub status: String, // "Connected", "Disconnected"
}

// ============================================================================
// FFI Functions - Called from Flutter
// ============================================================================

/// Initialize the AMT core library
#[frb(sync)]
pub fn init_amf() -> Result<(), String> {
    static INITIALIZED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    std::panic::catch_unwind(|| {
        INITIALIZED.get_or_init(|| {
            // The only try_init error means the host already owns logging.
            // Leave its logger and level intact across reloads.
            let _ = env_logger::try_init();
        });
    })
    .map_err(|_| "Could not initialize AMT logging".to_owned())
}

/// Discover Intel AMT devices on the local network.
///
/// Uses RMCP presence ping (UDP 623) across `range` — `"10.0.0.0/24"`,
/// `"10.0.0.1-10.0.0.50"` or a single host — plus an SSDP sweep. Pass `None`
/// to scan the automatically-detected local subnet.
#[frb]
pub async fn discover_devices(
    timeout_secs: u64,
    range: Option<String>,
) -> Result<Vec<DeviceInfo>, String> {
    discover::discover_amd_devices(timeout_secs, range.as_deref())
        .await
        .map_err(|e| e.to_string())
}

/// Run the existing discovery operation with a caller-owned stop signal.
/// Dropping the operation releases its sockets without publishing partial results.
#[frb]
pub async fn discover_until_stopped(
    timeout_secs: u64,
    range: Option<String>,
    stop: &stop::DiscoveryStop,
) -> Result<Vec<DeviceInfo>, String> {
    stop.until_stopped(discover_devices(timeout_secs, range))
        .await
}

/// Test connection to an AMT device and retrieve detailed info
#[frb]
pub async fn test_connection(
    host: String,
    port: u16,
    username: String,
    password: String,
    use_tls: bool,
    certificate_pin: Option<String>,
) -> Result<DeviceInfo, String> {
    amt::test_device_connection(
        &host,
        port,
        &username,
        &password,
        use_tls,
        certificate_pin.as_deref(),
    )
    .await
    .map_err(|e| e.to_string())
}

/// Save credentials for a device (encrypted at rest)
#[frb]
pub async fn save_credentials(
    device_id: String,
    username: String,
    password: String,
    cert_pem: Option<String>,
) -> Result<String, String> {
    db::secrets::save_credential(&device_id, &username, &password, cert_pem.as_deref())
        .await
        .map_err(|e| e.to_string())
}

/// Retrieve stored credentials for a device
#[frb]
pub async fn get_credentials(device_id: String) -> Result<Option<CredentialEntry>, String> {
    db::secrets::get_credential(&device_id)
        .await
        .map_err(|e| e.to_string())
}

/// Delete stored credentials for a device
#[frb]
pub async fn delete_credentials(device_id: String) -> Result<(), String> {
    db::secrets::delete_credential(&device_id)
        .await
        .map_err(|e| e.to_string())
}

/// List saved account metadata. Password and certificate fields are always null.
#[frb]
pub async fn list_devices() -> Result<Vec<CredentialEntry>, String> {
    db::secrets::list_credentials()
        .await
        .map_err(|e| e.to_string())
}

/// Start a KVM (remote desktop) session for a device
#[frb]
pub async fn start_kvm_session(
    device_id: String,
    host: String,
    port: u16,
    username: String,
    password: String,
    use_tls: bool,
    certificate_pin: Option<String>,
) -> Result<KvmSession, String> {
    let mut client = crate::wsman::AmtWsmanClient::approved(
        &host,
        port,
        &username,
        &password,
        use_tls,
        certificate_pin.as_deref(),
    )
    .map_err(|e| e.to_string())?;
    kvm::start_session(&device_id, &mut client)
        .await
        .map_err(|e| e.to_string())
}

// ============================================================================
// H.264 video decoding (KVM)
// ============================================================================

/// Registry of open H.264 decode sessions keyed by id.
type H264Sessions =
    once_cell::sync::Lazy<std::sync::Mutex<std::collections::HashMap<u64, H264Session>>>;

static H264_SESSIONS: H264Sessions =
    once_cell::sync::Lazy::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

static H264_NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Internal state for one open H.264 decode session. Not exposed across
/// FFI directly; Dart callers use the `u64` session ids returned by
/// [`h264_open_session`] with the `h264_session_*` free functions.
struct H264Session {
    decoder: h264::H264Decoder,
}

impl H264Session {
    /// Decode one RUD video payload; returns true when a new picture is
    /// available to pull with [`h264_session_next_frame`].
    ///
    /// # Errors
    ///
    /// Returns a string description when openh264 rejects the data.
    /// Corrupt-slice errors are recoverable.
    fn feed(&mut self, data: &[u8]) -> Result<bool, String> {
        let before = self.decoder.latest_sequence();
        self.decoder.feed(data).map_err(|e| e.to_string())?;
        Ok(self.decoder.latest_sequence() != before)
    }

    /// Pull the most recently decoded picture, if any.
    fn next_frame(&self) -> Option<DecodedVideoFrame> {
        self.decoder.next_frame().ok().map(DecodedVideoFrame::from)
    }
}

/// A decoded KVM video picture ready for rendering.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedVideoFrame {
    /// Pixel width of the picture.
    pub width: u32,
    /// Pixel height of the picture.
    pub height: u32,
    /// Packed RGBA bytes, row-major (`width * height * 4` long).
    pub rgba: Vec<u8>,
    /// Monotonic sequence number within the decode session.
    pub sequence: u64,
    /// True when the picture came from an IDR (keyframe).
    pub keyframe: bool,
}

impl From<h264::DecodedFrame> for DecodedVideoFrame {
    fn from(f: h264::DecodedFrame) -> Self {
        Self {
            width: f.width,
            height: f.height,
            rgba: f.rgba,
            sequence: f.sequence,
            keyframe: f.keyframe,
        }
    }
}

/// Open an H.264 decode session and return its handle id.
///
/// Feed RUD video payloads with [`h264_session_feed`], pull pictures with
/// [`h264_session_next_frame`], and release with [`h264_session_close`].
///
/// # Errors
///
/// Returns a string description when the sessions table lock is poisoned.
#[frb(sync)]
pub fn h264_open_session() -> Result<u64, String> {
    let id = H264_NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let session = H264Session {
        decoder: h264::H264Decoder::new(),
    };
    H264_SESSIONS
        .lock()
        .map_err(|e| e.to_string())?
        .insert(id, session);
    Ok(id)
}

/// Feed one chunk of H.264 stream data (a RUD video payload) to a session.
///
/// Returns true when the latest picture changed during this feed. This
/// compares sequence numbers only. Fetch pixels with `h264_session_next_frame`.
///
/// # Errors
///
/// Returns a string description when the session id is unknown, openh264
/// rejected the data, or the session lock is poisoned.
#[frb(sync)]
pub fn h264_session_feed(session_id: u64, data: Vec<u8>) -> Result<bool, String> {
    let mut sessions = H264_SESSIONS.lock().map_err(|e| e.to_string())?;
    let session = sessions
        .get_mut(&session_id)
        .ok_or_else(|| format!("unknown H.264 session {session_id}"))?;
    session.feed(&data)
}

/// Copy the latest picture, including its RGBA buffer, without consuming it.
/// Call once after one or more feeds report a new picture.
///
/// # Errors
///
/// Returns a string description when the session id is unknown or the
/// session lock is poisoned.
#[frb(sync)]
pub fn h264_session_next_frame(session_id: u64) -> Result<Option<DecodedVideoFrame>, String> {
    let sessions = H264_SESSIONS.lock().map_err(|e| e.to_string())?;
    let session = sessions
        .get(&session_id)
        .ok_or_else(|| format!("unknown H.264 session {session_id}"))?;
    Ok(session.next_frame())
}

/// Close an H.264 decode session and free its resources.
///
/// # Errors
///
/// Returns a string description when the sessions table lock is poisoned.
#[frb(sync)]
pub fn h264_session_close(session_id: u64) -> Result<(), String> {
    let mut sessions = H264_SESSIONS.lock().map_err(|e| e.to_string())?;
    sessions.remove(&session_id);
    Ok(())
}

/// End a KVM session
#[frb]
pub async fn end_kvm_session(
    host: String,
    port: u16,
    username: String,
    password: String,
    use_tls: bool,
    certificate_pin: Option<String>,
    session_id: String,
) -> Result<(), String> {
    let mut client = crate::wsman::AmtWsmanClient::approved(
        &host,
        port,
        &username,
        &password,
        use_tls,
        certificate_pin.as_deref(),
    )
    .map_err(|e| e.to_string())?;
    kvm::end_session(&mut client, &session_id)
        .await
        .map_err(|e| e.to_string())
}

/// Start an IDER (media redirection) session
#[frb]
#[allow(clippy::too_many_arguments)]
pub async fn start_ider_session(
    device_id: String,
    host: String,
    port: u16,
    username: String,
    password: String,
    use_tls: bool,
    certificate_pin: Option<String>,
    iso_path: String,
) -> Result<IderSession, String> {
    let mut client = crate::wsman::AmtWsmanClient::approved(
        &host,
        port,
        &username,
        &password,
        use_tls,
        certificate_pin.as_deref(),
    )
    .map_err(|e| e.to_string())?;
    ider::attach_iso(&device_id, &mut client, &iso_path)
        .await
        .map_err(|e| e.to_string())
}

/// Detach IDER media
#[frb]
pub async fn end_ider_session(
    host: String,
    port: u16,
    username: String,
    password: String,
    use_tls: bool,
    certificate_pin: Option<String>,
    session_id: String,
) -> Result<(), String> {
    let mut client = crate::wsman::AmtWsmanClient::approved(
        &host,
        port,
        &username,
        &password,
        use_tls,
        certificate_pin.as_deref(),
    )
    .map_err(|e| e.to_string())?;
    ider::detach_with_client(&mut client, &session_id)
        .await
        .map_err(|e| e.to_string())
}

/// Start a Serial-over-LAN session
#[frb]
#[allow(clippy::too_many_arguments)]
pub async fn start_serial_session(
    device_id: String,
    host: String,
    port: u16,
    username: String,
    password: String,
    use_tls: bool,
    certificate_pin: Option<String>,
    baud_rate: u32,
) -> Result<SerialSession, String> {
    let mut client = crate::wsman::AmtWsmanClient::approved(
        &host,
        port,
        &username,
        &password,
        use_tls,
        certificate_pin.as_deref(),
    )
    .map_err(|e| e.to_string())?;
    amt::start_serial(&device_id, &mut client, baud_rate)
        .await
        .map_err(|e| e.to_string())
}

/// End a Serial-over-LAN session
#[frb]
pub async fn end_serial_session(
    host: String,
    port: u16,
    username: String,
    password: String,
    use_tls: bool,
    certificate_pin: Option<String>,
    session_id: String,
) -> Result<(), String> {
    let mut client = crate::wsman::AmtWsmanClient::approved(
        &host,
        port,
        &username,
        &password,
        use_tls,
        certificate_pin.as_deref(),
    )
    .map_err(|e| e.to_string())?;
    amt::end_serial(&mut client, &session_id)
        .await
        .map_err(|e| e.to_string())
}

// ============================================================================
// SOL live streaming (desktop mode; direct CIRA connection to the device)
// ============================================================================

/// Open a live Serial-over-LAN stream against the device's CIRA redirection
/// port and return a session handle.
///
/// Pull incoming serial bytes with [`sol_read`], send keystrokes with
/// [`sol_write`], poll [`sol_is_closed`] for disconnects, and release with
/// [`sol_close`]. `use_tls` selects the TLS redirection port (16995); when
/// `cert_fingerprint` is provided (lowercase hex SHA-256), the TLS handshake
/// enforces an exact leaf-certificate match. The direct open has a 15-second
/// deadline; a timeout closes the socket and can be retried.
///
/// # Errors
///
/// Returns a string description when the redirection connection, TLS
/// handshake or CIRA handshake fails or times out.
#[frb]
pub async fn sol_open_session(
    host: String,
    username: String,
    password: String,
    use_tls: bool,
    cert_fingerprint: Option<String>,
) -> Result<u64, String> {
    crate::sol::open_session(&host, 0, &username, &password, use_tls, cert_fingerprint)
        .await
        .map_err(|e| e.to_string())
}

/// Drain all serial bytes received on a SOL session since the last call.
///
/// # Errors
///
/// Returns a string description when the session id is unknown or the
/// session registry lock is poisoned.
#[frb(sync)]
pub fn sol_read(session_id: u64) -> Result<Vec<u8>, String> {
    crate::sol::read(session_id)
}

/// Send one keystroke payload to the device over a SOL session.
///
/// # Errors
///
/// Returns a string description when the session id is unknown, the session
/// is closed, or the session registry lock is poisoned.
#[frb(sync)]
pub fn sol_write(session_id: u64, data: Vec<u8>) -> Result<(), String> {
    crate::sol::write(session_id, data)
}

/// Whether a SOL session's background pump observed a disconnect.
///
/// # Errors
///
/// Returns a string description when the session id is unknown or the
/// session registry lock is poisoned.
#[frb(sync)]
pub fn sol_is_closed(session_id: u64) -> Result<bool, String> {
    crate::sol::is_closed(session_id)
}

/// Close a SOL session and free its resources.
///
/// # Errors
///
/// Returns a string description when the session registry lock is poisoned.
#[frb(sync)]
pub fn sol_close(session_id: u64) -> Result<(), String> {
    crate::sol::close(session_id)
}

// ============================================================================
// KVM live streaming (desktop mode; direct CIRA connection to the device)
// ============================================================================

/// A decoded KVM desktop snapshot ready for rendering.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfbVideoFrame {
    /// Pixel width of the desktop.
    pub width: u32,
    /// Pixel height of the desktop.
    pub height: u32,
    /// Packed RGBA bytes, row-major (`width * height * 4` long).
    pub rgba: Vec<u8>,
    /// Monotonic sequence number within the session.
    pub sequence: u64,
}

impl From<crate::rfb::RfbFrame> for RfbVideoFrame {
    fn from(f: crate::rfb::RfbFrame) -> Self {
        Self {
            width: f.width,
            height: f.height,
            rgba: f.rgba,
            sequence: f.sequence,
        }
    }
}

/// Open a live KVM stream against the device's CIRA redirection port and
/// return a session handle.
///
/// The Rust core runs the full RFB conversation (version exchange, security
/// selection, encoding negotiation, tile decoding) in the background. Pull
/// decoded desktop snapshots with [`kvm_read`], send input events with
/// [`kvm_write`], poll [`kvm_is_closed`] for disconnects, and release with
/// [`kvm_close`]. `use_tls` selects the TLS redirection port (16995); when
/// `cert_fingerprint` is provided (lowercase hex SHA-256), the TLS handshake
/// enforces an exact leaf-certificate match. The direct open has a 15-second
/// deadline; a timeout closes the socket and can be retried.
///
/// # Errors
///
/// Returns a string description when the redirection connection, TLS
/// handshake or CIRA handshake fails or times out.
#[frb]
pub async fn kvm_open_session(
    host: String,
    username: String,
    password: String,
    use_tls: bool,
    cert_fingerprint: Option<String>,
) -> Result<u64, String> {
    crate::kvm_stream::open_session(&host, &username, &password, use_tls, cert_fingerprint)
        .await
        .map_err(|e| e.to_string())
}

/// Drain all decoded desktop frames received on a KVM session since the
/// last call.
///
/// # Errors
///
/// Returns a string description when the session id is unknown or the
/// session registry lock is poisoned.
#[frb(sync)]
pub fn kvm_read(session_id: u64) -> Result<Vec<RfbVideoFrame>, String> {
    crate::kvm_stream::read(session_id)
        .map(|frames| frames.into_iter().map(RfbVideoFrame::from).collect())
        .map_err(|e| e.to_string())
}

/// Send one input-event payload (RFB-encoded keyboard/mouse message) to the
/// device over a KVM session.
///
/// # Errors
///
/// Returns a string description when the session id is unknown, the session
/// is closed, or the session registry lock is poisoned.
#[frb(sync)]
pub fn kvm_write(session_id: u64, data: Vec<u8>) -> Result<(), String> {
    crate::kvm_stream::write(session_id, data)
}

/// Whether a KVM session's background pump observed a disconnect.
///
/// # Errors
///
/// Returns a string description when the session id is unknown or the
/// session registry lock is poisoned.
#[frb(sync)]
pub fn kvm_is_closed(session_id: u64) -> Result<bool, String> {
    crate::kvm_stream::is_closed(session_id)
}

/// Close a KVM session and free its resources.
///
/// # Errors
///
/// Returns a string description when the session registry lock is poisoned.
#[frb(sync)]
pub fn kvm_close(session_id: u64) -> Result<(), String> {
    crate::kvm_stream::close(session_id)
}

// ============================================================================
// Generic WS-MAN operations (desktop mode; mobile goes through the relay)
// ============================================================================

/// Send a raw WS-MAN SOAP action to a device and return the response XML.
///
/// `action` is the WS-Man operation (`Enumerate`, `Get`, `Pull`, ...);
/// `resource_uri` targets the management resource; `body_xml` is an optional
/// raw XML fragment placed inside the action element; `selectors` carries
/// optional WS-Man selector pairs as `[name, value]` lists.
#[frb]
// The FFI surface mirrors the WS-MAN parameter list one-to-one; grouping the
// arguments would only obscure the generated Dart API.
#[allow(clippy::too_many_arguments)]
pub async fn wsman_request(
    host: String,
    port: u16,
    username: String,
    password: String,
    use_tls: bool,
    certificate_pin: Option<String>,
    action: String,
    resource_uri: String,
    body_xml: Option<String>,
    selectors: Option<Vec<ListString>>,
) -> Result<WsmanResponse, String> {
    let mut client = crate::wsman::AmtWsmanClient::approved(
        &host,
        port,
        &username,
        &password,
        use_tls,
        certificate_pin.as_deref(),
    )
    .map_err(|e| e.to_string())?;
    let mut soap = crate::wsman::SoapRequest::new(action.clone(), resource_uri).with_timeout(30);
    if let Some(body) = body_xml.filter(|b| !b.is_empty()) {
        soap = soap.with_body(body);
    }
    if let Some(sels) = selectors {
        for pair in sels {
            if pair.len() == 2 {
                soap = soap.with_selector(&pair[0], &pair[1]);
            }
        }
    }
    let response = client.request(&soap).await.map_err(|e| e.to_string())?;
    Ok(WsmanResponse {
        xml: response.xml,
        fault: response.fault,
        status: i32::from(response.status),
    })
}

/// A selector pair (`[name, value]`) for [`wsman_request`].
pub type ListString = Vec<String>;

/// Response of a [`wsman_request`] call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsmanResponse {
    /// Raw XML body of the WS-MAN response.
    pub xml: String,
    /// SOAP fault string, when the device returned a fault.
    pub fault: Option<String>,
    /// HTTP status code of the response.
    pub status: i32,
}

/// Execute a journaled power operation and return the same JSON as the relay.
///
/// # Errors
/// Returns an error if a durable claim or result cannot be recorded.
#[frb]
#[allow(clippy::too_many_arguments)]
pub async fn power_command(
    host: String,
    port: u16,
    username: String,
    password: String,
    use_tls: bool,
    certificate_pin: Option<String>,
    request_id: String,
    command: String,
    retry_of: Option<String>,
) -> Result<String, String> {
    use crate::power::{self, Caller, Request};
    use crate::wsman::{AmtWsmanClient, CertPolicy};
    let path = crate::db::secrets::default_db_path();
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let request = Request {
        request_id,
        command,
        retry_of,
    };
    let pin = crate::sol::pin_bytes(certificate_pin.as_deref()).map(hex::encode);
    let reply = if use_tls && pin.is_err() {
        power::reject(
            dir,
            Caller::Local,
            &format!("https://{host}:{port}"),
            request,
        )
        .await?
    } else {
        let policy = if use_tls {
            CertPolicy::PinOnly(pin.map_err(|error| error.to_string())?)
        } else {
            CertPolicy::SystemTrust
        };
        let mut client =
            AmtWsmanClient::with_cert_policy(&host, port, &username, &password, use_tls, policy)
                .map_err(|e| e.to_string())?;
        power::execute(dir, Caller::Local, &mut client, request).await?
    };
    serde_json::to_string(&reply).map_err(|_| "Power result unavailable".into())
}
