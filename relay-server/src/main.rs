//! amt_manager Relay Server
//!
//! Bridges mobile clients to Intel AMT devices on the local network.
//! Handles:
//! - Device discovery (RMCP presence ping + SSDP via `amt_manager-core`)
//! - WSMAN proxy with Digest authentication using stored credentials
//! - KVM/SOL WebSocket relay for video and serial streams
//! - Credential storage (encrypted at rest with AES-256-GCM)

mod identity;
mod limits;
mod sessions;
use amt_manager_core::cira::{self, Protocol, ServerMessage};
use amt_manager_core::kvm_stream::{KvmRfbConnection, KvmRfbFeed};
use amt_manager_core::power::{self, Caller};
use amt_manager_core::rfb::RfbFrame;
use amt_manager_core::wsman::{self, AmtWsmanClient, SoapRequest};
use axum::{
    extract::{
        ws::{Message, WebSocket},
        Query, State, WebSocketUpgrade,
    },
    http::{HeaderMap, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use sessions::Sessions;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use uuid::Uuid;

/// Type-erased read/write half of a redirection connection. `tokio::io`'s
/// own traits are used so the blanket `AsyncReadExt`/`AsyncWriteExt` impls
/// (and `tokio::io::split`) apply directly.
type BoxedIo = Pin<Box<dyn AsyncIo + Send>>;

/// Combined async I/O trait object helper (two non-auto traits require an
/// intermediate trait alias).
trait AsyncIo: tokio::io::AsyncRead + tokio::io::AsyncWrite {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> AsyncIo for T {}

// ============================================================================
// Types
// ============================================================================

/// Optional scan range supplied by a discovery request.
#[derive(Debug, Default, Deserialize)]
struct DiscoveryRequest {
    range: Option<String>,
}

/// AMT device info (from discovery).
/// Field names match the Flutter client's `AmtDevice.fromJson` contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeviceInfo {
    id: String,
    name: String,
    #[serde(rename = "ipAddress")]
    ip_address: String,
    #[serde(rename = "httpPort")]
    http_port: u16,
    #[serde(rename = "httpsPort")]
    https_port: u16,
    #[serde(rename = "useTls", default = "default_use_tls")]
    use_tls: bool,
    #[serde(rename = "amtVersion")]
    amt_version: String,
    manufacturer: String,
    model: String,
    #[serde(rename = "serialNumber")]
    serial_number: String,
    uuid: String,
    #[serde(rename = "isOnline")]
    is_online: bool,
    #[serde(rename = "managementMode", alias = "management_mode")]
    management_mode: String,
    tags: Vec<String>,
    /// Milliseconds since epoch, as expected by the client.
    #[serde(rename = "lastSeen")]
    last_seen: i64,
    /// SHA-256 fingerprint of the device's TLS certificate (lowercase hex,
    /// no colons). Empty when unknown. Used to enforce certificate pinning
    /// on relayed connections; `default` keeps old persisted state loadable.
    #[serde(rename = "certFingerprint", default)]
    cert_fingerprint: String,
}

impl DeviceInfo {
    fn new(host: &str, http_port: u16) -> Self {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        Self {
            id: Uuid::new_v4().to_string(),
            name: host.to_string(),
            ip_address: host.to_string(),
            http_port,
            https_port: if http_port == 16992 {
                16993
            } else {
                http_port.saturating_add(1)
            },
            use_tls: http_port == 16993,
            amt_version: "Unknown".to_string(),
            manufacturer: "Intel".to_string(),
            model: "AMT Device".to_string(),
            serial_number: String::new(),
            uuid: String::new(),
            is_online: true,
            management_mode: "out-of-band".to_string(),
            tags: Vec::new(),
            last_seen: now_ms,
            cert_fingerprint: String::new(),
        }
    }

    /// Build a client-facing record from a core [`amt_manager_core::DeviceInfo`].
    fn from_core(core_device: &amt_manager_core::DeviceInfo) -> Self {
        let mut device = Self::new(&core_device.host, core_device.port);
        device.use_tls = core_device.port == 16993;
        if device.use_tls {
            device.https_port = core_device.port;
            device.http_port = 16992;
        }
        device.id = core_device.id.clone();
        device.amt_version = core_device.version.clone();
        device.manufacturer = core_device.manufacturer.clone();
        device.model = core_device.model.clone();
        device.serial_number = core_device.serial_number.clone();
        device.uuid = if core_device.mac_address.is_empty() {
            String::new()
        } else {
            core_device.mac_address.clone()
        };
        device.management_mode = core_device.mode.to_ascii_lowercase();
        device.tags = vec![core_device.status.clone()];
        device.cert_fingerprint = core_device.cert_fingerprint.clone();
        device
    }
}

/// KVM/SOL session state.
///
/// The device-side CIRA redirection connection is opened lazily when the
/// client attaches its WebSocket (`/ws/kvm` or `/ws/serial`), because the
/// handshake must happen on the same TCP connection that carries the stream.
#[derive(Debug, Clone)]
struct KvmSessionState {
    device_host: String,
    username: String,
    password: String,
    /// Which redirection mux this session opens (`Kvm` or `Sol`).
    protocol: Protocol,
    /// Pinned leaf-certificate fingerprint (normalized lowercase hex) for the
    /// TLS redirection port 16995. When set, the bridge connects over TLS and
    /// hard-fails unless the device certificate matches.
    cert_pin: Option<String>,
}

/// Normalize a certificate fingerprint for comparison: strip colons/spaces
/// and lowercase. The core emits bare lowercase hex; UI-formatted pins may be
/// uppercase with colons.
fn normalize_fingerprint(fp: &str) -> String {
    fp.chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Relay server state (shared across handlers via axum State)
#[derive(Clone)]
struct RelayState {
    devices: Arc<Mutex<Vec<DeviceInfo>>>,
    sessions: Sessions,
    snapshot: Arc<Mutex<()>>,
    #[cfg(test)]
    discovery: Vec<DeviceInfo>,
    #[cfg(test)]
    flush_pause: Arc<std::sync::Mutex<Option<Arc<FlushPause>>>>,
    pending_ttl: Duration,
    active_ttl: Duration,
    redirect_port: u16,
    credentials: Arc<Mutex<HashMap<String, CredentialEntry>>>,
    /// AES-256-GCM key for credential encryption, loaded at startup.
    crypto_key: Arc<[u8; 32]>,
    /// Shared secret required on HTTP requests via `X-Relay-Token`.
    /// WebSocket upgrades require a short-lived, one-use ticket issued by the
    /// corresponding start endpoint. `None` fails closed.
    auth_token: Option<Arc<str>>,
    /// SHA-256 fingerprint of the TLS certificate, exposed via `/health` so
    /// clients can verify trust-on-first-use pins out-of-band.
    tls_fingerprint: Arc<str>,
    /// Directory used to persist devices and encrypted credentials across
    /// restarts. `None` keeps everything in memory only.
    data_dir: Option<std::path::PathBuf>,
}

/// Constant-time string comparison over SHA-256 digests so neither length
/// nor prefix mismatches leak via timing.
pub(crate) fn constant_time_eq(a: &str, b: &str) -> bool {
    use sha2::Digest;
    let da = sha2::Sha256::digest(a.as_bytes());
    let db = sha2::Sha256::digest(b.as_bytes());
    let mut diff = 0u8;
    for (x, y) in da.iter().zip(db.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ValidatedHost {
    Ip(std::net::IpAddr),
    Hostname(String),
}

impl ValidatedHost {
    /// Canonical string stored in device records and credential keys (IPv6 unbracketed).
    fn canonical(&self) -> String {
        match self {
            Self::Ip(ip) => ip.to_string(),
            Self::Hostname(name) => name.clone(),
        }
    }

    /// Host portion for URL authorities and socket address strings (IPv6 bracketed).
    fn url_host(&self) -> String {
        match self {
            Self::Ip(std::net::IpAddr::V6(v6)) => format!("[{v6}]"),
            Self::Ip(std::net::IpAddr::V4(v4)) => v4.to_string(),
            Self::Hostname(name) => name.clone(),
        }
    }

    /// TLS server name using `ServerName::IpAddress` for IP literals.
    fn server_name(&self) -> anyhow::Result<rustls::pki_types::ServerName<'static>> {
        match self {
            Self::Ip(ip) => Ok(rustls::pki_types::ServerName::IpAddress((*ip).into())),
            Self::Hostname(name) => rustls::pki_types::ServerName::try_from(name.clone())
                .map_err(|_| anyhow::anyhow!("invalid server name {name}")),
        }
    }
}

/// Accept only a bare `std::net::IpAddr` or an RFC 1123 ASCII hostname.
fn validate_host(raw: &str) -> Result<ValidatedHost, &'static str> {
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return Err("Invalid host");
    }
    if let Ok(ip) = raw.parse::<std::net::IpAddr>() {
        return Ok(ValidatedHost::Ip(ip));
    }
    if raw.contains(':') || raw.len() > 253 {
        return Err("Invalid host");
    }
    for label in raw.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 63
            || bytes[0] == b'-'
            || bytes[bytes.len() - 1] == b'-'
            || !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err("Invalid host");
        }
    }
    let final_label = raw.rsplit('.').next().unwrap_or(raw);
    if final_label.bytes().all(|b| b.is_ascii_digit())
        || final_label.starts_with("0x")
        || final_label.starts_with("0X")
    {
        return Err("Invalid host");
    }
    Ok(ValidatedHost::Hostname(raw.to_ascii_lowercase()))
}

fn resolve_endpoint_port(port: u16, use_tls: Option<bool>) -> (bool, u16) {
    let use_tls = use_tls.unwrap_or(port == 16993);
    let resolved_port = if port == 0 {
        if use_tls {
            16993
        } else {
            16992
        }
    } else {
        port
    };
    (use_tls, resolved_port)
}

fn build_device_record(
    core_device: &amt_manager_core::DeviceInfo,
    canonical_host: &str,
    use_tls: bool,
) -> DeviceInfo {
    let mut device = DeviceInfo::from_core(core_device);
    device.ip_address = canonical_host.to_string();
    device.name = canonical_host.to_string();
    device.use_tls = use_tls;
    if use_tls {
        device.https_port = core_device.port;
        device.http_port = 16992;
    } else {
        device.http_port = core_device.port;
    }
    device.id = Uuid::new_v4().to_string();
    device
}

fn find_registered_device_index(
    devices: &[DeviceInfo],
    canonical_host: &str,
    use_tls: bool,
    resolved_port: u16,
) -> Option<usize> {
    devices
        .iter()
        .position(|d| same_endpoint(d, canonical_host, resolved_port, use_tls))
}

impl RelayState {
    fn is_authenticated(&self, headers: &HeaderMap) -> bool {
        self.auth_token.as_deref().is_some_and(|token| {
            !token.is_empty()
                && headers
                    .get("x-relay-token")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|provided| constant_time_eq(token, provided))
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CredentialEntry {
    device_id: String,
    username: String,
    /// AES-256-GCM sealed password: base64(nonce || ciphertext || tag).
    password_encrypted: String,
}

/// Request types for API endpoints
#[derive(Deserialize)]
struct AddDeviceRequest {
    host: String,
    port: u16,
    username: String,
    password: String,
    #[serde(default, rename = "useTls", alias = "use_tls")]
    use_tls: Option<bool>,
    #[serde(default, rename = "certificatePin")]
    certificate_pin: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateRequest {
    host: String,
    port: u16,
}

fn default_use_tls() -> bool {
    true
}

/// KVM start request from the Flutter client (`deviceId` only)
#[derive(Deserialize)]
struct KvmStartRequest {
    #[serde(rename = "deviceId")]
    device_id: String,
}

/// KVM stop request from the Flutter client
#[derive(Deserialize)]
struct KvmStopRequest {
    #[serde(rename = "sessionId")]
    session_id: String,
}

/// IDER start request from the Flutter client
#[derive(Deserialize)]
struct IderStartRequest {
    #[serde(rename = "deviceId")]
    device_id: String,
    #[serde(rename = "isoPath")]
    iso_path: String,
}

/// IDER stop request from the Flutter client
#[derive(Deserialize)]
struct IderStopRequest {
    #[serde(rename = "sessionId")]
    session_id: String,
}

/// WSMAN proxy request from the Flutter client
#[derive(Deserialize)]
struct WsmanProxyRequest {
    #[serde(rename = "deviceId")]
    device_id: String,
    action: String,
    body: String,
}

// ============================================================================
// Credential Encryption (AES-256-GCM)
// ============================================================================

mod crypto {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };
    use base64::Engine as _;

    /// Seal `plaintext` with a 32-byte key. Output: base64(nonce || ct || tag).
    pub fn encrypt(key: &[u8; 32], plaintext: &str) -> anyhow::Result<String> {
        let cipher = Aes256Gcm::new_from_slice(key)?;
        let mut nonce_bytes = [0u8; 12];
        getrandom_bytes(&mut nonce_bytes)?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|_| anyhow::anyhow!("encryption failed"))?;

        let mut out = Vec::with_capacity(12 + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(base64::engine::general_purpose::STANDARD.encode(out))
    }

    /// Open a value produced by [`encrypt`].
    pub fn decrypt(key: &[u8; 32], sealed: &str) -> anyhow::Result<String> {
        let raw = base64::engine::general_purpose::STANDARD.decode(sealed)?;
        if raw.len() <= 12 {
            anyhow::bail!("sealed blob too short");
        }
        let (nonce_bytes, ciphertext) = raw.split_at(12);
        let cipher = Aes256Gcm::new_from_slice(key)?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
            .map_err(|_| anyhow::anyhow!("decryption failed — wrong key or corrupted data"))?;
        String::from_utf8(plaintext).map_err(Into::into)
    }

    fn getrandom_bytes(buf: &mut [u8]) -> anyhow::Result<()> {
        use rand::Rng;
        rand::rng().fill_bytes(buf);
        Ok(())
    }
}

/// Load or create the relay's credential-encryption key.
///
/// Priority:
/// 1. `RELAY_CRYPTO_KEY` (64 hex chars).
/// 2. A key file inside the data directory (`relay.key`, mode 0600), created
///    on first run so credentials survive restarts.
/// 3. An ephemeral random key (credentials do not survive restarts).
fn load_crypto_key(data_dir: Option<&std::path::Path>) -> anyhow::Result<[u8; 32]> {
    if let Ok(key) = std::env::var("RELAY_CRYPTO_KEY") {
        return identity::decode_key(&key);
    }
    match data_dir {
        Some(dir) => identity::credential_key(dir, &identity::sync_directory),
        None => Ok(rand::random()),
    }
}

/// Resolve the data directory used for persistence.
/// Override with `RELAY_DATA_DIR`; defaults to the platform app-data dir.
fn resolve_data_dir() -> Option<std::path::PathBuf> {
    if let Ok(dir) = std::env::var("RELAY_DATA_DIR") {
        if !dir.is_empty() {
            return Some(std::path::PathBuf::from(dir));
        }
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var("HOME").ok().map(|home| {
            std::path::PathBuf::from(home).join("Library/Application Support/amt_manager-relay")
        })
    }
    #[cfg(target_os = "windows")]
    {
        return std::env::var("APPDATA")
            .ok()
            .map(|appdata| std::path::PathBuf::from(appdata).join("amt_manager-relay"));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::var("HOME")
            .ok()
            .map(|home| std::path::PathBuf::from(home).join(".local/share/amt_manager-relay"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", unix)))]
    {
        None
    }
}

/// TLS identity for the relay listener.
struct TlsIdentity {
    /// PEM-encoded certificate chain (leaf first).
    cert_pem: String,
    /// PEM-encoded private key matching `cert_pem`.
    key_pem: String,
    /// SHA-256 fingerprint of the leaf certificate, hex with colons
    /// (e.g. `9E:3A:...`). Shown to clients during trust-on-first-use.
    fingerprint: String,
}

/// Load or create the relay's TLS certificate. The relay always serves HTTPS/WSS.
///
/// Priority:
/// 1. `RELAY_TLS_CERT` + `RELAY_TLS_KEY` — paths to a PEM certificate and key
///    (the supported production path; use a CA-issued cert here).
/// 2. A persistent self-signed certificate in the data directory
///    (`relay-cert.pem` / `relay-key.pem`, key mode 0600), generated on first
///    run so the fingerprint stays stable across restarts. Clients pin it via
///    trust-on-first-use.
fn load_tls_identity(data_dir: Option<&std::path::Path>) -> anyhow::Result<TlsIdentity> {
    // 1. Operator-provided certificate.
    let cert_env = std::env::var("RELAY_TLS_CERT")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let key_env = std::env::var("RELAY_TLS_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    if cert_env.is_some() || key_env.is_some() {
        let cert_path = cert_env.ok_or_else(|| {
            anyhow::anyhow!("RELAY_TLS_CERT is set but RELAY_TLS_KEY is not (or vice versa)")
        })?;
        let key_path = key_env.ok_or_else(|| {
            anyhow::anyhow!("RELAY_TLS_KEY is set but RELAY_TLS_CERT is not (or vice versa)")
        })?;
        let cert_pem = std::fs::read_to_string(&cert_path)
            .map_err(|e| anyhow::anyhow!("cannot read RELAY_TLS_CERT {cert_path}: {e}"))?;
        let key_pem = std::fs::read_to_string(&key_path)
            .map_err(|e| anyhow::anyhow!("cannot read RELAY_TLS_KEY {key_path}: {e}"))?;
        let fingerprint = pem_fingerprint(&cert_pem)?;
        tracing::info!(
            "Using operator-provided TLS certificate from {} (SHA-256 {fingerprint})",
            cert_path
        );
        return Ok(TlsIdentity {
            cert_pem,
            key_pem,
            fingerprint,
        });
    }

    // 2. Persistent self-signed certificate in the data directory.
    if let Some(dir) = data_dir {
        return identity::local_tls(dir, &identity::sync_directory);
    }

    // 3. No data directory: generate an ephemeral certificate.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let fingerprint = pem_fingerprint(&cert_pem)?;
    tracing::warn!(
        "No data directory available; using EPHEMERAL self-signed TLS certificate \
         (SHA-256 {fingerprint}) — clients must re-pin after every restart"
    );
    Ok(TlsIdentity {
        cert_pem,
        key_pem,
        fingerprint,
    })
}

fn server_config(tls: &TlsIdentity) -> anyhow::Result<rustls::ServerConfig> {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let cert_chain =
        CertificateDer::pem_slice_iter(tls.cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    anyhow::ensure!(!cert_chain.is_empty(), "empty relay certificate chain");
    let private_key = PrivateKeyDer::from_pem_slice(tls.key_pem.as_bytes())?;
    Ok(rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(cert_chain, private_key)?)
}

/// SHA-256 fingerprint of the first PEM certificate, formatted as colon-separated
/// uppercase hex pairs (matches what most TLS inspection tools display).
fn pem_fingerprint(cert_pem: &str) -> anyhow::Result<String> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let cert = CertificateDer::from_pem_slice(cert_pem.as_bytes())?;
    use sha2::Digest;
    let digest = sha2::Sha256::digest(&cert);
    let parts: Vec<String> = digest.iter().map(|b| format!("{b:02X}")).collect();
    Ok(parts.join(":"))
}

// ============================================================================
// Persistence
// ============================================================================

/// Persisted snapshot of devices and encrypted credentials.
#[derive(Serialize, Deserialize, Default)]
struct PersistedState {
    devices: Vec<DeviceInfo>,
    credentials: HashMap<String, CredentialEntry>,
}

// Serde diagnostics can quote untrusted field values in startup logs.
fn parse_snapshot(bytes: &[u8]) -> anyhow::Result<PersistedState> {
    serde_json::from_slice(bytes).map_err(|_| {
        anyhow::anyhow!("Unreadable relay snapshot. Restore the matching snapshot and key.")
    })
}

fn state_file_path(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("relay-state.json")
}

/// Load persisted devices/credentials into shared state at startup.
async fn load_persisted_state(state: &RelayState) -> anyhow::Result<()> {
    let Some(dir) = &state.data_dir else {
        return Ok(());
    };
    let contents = match std::fs::read(state_file_path(dir)) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let snapshot: PersistedState = parse_snapshot(&contents)?;
    for entry in snapshot.credentials.values() {
        crypto::decrypt(&state.crypto_key, &entry.password_encrypted).map_err(|_| {
            anyhow::anyhow!(
                "Could not unlock relay credentials. Restore the matching key and snapshot."
            )
        })?;
    }
    *state.devices.lock().await = snapshot.devices;
    *state.credentials.lock().await = snapshot.credentials;
    Ok(())
}

// Serialize writers before taking a snapshot so an older write cannot win.
// Never truncate the last known good file in place.
#[cfg(test)]
struct FlushPause {
    entered: tokio::sync::Notify,
    release: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
}

async fn flush_state(state: &RelayState) -> anyhow::Result<()> {
    let Some(dir) = &state.data_dir else {
        return Ok(());
    };
    let writer = state.snapshot.clone().lock_owned().await;
    let devices = state.devices.lock().await;
    let snapshot = PersistedState {
        devices: devices.clone(),
        credentials: state.credentials.lock().await.clone(),
    };
    drop(devices);
    let dir = dir.clone();
    #[cfg(test)]
    let flush_pause = state.flush_pause.clone();
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let _writer = writer;
        #[cfg(test)]
        if let Some(pause) = flush_pause.lock().unwrap().take() {
            pause.entered.notify_one();
            let (lock, cvar) = &*pause.release;
            let mut ready = lock.lock().unwrap();
            while !*ready {
                ready = cvar.wait(ready).unwrap();
            }
        }
        std::fs::create_dir_all(&dir)?;
        let mut file = tempfile::NamedTempFile::new_in(&dir)?;
        serde_json::to_writer_pretty(&mut file, &snapshot)?;
        file.as_file().sync_all()?;
        file.persist(state_file_path(&dir))?;
        identity::sync_directory(&dir)?;
        Ok(())
    })
    .await?
}

async fn save_persisted_state(state: &RelayState) -> Result<(), Response> {
    flush_state(state).await.map_err(|err| {
        tracing::error!("State flush failed: {err}");
        (StatusCode::INTERNAL_SERVER_ERROR,Json(serde_json::json!({"status":"error","message":"Changes are in memory only. Check relay storage."}))).into_response()
    })
}

// ============================================================================
// Main Entry Point
// ============================================================================

fn relay_address(bind: Option<&str>, port: Option<&str>) -> anyhow::Result<std::net::SocketAddr> {
    Ok(std::net::SocketAddr::new(
        bind.unwrap_or("127.0.0.1").parse()?,
        port.unwrap_or("3001").parse()?,
    ))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Initialize logging
    tracing_subscriber::fmt().with_target(false).init();

    let addr = relay_address(
        std::env::var("RELAY_BIND").ok().as_deref(),
        std::env::var("RELAY_PORT").ok().as_deref(),
    )?;
    let background = match std::env::var("RELAY_BACKGROUND_DISCOVERY").as_deref() {
        Ok("on") => true,
        Ok("off") | Err(std::env::VarError::NotPresent) => false,
        _ => anyhow::bail!("RELAY_BACKGROUND_DISCOVERY must be on or off"),
    };
    let data_dir = resolve_data_dir();
    let tls = load_tls_identity(data_dir.as_deref())?;
    let auth_token = std::env::var("RELAY_AUTH_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .map(Arc::from);

    let auth_token = auth_token.ok_or_else(|| {
        anyhow::anyhow!("RELAY_AUTH_TOKEN is required; refusing to start an unauthenticated relay")
    })?;
    tracing::info!("Relay authentication enabled (X-Relay-Token required)");

    let state = RelayState {
        devices: Arc::new(Mutex::new(Vec::new())),
        sessions: Sessions::default(),
        snapshot: Arc::default(),
        #[cfg(test)]
        discovery: Vec::new(),
        #[cfg(test)]
        flush_pause: Arc::default(),
        pending_ttl: Duration::from_secs(60),
        active_ttl: Duration::from_secs(8 * 3600),
        redirect_port: cira::REDIRECT_TLS_PORT,
        credentials: Arc::new(Mutex::new(HashMap::new())),
        crypto_key: Arc::new(load_crypto_key(data_dir.as_deref())?),
        auth_token: Some(auth_token),
        data_dir,
        tls_fingerprint: Arc::from(tls.fingerprint.as_str()),
    };

    // Restore devices/credentials from a previous run, if any.
    load_persisted_state(&state).await?;

    // Background discovery: scan the local subnet periodically so the device
    // list stays fresh without the client having to trigger it.
    let bg_state = state.clone();
    let discovery = tokio::spawn(async move {
        if !background {
            return;
        }
        loop {
            run_discovery_scan(&bg_state, None).await;
            let _ = save_persisted_state(&bg_state).await;
            tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        }
    });

    let app = router(state.clone());
    // TLS is always on. Build a rustls server config from the loaded identity.
    let tls_config = server_config(&tls)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));

    tracing::info!("AMT Manager Relay Server starting on https://{addr} (TLS)");
    let listener = tokio::net::TcpListener::bind(&addr).await?;

    let mut connections = tokio::task::JoinSet::new();
    let (drain, _) = tokio::sync::watch::channel(false);
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            _ = &mut shutdown => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                tracing::error!("accept failed: {e}");
                continue;
            }
        };
        if connections.len() >= limits::CONNECTIONS {
            continue;
        }
        let acceptor = acceptor.clone();
        let app = app.clone();
        let mut draining = drain.subscribe();
        connections.spawn(async move {
            let handshake = tokio::select! {
                _ = draining.changed()=>return,
                _=tokio::time::sleep(Duration::from_secs(10))=>return,
                result=acceptor.accept(stream)=>result,
            };
            let stream = match handshake {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!("TLS handshake failed from {peer}: {e}");
                    return;
                }
            };
            serve_connection(
                stream,
                app,
                peer,
                draining,
                CONN_INIT_TIMEOUT,
                H2_KEEPALIVE_INTERVAL,
                H2_KEEPALIVE_TIMEOUT,
            )
            .await;
        });
    }
    drop(listener);
    discovery.abort();
    let _ = discovery.await;
    state.sessions.shutdown();
    let _ = drain.send(true);
    if tokio::time::timeout(Duration::from_secs(10), async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        connections.shutdown().await;
    }
    flush_state(&state).await
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM");
        tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

const CONN_INIT_TIMEOUT: Duration = Duration::from_secs(15);
const H2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);

async fn serve_connection<I>(
    stream: I,
    app: Router,
    peer: std::net::SocketAddr,
    mut draining: tokio::sync::watch::Receiver<bool>,
    init_timeout: Duration,
    h2_keep_alive_interval: Duration,
    h2_keep_alive_timeout: Duration,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let first_request = Arc::new(tokio::sync::Notify::new());
    let first_request_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let notified = first_request.clone();
    let seen = first_request_seen.clone();
    let app = app.layer(middleware::from_fn(
        move |req: Request<axum::body::Body>, next: Next| {
            let notified = notified.clone();
            let seen = seen.clone();
            async move {
                if !seen.swap(true, std::sync::atomic::Ordering::Release) {
                    notified.notify_one();
                }
                next.run(req).await
            }
        },
    ));
    let mut builder =
        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
    builder
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(init_timeout);
    builder
        .http2()
        .timer(hyper_util::rt::TokioTimer::new())
        .keep_alive_interval(h2_keep_alive_interval)
        .keep_alive_timeout(h2_keep_alive_timeout)
        .max_concurrent_streams(32);
    let conn = builder.serve_connection_with_upgrades(
        hyper_util::rt::TokioIo::new(stream),
        hyper_util::service::TowerToHyperService::new(app),
    );
    tokio::pin!(conn);
    let init_deadline = tokio::time::sleep(init_timeout);
    tokio::pin!(init_deadline);
    let mut wait_init = true;
    let result = loop {
        tokio::select! {
            result = &mut conn => break result,
            _ = first_request.notified(), if wait_init => {
                wait_init = false;
            }
            _ = &mut init_deadline, if wait_init => {
                if !first_request_seen.load(std::sync::atomic::Ordering::Acquire) {
                    tracing::debug!("connection setup timeout from {peer}");
                    return;
                }
                wait_init = false;
            }
            _ = draining.changed() => {
                conn.as_mut().graceful_shutdown();
                break conn.await;
            }
        }
    };
    if let Err(e) = result {
        tracing::debug!("connection error from {peer}: {e}");
    }
}

// ============================================================================
// Discovery
// ============================================================================

/// Run one RMCP+SSDP discovery sweep and merge results into shared state.
async fn run_discovery_scan(state: &RelayState, range: Option<&str>) {
    tracing::info!(range = ?range, "Discovery scan starting");
    #[cfg(not(test))]
    let found = match amt_manager_core::discover::discover_amd_devices(5, range).await {
        Ok(found) => found.iter().map(DeviceInfo::from_core).collect::<Vec<_>>(),
        Err(err) => {
            tracing::warn!("Discovery scan failed: {err}");
            return;
        }
    };
    #[cfg(test)]
    let found = state.discovery.clone();
    let mut devices = state.devices.lock().await;
    for record in found {
        if let Some(existing) = devices
            .iter_mut()
            .find(|d| d.ip_address == record.ip_address)
        {
            // Discovery cannot replace a registered endpoint, identity or pin.
            existing.is_online = record.is_online;
            existing.last_seen = record.last_seen;
            if !record.amt_version.is_empty() && record.amt_version != "Unknown" {
                existing.amt_version = record.amt_version;
            }
        } else {
            devices.push(record);
        }
    }
}

// ============================================================================
// API Handlers
// ============================================================================

/// Require the shared token on API routes and a one-use grant on upgrades.
fn router(state: RelayState) -> Router {
    let limits = Arc::new(limits::Limits::default());
    let ws = Router::new()
        .route("/ws/kvm", get(handler_ws_kvm))
        .route("/ws/serial", get(handler_ws_serial))
        .with_state((state.clone(), limits.clone()));
    let public = Router::new()
        .route("/health", get(handler_health))
        .route_layer(middleware::from_fn_with_state(
            limits.clone(),
            limits::enforce,
        ));
    Router::new()
        // API endpoints (paths and methods match the Flutter client services)
        .route("/api/discover", post(handler_discover))
        .route("/api/devices", get(handler_list_devices))
        .route("/api/devices", post(handler_add_device))
        .route("/api/devices", axum::routing::delete(handler_delete_device))
        .route("/api/devices/certificate", post(handler_device_certificate))
        .route("/api/credentials", post(handler_save_credentials))
        .route(
            "/api/credentials/validate",
            post(handler_validate_credentials),
        )
        .route("/api/power", post(handler_power))
        .route("/api/wsman/proxy", post(handler_wsman_proxy))
        .route("/api/kvm/start", post(handler_start_kvm))
        .route("/api/kvm/stop", post(handler_stop_kvm))
        .route("/api/ider/start", post(handler_start_ider))
        .route("/api/ider/stop", post(handler_stop_ider))
        .route("/api/serial/start", post(handler_start_serial))
        .route("/api/serial/stop", post(handler_stop_serial))
        .route_layer(middleware::from_fn_with_state(
            limits.clone(),
            limits::enforce,
        ))
        .route_layer(middleware::from_fn_with_state(
            (state.clone(), limits),
            relay_auth_middleware,
        ))
        .merge(public)
        .with_state(state)
        .merge(ws)
}

async fn relay_auth_middleware(
    State((state, limits)): State<(RelayState, Arc<limits::Limits>)>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    if !state.is_authenticated(request.headers()) {
        return limits.denied().into_response();
    }
    next.run(request).await
}

async fn handler_health(State(state): State<RelayState>) -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "version": "0.1.0",
        "tls": true,
        "certFingerprint": &*state.tls_fingerprint,
    }))
}

/// Trigger an immediate discovery scan (POST /api/discover).
async fn handler_discover(
    state: axum::extract::State<RelayState>,
    body: Option<Json<DiscoveryRequest>>,
) -> axum::response::Response {
    let range = body
        .and_then(|Json(request)| request.range)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    if let Some(range_value) = range.as_deref() {
        match amt_manager_core::discover::parse_ipv4_range(range_value) {
            Some(parsed) if parsed.len() <= 65_536 => {}
            _ => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "status": "error",
                        "error": "Invalid scan range. Use an IPv4 address, CIDR subnet /16-/32, or inclusive IP range.",
                    })),
                )
                    .into_response();
            }
        }
    }
    tracing::info!(range = ?range, "Discovery requested by client");
    run_discovery_scan(&state, range.as_deref()).await;
    if let Err(response) = save_persisted_state(&state).await {
        return response;
    }
    let devices = state.devices.lock().await;
    Json(serde_json::json!({
        "status": "ok",
        "count": devices.len(),
    }))
    .into_response()
}

/// List discovered devices (GET /api/devices) — response shape matches
/// what the Flutter DiscoveryService expects: `{"devices": [...]}`.
async fn handler_list_devices(state: axum::extract::State<RelayState>) -> axum::response::Response {
    let devices = state.devices.lock().await;
    Json(serde_json::json!({
        "devices": devices.clone(),
    }))
    .into_response()
}

/// Only observe a leaf. No account fields, trust updates or credentials.
async fn handler_device_certificate(
    Json(req): Json<CertificateRequest>,
) -> axum::response::Response {
    let Ok(host) = validate_host(&req.host) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match wsman::observe_device_certificate(&host.canonical(), req.port).await {
        Ok(pin) => Json(serde_json::json!({"fingerprint":pin})).into_response(),
        Err(_) => StatusCode::BAD_GATEWAY.into_response(),
    }
}

fn same_endpoint(device: &DeviceInfo, host: &str, port: u16, tls: bool) -> bool {
    device
        .ip_address
        .trim_end_matches('.')
        .eq_ignore_ascii_case(host.trim_end_matches('.'))
        && (if tls {
            device.https_port
        } else {
            device.http_port
        }) == port
}

// A pinned handshake fails before an HTTP response exists. Distinguish a
// rejected certificate from an unreachable host without parsing error text.
fn rejected_pin(mut error: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if let Some(tls) = error.downcast_ref::<rustls::Error>() {
            return matches!(
                tls,
                rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure
                )
            );
        }
        if let Some(inner) = error
            .downcast_ref::<std::io::Error>()
            .and_then(|io| io.get_ref())
        {
            error = inner;
        } else if let Some(source) = error.source() {
            error = source;
        } else {
            return false;
        }
    }
}

// Resolve trust before contacting the device. A request cannot replace a
// saved pin, including on a validation-only call. Do not hold locks over I/O.
async fn probe_approved(
    state: &RelayState,
    req: &AddDeviceRequest,
) -> Result<(amt_manager_core::api::DeviceInfo, bool), StatusCode> {
    let tls = match (req.use_tls, req.port) {
        (Some(value), _) => value,
        (None, 16992) => false,
        (None, 16993) => true,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let port = wsman::management_port(req.port, tls);
    let host = validate_host(&req.host)
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .canonical();
    let mut approved = req.certificate_pin.as_deref().map(normalize_fingerprint);
    let mut saved_pin = false;
    {
        let devices = state.devices.lock().await;
        for saved in devices
            .iter()
            .filter(|d| same_endpoint(d, &host, port, tls))
        {
            if saved.cert_fingerprint.is_empty() {
                continue;
            }
            let pin = normalize_fingerprint(&saved.cert_fingerprint);
            if !tls || approved.as_ref().is_some_and(|value| *value != pin) {
                return Err(StatusCode::CONFLICT);
            }
            approved = Some(pin);
            saved_pin = true;
        }
    }
    if tls != approved.is_some() {
        return Err(StatusCode::PRECONDITION_REQUIRED);
    }
    let info = wsman::test_device_connection(
        &host,
        port,
        &req.username,
        &req.password,
        tls,
        approved.as_deref(),
    )
    .await
    .map_err(|err| match err {
        wsman::AmtError::Auth(_) => StatusCode::UNAUTHORIZED,
        wsman::AmtError::CertPinMismatch { .. } => StatusCode::CONFLICT,
        wsman::AmtError::Network(ref error) if saved_pin && rejected_pin(error) => {
            StatusCode::CONFLICT
        }
        _ => StatusCode::BAD_GATEWAY,
    })?;
    Ok((info, tls))
}

/// Register a device manually and store its credentials (POST /api/devices).
async fn handler_add_device(
    state: axum::extract::State<RelayState>,
    Json(req): Json<AddDeviceRequest>,
) -> axum::response::Response {
    let (core_device, use_tls) =
        match probe_approved(&state, &req).await {
            Ok(result) => result,
            Err(status) => return (
                status,
                Json(serde_json::json!({"status":"error","message":"Device verification failed"})),
            )
                .into_response(),
        };
    let mut device = build_device_record(&core_device, &core_device.host, use_tls);
    let mut devices = state.devices.lock().await;
    let previous =
        find_registered_device_index(&devices, &core_device.host, use_tls, core_device.port);
    if let Some(index) = previous {
        let existing = &devices[index];
        if !existing.cert_fingerprint.is_empty()
            && normalize_fingerprint(&existing.cert_fingerprint)
                != normalize_fingerprint(&device.cert_fingerprint)
        {
            return (StatusCode::CONFLICT,Json(serde_json::json!({"status":"error","message":"Certificate changed. Verify the device before registering again."}))).into_response();
        }
        device.id = existing.id.clone();
    }

    // Store encrypted credentials keyed by the device record id.
    let cred_key = device.id.clone();
    match crypto::encrypt(&state.crypto_key, &req.password) {
        Ok(sealed) => {
            let mut credentials = state.credentials.lock().await;
            credentials.insert(
                cred_key.clone(),
                CredentialEntry {
                    device_id: cred_key.clone(),
                    username: req.username.clone(),
                    password_encrypted: sealed,
                },
            );
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    if let Some(index) = previous {
        devices[index] = device.clone();
        state.sessions.revoke(&device.id);
    } else {
        devices.push(device.clone());
    }
    drop(devices);
    if let Err(response) = save_persisted_state(&state).await {
        return response;
    }

    Json(serde_json::json!({
        "status": "ok",
        "device": device,
    }))
    .into_response()
}

/// Remove a device and its stored credentials (DELETE /api/devices?deviceId=...).
async fn handler_delete_device(
    Query(query): Query<HashMap<String, String>>,
    state: axum::extract::State<RelayState>,
) -> axum::response::Response {
    let Some(device_id) = query.get("deviceId").cloned() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"status": "error", "message": "deviceId required"})),
        )
            .into_response();
    };

    let mut devices = state.devices.lock().await;
    let removed = devices
        .iter()
        .position(|d| d.id == device_id)
        .map(|idx| devices.remove(idx));
    if let Some(device) = &removed {
        state.sessions.revoke(&device_id);
        let mut credentials = state.credentials.lock().await;
        credentials.remove(&device_id);
        for port in [device.http_port, device.https_port] {
            credentials.remove(&format!("{}:{port}", device.ip_address));
        }
    }
    drop(devices);
    if let Err(response) = save_persisted_state(&state).await {
        return response;
    }

    if removed.is_some() {
        Json(serde_json::json!({"status": "ok"})).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"status": "error", "message": "Unknown device"})),
        )
            .into_response()
    }
}

/// Test credentials against an AMT device without storing a device or credentials.
async fn handler_validate_credentials(
    State(state): State<RelayState>,
    Json(req): Json<AddDeviceRequest>,
) -> axum::response::Response {
    match probe_approved(&state, &req).await {
        Ok(_) => Json(serde_json::json!({"status":"ok"})).into_response(),
        Err(status) => (
            status,
            Json(serde_json::json!({"status":"error","message":"Device verification failed"})),
        )
            .into_response(),
    }
}

/// Save (or replace) credentials for an existing device (POST /api/credentials).
async fn handler_save_credentials(
    state: axum::extract::State<RelayState>,
    Json(req): Json<AddDeviceRequest>,
) -> axum::response::Response {
    let host = match validate_host(&req.host) {
        Ok(host) => host,
        Err(message) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"status":"error","message":message})),
            )
                .into_response();
        }
    };
    let canonical_host = host.canonical();
    let (_, resolved_port) = resolve_endpoint_port(req.port, req.use_tls);
    let devices = state.devices.lock().await;
    let registered = devices.iter().find(|d| {
        d.ip_address.eq_ignore_ascii_case(&canonical_host)
            && (d.http_port == resolved_port || d.https_port == resolved_port)
    });
    let cred_key = registered
        .map_or_else(|| format!("{canonical_host}:{resolved_port}"), |d| d.id.clone());
    if registered.is_some() {
        state.sessions.revoke(&cred_key);
    }
    match crypto::encrypt(&state.crypto_key, &req.password) {
        Ok(sealed) => {
            let mut credentials = state.credentials.lock().await;
            credentials.insert(
                cred_key.clone(),
                CredentialEntry {
                    device_id: cred_key,
                    username: req.username.clone(),
                    password_encrypted: sealed,
                },
            );
            drop(credentials);
            drop(devices);
            if let Err(response) = save_persisted_state(&state).await {
                return response;
            }
            Json(serde_json::json!({"status": "ok"})).into_response()
        }
        Err(err) => {
            Json(serde_json::json!({"status": "error", "message": err.to_string()})).into_response()
        }
    }
}

/// Look up decrypted credentials for a device id, falling back to host:port.
///
/// Credentials may be keyed either by the device record id (written by
/// `POST /api/devices`) or by `host:port` (written by `POST /api/credentials`).
/// The fallback lets sessions start for devices whose credentials were saved
/// against their address instead of their record id.
async fn lookup_credentials(state: &RelayState, device: &DeviceInfo) -> Option<(String, String)> {
    // Both ports are tried because clients save credentials against
    // whichever port they dialed (HTTP 16992 or HTTPS 16993).
    let host_port_key = format!("{}:{}", device.ip_address, device.http_port);
    let https_port_key = format!("{}:{}", device.ip_address, device.https_port);

    let credentials = state.credentials.lock().await;
    let key = credentials
        .get(&device.id)
        .or_else(|| credentials.get(&host_port_key))
        .or_else(|| credentials.get(&https_port_key))?;
    match crypto::decrypt(&state.crypto_key, &key.password_encrypted) {
        Ok(password) => Some((key.username.clone(), password)),
        Err(err) => {
            tracing::error!("Credential decryption failed for {}: {err}", device.id);
            None
        }
    }
}

async fn handler_start_kvm(
    State(state): State<RelayState>,
    Json(req): Json<KvmStartRequest>,
) -> Response {
    start_session(&state, req, Protocol::Kvm, "kvm").await
}

async fn handler_start_serial(
    State(state): State<RelayState>,
    Json(req): Json<KvmStartRequest>,
) -> Response {
    start_session(&state, req, Protocol::Sol, "serial").await
}

async fn start_session(
    state: &RelayState,
    req: KvmStartRequest,
    protocol: Protocol,
    route: &str,
) -> Response {
    // Resolve the target device and its credentials.
    let devices = state.devices.lock().await;
    let (host, username, password, cert_pin) = {
        match devices.iter().find(|d| d.id == req.device_id) {
            Some(device) => {
                let creds = match lookup_credentials(state, device).await {
                    Some(c) => c,
                    None => {
                        return Json(serde_json::json!({
                            "status": "error",
                            "message": "No credentials stored for device",
                        }))
                        .into_response();
                    }
                };
                let pin = normalize_fingerprint(&device.cert_fingerprint);
                (
                    device.ip_address.clone(),
                    creds.0,
                    creds.1,
                    if pin.is_empty() { None } else { Some(pin) },
                )
            }
            None => {
                return Json(serde_json::json!({
                    "status": "error",
                    "message": format!("Unknown device {}", req.device_id),
                }))
                .into_response();
            }
        }
    };

    let target = KvmSessionState {
        device_host: host,
        username,
        password,
        protocol,
        cert_pin,
    };
    let Some((session_id, ticket)) = state
        .sessions
        .issue(req.device_id, target, state.pending_ttl)
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    Json(serde_json::json!({
        "sessionId": session_id,
        "wsUrl": format!("/ws/{route}?session={session_id}&ticket={ticket}"),
    }))
    .into_response()
}

async fn handler_stop_kvm(
    State(state): State<RelayState>,
    Json(req): Json<KvmStopRequest>,
) -> impl IntoResponse {
    state.sessions.stop(&req.session_id, Protocol::Kvm);
    Json(serde_json::json!({"status":"ok"}))
}

async fn handler_stop_serial(
    State(state): State<RelayState>,
    Json(req): Json<KvmStopRequest>,
) -> impl IntoResponse {
    state.sessions.stop(&req.session_id, Protocol::Sol);
    Json(serde_json::json!({"status":"ok"}))
}

// IDER and the general proxy must use the same endpoint and trust policy.
async fn device_client(state: &RelayState, id: &str) -> Result<(String, AmtWsmanClient), Response> {
    let error = |message: &str| {
        Json(serde_json::json!({"status":"error","message":message})).into_response()
    };
    let devices = state.devices.lock().await;
    let device = devices
        .iter()
        .find(|d| d.id == id)
        .ok_or_else(|| error("Unknown device"))?;
    let (username, password) = lookup_credentials(state, device)
        .await
        .ok_or_else(|| error("No credentials stored for device"))?;
    let (port, policy) = if device.use_tls {
        let pin = normalize_fingerprint(&device.cert_fingerprint);
        if pin.len() != 64 || hex::decode(&pin).is_err() {
            return Err(error("Verify and register the device certificate first"));
        }
        (device.https_port, wsman::CertPolicy::PinOnly(pin))
    } else {
        (device.http_port, wsman::CertPolicy::SystemTrust)
    };
    let host = validate_host(&device.ip_address).map_err(error)?;
    let canonical_host = host.canonical();
    let client = AmtWsmanClient::with_cert_policy(
        &canonical_host,
        port,
        &username,
        &password,
        device.use_tls,
        policy,
    )
    .map_err(|_| error("Invalid device connection settings"))?;
    Ok((canonical_host, client))
}

/// Start an IDER session (POST /api/ider/start).
///
/// Attaches an ISO image to the device via the shared rust-core IDER logic,
/// so mobile clients get IDER without needing the native FFI library.
async fn handler_start_ider(
    state: axum::extract::State<RelayState>,
    Json(req): Json<IderStartRequest>,
) -> axum::response::Response {
    let (host, mut client) = match device_client(&state, &req.device_id).await {
        Ok(pair) => pair,
        Err(response) => return response,
    };
    match amt_manager_core::attach_with_client(&mut client, &req.device_id, &req.iso_path).await {
        Ok(session) => Json(serde_json::json!({
            "sessionId": session.session_id,
            "deviceId": session.device_id,
            "isoPath": session.iso_path,
            "status": session.status,
        }))
        .into_response(),
        Err(err) => {
            tracing::error!("IDER attach failed for {host}: {err}");
            Json(serde_json::json!({
                "status": "error",
                "message": format!("Failed to attach ISO: {err}"),
            }))
            .into_response()
        }
    }
}

/// Stop an IDER session (POST /api/ider/stop).
///
/// Flutter supplies the device ID in the query and session ID in the body.
async fn handler_stop_ider(
    Query(query): Query<HashMap<String, String>>,
    state: axum::extract::State<RelayState>,
    Json(req): Json<IderStopRequest>,
) -> axum::response::Response {
    let device_id = query.get("deviceId").cloned();
    let Some(device_id) = device_id else {
        return Json(serde_json::json!({
            "status": "error",
            "message": "deviceId query parameter is required to stop an IDER session",
        }))
        .into_response();
    };

    let (host, mut client) = match device_client(&state, &device_id).await {
        Ok(pair) => pair,
        Err(response) => return response,
    };
    match amt_manager_core::detach_with_client(&mut client, &req.session_id).await {
        Ok(()) => Json(serde_json::json!({"status": "ok"})).into_response(),
        Err(err) => {
            tracing::warn!("IDER detach failed for {host}: {err}");
            Json(serde_json::json!({
                "status": "error",
                "message": format!("Failed to detach ISO: {err}"),
            }))
            .into_response()
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PowerRequest {
    device_id: String,
    #[serde(flatten)]
    operation: power::Request,
}

/// Only a token-authenticated, registered target may reach the device.
async fn handler_power(State(state): State<RelayState>, Json(req): Json<PowerRequest>) -> Response {
    let Some(dir) = state.data_dir.as_deref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let result = match device_client(&state, &req.device_id).await {
        Ok((_, mut client)) => power::execute(dir, Caller::Relay, &mut client, req.operation).await,
        Err(_) => power::reject(dir, Caller::Relay, &req.device_id, req.operation).await,
    };
    match result {
        Ok(reply) => Json(reply).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// WSMAN proxy (POST /api/wsman/proxy) — forwards SOAP actions to the
/// target AMT device using stored credentials with Digest authentication.
async fn handler_wsman_proxy(
    state: axum::extract::State<RelayState>,
    Json(req): Json<WsmanProxyRequest>,
) -> axum::response::Response {
    // The client sends the action name and a raw XML body; wrap it in a
    // SOAP envelope targeting the RedirectionService by default. Clients may
    // embed a full resource URI in the action field as "Action@ResourceUri".
    let (action, resource_uri) = match req.action.split_once('@') {
        Some((action, uri)) => (action.to_string(), uri.to_string()),
        None => (
            req.action.clone(),
            wsman::REDIRECTION_SERVICE_URI.to_string(),
        ),
    };

    if wsman::is_power_action(&action, &resource_uri, &req.body) {
        if let Some(dir) = state.data_dir.as_deref() {
            let request = power::Request {
                request_id: uuid::Uuid::new_v4().to_string(),
                command: "invalid".into(),
                retry_of: None,
            };
            if power::reject(dir, Caller::Relay, &req.device_id, request)
                .await
                .is_err()
            {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        }
        return StatusCode::FORBIDDEN.into_response();
    }

    let (host, mut client) = match device_client(&state, &req.device_id).await {
        Ok(pair) => pair,
        Err(response) => return response,
    };

    let soap = SoapRequest::new(action, resource_uri)
        .with_body(req.body.clone())
        .with_timeout(30);

    match client.request(&soap).await {
        Ok(response) => {
            if let Some(fault) = &response.fault {
                Json(serde_json::json!({
                    "status": "fault",
                    "action": req.action,
                    "fault": fault,
                }))
                .into_response()
            } else if !response.is_success() {
                Json(serde_json::json!({"status":"error","message":"Device outcome unknown"}))
                    .into_response()
            } else {
                Json(serde_json::json!({
                    "status": "ok",
                    "action": req.action,
                    "body": response.xml,
                }))
                .into_response()
            }
        }
        Err(err) => {
            tracing::warn!("WSMAN proxy error for {host}: {err}");
            Json(serde_json::json!({
                "status": "error",
                "message": err.to_string(),
            }))
            .into_response()
        }
    }
}

/// A redirection transport plus its post-handshake state. The stream is
/// type-erased so the bridge code works identically for plaintext TCP and
/// pinned-TLS connections.
struct RedirectionConn {
    stream: BoxedIo,
    /// Sequence state and any bytes the device sent alongside the handshake.
    session: cira::RedirectionSession,
}

/// Connect to the device's CIRA redirection port and run the handshake.
///
/// When the session carries a certificate pin, connects over TLS on port
/// 16995 and refuses the handshake unless the presented certificate matches
/// the pin. Unpinned sessions are rejected.
async fn open_redirection(
    session: &KvmSessionState,
    port: u16,
    label: &str,
    session_id: &str,
) -> anyhow::Result<RedirectionConn> {
    tokio::time::timeout(Duration::from_secs(15), async {
        match &session.cert_pin {
            Some(pin) => {
                let host =
                    validate_host(&session.device_host).map_err(|msg| anyhow::anyhow!("{msg}"))?;
                let addr = format!("{}:{}", host.url_host(), port);
                let tcp = TcpStream::connect(&addr).await?;
                let server_name = host.server_name()?;
                let config = amt_manager_core::sol::build_tls_config(Some(pin))?;
                let connector = tokio_rustls::TlsConnector::from(config);
                let mut tls = connector.connect(server_name, tcp).await.map_err(|err| {
                    anyhow::anyhow!("TLS handshake failed (certificate pin mismatch?): {err}")
                })?;
                let redir = cira::handshake_with(
                    &mut tls,
                    session.protocol,
                    &session.username,
                    &session.password,
                )
                .await?;
                tracing::info!("{label} session {session_id} connected via pinned TLS");
                Ok(RedirectionConn {
                    stream: Box::pin(tls),
                    session: redir,
                })
            }
            None => Err(anyhow::anyhow!(
                "Device certificate is not pinned; plaintext CIRA is disabled"
            )),
        }
    })
    .await?
}

// ============================================================================
// WebSocket Handlers
// ============================================================================

type Upgrade = Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>;
#[derive(Deserialize)]
struct Attach {
    session: String,
    ticket: String,
}

async fn handler_ws_kvm(
    State((state, limits)): State<(RelayState, Arc<limits::Limits>)>,
    headers: HeaderMap,
    params: Result<Query<Attach>, axum::extract::rejection::QueryRejection>,
    ws: Upgrade,
) -> Response {
    attach(state, limits, headers, params, ws, Protocol::Kvm)
}

async fn handler_ws_serial(
    State((state, limits)): State<(RelayState, Arc<limits::Limits>)>,
    headers: HeaderMap,
    params: Result<Query<Attach>, axum::extract::rejection::QueryRejection>,
    ws: Upgrade,
) -> Response {
    attach(state, limits, headers, params, ws, Protocol::Sol)
}

fn attach(
    state: RelayState,
    limits: Arc<limits::Limits>,
    headers: HeaderMap,
    params: Result<Query<Attach>, axum::extract::rejection::QueryRejection>,
    ws: Upgrade,
    protocol: Protocol,
) -> Response {
    if limits::has_disallowed_body_headers(&headers) {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(Query(params)) = params else {
        return limits.denied().into_response();
    };
    if !state
        .sessions
        .can_claim(&params.session, &params.ticket, protocol)
    {
        return limits.denied().into_response();
    }
    let _permit = match limits.admit_upgrade() {
        Ok(permit) => permit,
        Err(status) => return status.into_response(),
    };
    let Some((mut lease, target)) = state
        .sessions
        .claim(params.session, &params.ticket, protocol)
    else {
        return limits.denied().into_response();
    };
    let ws = match ws {
        Ok(ws) => ws,
        Err(e) => return e.into_response(),
    };
    // The upgrade callback owns the lease. Even a failed upgrade drops it.
    ws.max_frame_size(limits::FRAME)
        .max_message_size(limits::FRAME)
        .on_upgrade(move |socket| async move {
            let bridge = async {
                match protocol {
                    Protocol::Ider => unreachable!(),
                    Protocol::Kvm => {
                        handle_kvm_ws(socket, target, &lease.id, state.redirect_port).await
                    }
                    Protocol::Sol => {
                        handle_serial_ws(socket, target, &lease.id, state.redirect_port).await
                    }
                }
            };
            tokio::select! {
                biased;
                _ = &mut lease.stopped => {},
                _ = tokio::time::timeout(state.active_ttl, bridge) => {},
            }
        })
        .into_response()
}

/// Magic prefix for relay-to-client KVM frames: `KVM1` followed by a big-endian
/// `u32` width, `u32` height, `u64` sequence, then row-major RGBA bytes.
const RELAY_KVM_FRAME_MAGIC: &[u8; 4] = b"KVM1";
/// Header length (`KVM1` + width + height + sequence) before RGBA pixels.
const RELAY_KVM_FRAME_HEADER: usize = 20;

fn encode_kvm_frame(frame: &RfbFrame) -> Vec<u8> {
    let mut message = Vec::with_capacity(RELAY_KVM_FRAME_HEADER + frame.rgba.len());
    message.extend_from_slice(RELAY_KVM_FRAME_MAGIC);
    message.extend_from_slice(&frame.width.to_be_bytes());
    message.extend_from_slice(&frame.height.to_be_bytes());
    message.extend_from_slice(&frame.sequence.to_be_bytes());
    message.extend_from_slice(&frame.rgba);
    message
}

async fn forward_kvm_feed<W, S>(
    feed: KvmRfbFeed,
    device_write: &mut W,
    client_ws: &mut S,
    session_id: &str,
) -> bool
where
    W: tokio::io::AsyncWrite + Unpin,
    S: futures_util::Sink<Message> + Unpin,
{
    for message in feed.outbound {
        if let Err(err) = device_write.write_all(&message).await {
            tracing::warn!("KVM {session_id}: failed to send RFB message: {err}");
            return false;
        }
    }
    for frame in feed.frames {
        let message = encode_kvm_frame(&frame);
        if client_ws
            .send(Message::Binary(message.into()))
            .await
            .is_err()
        {
            return false;
        }
    }
    true
}

async fn handle_kvm_device_bytes<W, S>(
    rfb: &mut KvmRfbConnection,
    data: &[u8],
    device_write: &mut W,
    client_ws: &mut S,
    session_id: &str,
) -> bool
where
    W: tokio::io::AsyncWrite + Unpin,
    S: futures_util::Sink<Message> + Unpin,
{
    let feed = match rfb.feed(data) {
        Ok(feed) => feed,
        Err(err) => {
            tracing::warn!("KVM {session_id}: {err}; closing");
            return false;
        }
    };
    if !forward_kvm_feed(feed, device_write, client_ws, session_id).await {
        return false;
    }
    if rfb.is_dead() {
        tracing::info!("KVM {session_id}: RFB session ended");
        return false;
    }
    true
}

async fn handle_kvm_ws(socket: WebSocket, session: KvmSessionState, session_id: &str, port: u16) {
    // Open the CIRA redirection connection and run the handshake. Pinned
    // devices use TLS on port 16995 with strict fingerprint enforcement;
    // unpinned devices are rejected.
    let conn = match open_redirection(&session, port, "KVM", session_id).await {
        Ok(c) => c,
        Err(err) => {
            tracing::error!("Redirection connect failed for KVM session {session_id}: {err}");
            return;
        }
    };
    let mut redir = conn.session;

    let (mut device_read, mut device_write) = tokio::io::split(conn.stream);
    let (mut client_ws, mut client_rx) = socket.split();

    // Shared CIRA/RFB adapter: strips the leading CIRA keepalives/0x41 opener
    // exactly like direct KVM, writes RFB negotiation and refresh messages
    // back to the device, and emits decoded RGBA snapshots to the client in
    // the documented KVM1 WebSocket frame format. No raw CIRA or RUD bytes
    // cross the WebSocket.
    let mut rfb = KvmRfbConnection::new(std::mem::take(&mut redir.buffered));
    if !handle_kvm_device_bytes(&mut rfb, &[], &mut device_write, &mut client_ws, session_id).await
    {
        return;
    }

    let mut buf = [0u8; 16384];
    let mut refresh_ticker = tokio::time::interval(Duration::from_secs(1));
    refresh_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            read = device_read.read(&mut buf) => {
                match read {
                    Ok(0) => {
                        tracing::info!("KVM {session_id}: device closed the redirection connection");
                        break;
                    }
                    Err(err) => {
                        tracing::warn!("KVM {session_id}: device read failed: {err}");
                        break;
                    }
                    Ok(n) => {
                        if !handle_kvm_device_bytes(
                            &mut rfb,
                            &buf[..n],
                            &mut device_write,
                            &mut client_ws,
                            session_id,
                        )
                        .await
                        {
                            break;
                        }
                    }
                }
            }
            msg = client_rx.next() => {
                match msg {
                    Some(Ok(Message::Binary(data))) => {
                        // Client input is RFB keyboard/pointer messages; forward
                        // the bytes untouched to the device.
                        if let Err(err) = device_write.write_all(&data).await {
                            tracing::warn!("KVM {session_id}: failed to send input event: {err}");
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        tracing::warn!("KVM {session_id}: WebSocket error: {err}");
                        break;
                    }
                }
            }
            _ = refresh_ticker.tick() => {
                if let Some(message) = rfb.poll_refresh() {
                    if let Err(err) = device_write.write_all(&message).await {
                        tracing::warn!("KVM {session_id}: failed to send refresh request: {err}");
                        break;
                    }
                }
            }
        }
    }

    tracing::info!("KVM WebSocket disconnected for session {session_id}");
}

const MAX_SOL_ACC: usize = 128 * 1024;
const SOL_SETTINGS_TIMEOUT: Duration = Duration::from_secs(15);

async fn wait_for_sol_settings<R>(
    device_read: &mut R,
    mut acc: Vec<u8>,
    session_id: &str,
    wait_timeout: Duration,
) -> Option<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    if acc.len() > MAX_SOL_ACC {
        tracing::warn!("SOL buffer exceeded {MAX_SOL_ACC} bytes for {session_id}");
        return None;
    }
    let mut buf = [0u8; 4096];
    let wait = async {
        loop {
            loop {
                match ServerMessage::parse(&acc) {
                    Ok((0, _)) => break,
                    Ok((consumed, Some(ServerMessage::SettingsResponse))) => {
                        acc.drain(..consumed);
                        return Some(acc);
                    }
                    Ok((consumed, _)) => {
                        acc.drain(..consumed);
                    }
                    Err(err) => {
                        tracing::warn!("SOL parse error for {session_id}: {err}");
                        return None;
                    }
                }
            }
            match device_read.read(&mut buf).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => {
                    if acc.len().saturating_add(n) > MAX_SOL_ACC {
                        tracing::warn!("SOL buffer exceeded {MAX_SOL_ACC} bytes for {session_id}");
                        return None;
                    }
                    acc.extend_from_slice(&buf[..n]);
                }
            }
        }
    };
    match tokio::time::timeout(wait_timeout, wait).await {
        Ok(result) => result,
        Err(_) => {
            tracing::warn!("Timed out waiting for SOL settings response for {session_id}");
            None
        }
    }
}

async fn send_sol_serial_state<W: tokio::io::AsyncWrite + Unpin>(
    device_write: &mut W,
    sequence: u32,
    session_id: &str,
) -> Option<u32> {
    if device_write
        .write_all(&cira::build_serial_state(sequence))
        .await
        .is_err()
    {
        tracing::warn!("Failed to send serial-state frame for SOL session {session_id}");
        return None;
    }
    Some(sequence.wrapping_add(1))
}

async fn handle_serial_ws(
    socket: WebSocket,
    session: KvmSessionState,
    session_id: &str,
    port: u16,
) {
    // Pinned devices use TLS on port 16995 with strict fingerprint
    // enforcement; unpinned devices are rejected.
    let conn = match open_redirection(&session, port, "SOL", session_id).await {
        Ok(c) => c,
        Err(err) => {
            tracing::error!("Redirection connect failed for SOL session {session_id}: {err}");
            return;
        }
    };
    let mut redir = conn.session;

    let (mut device_read, mut device_write) = tokio::io::split(conn.stream);
    let (mut client_ws, mut client_rx) = socket.split();

    // Wait for the device's 0x21 settings response before sending 0x27
    // (SetSerialState) or starting SOL data/keepalive traffic.
    let Some(mut acc) = wait_for_sol_settings(
        &mut device_read,
        std::mem::take(&mut redir.buffered),
        session_id,
        SOL_SETTINGS_TIMEOUT,
    )
    .await
    else {
        return;
    };

    let Some(mut sequence) = send_sol_serial_state(&mut device_write, redir.sequence, session_id)
        .await
    else {
        return;
    };

    // Device → client: unwrap 0x2A frames into raw serial bytes; drop
    // keepalives and settings chatter. Mirrors the original client's parser.
    let downlink = async {
        let mut buf = [0u8; 4096];
        loop {
            // Drain complete messages from the accumulator first.
            loop {
                match ServerMessage::parse(&acc) {
                    Ok((0, _)) => break,
                    Ok((consumed, msg)) => {
                        acc.drain(..consumed);
                        if let Some(payload) = sol_payload(msg) {
                            if client_ws
                                .send(Message::Binary(payload.into()))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!("SOL parse error for {session_id}: {err}");
                        return;
                    }
                }
            }
            match device_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if acc.len().saturating_add(n) > MAX_SOL_ACC {
                        tracing::warn!("SOL buffer exceeded {MAX_SOL_ACC} bytes for {session_id}");
                        break;
                    }
                    acc.extend_from_slice(&buf[..n]);
                }
            }
        }
    };

    // Client → device: wrap keystrokes in 0x28 data frames and send a 0x2B
    // keepalive every 2 seconds, like the original client.
    let uplink = async {
        let mut keepalive = tokio::time::interval(Duration::from_secs(2));
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive.tick().await; // consume the immediate first tick
        loop {
            tokio::select! {
                msg = client_rx.next() => {
                    let Some(Ok(msg)) = msg else { break };
                    let data = match msg {
                        Message::Binary(data) => data,
                        Message::Text(text) => text.into(),
                        Message::Close(_) => break,
                        _ => continue,
                    };
                    // The device caps SOL payloads at its TX buffer size;
                    // chunk anything larger rather than mis-framing it.
                    for chunk in data.chunks(u16::MAX as usize) {
                        let frame = cira::build_sol_data(sequence, chunk);
                        sequence = sequence.wrapping_add(1);
                        if device_write.write_all(&frame).await.is_err() {
                            return;
                        }
                    }
                }
                _ = keepalive.tick() => {
                    let frame = cira::build_keepalive(sequence);
                    sequence = sequence.wrapping_add(1);
                    if device_write.write_all(&frame).await.is_err() {
                        return;
                    }
                }
            }
        }
    };

    tokio::select! {
        _ = downlink => {},
        _ = uplink => {},
    }

    tracing::info!("Serial WebSocket disconnected for session {session_id}");
}

/// Extract the serial payload from a parsed server message, if any.
fn sol_payload(msg: Option<ServerMessage>) -> Option<Vec<u8>> {
    match msg {
        Some(ServerMessage::IncomingData(payload)) => Some(payload),
        // Settings response, serial settings, keepalives, recording notices
        // and unknown opcodes carry no serial data for the terminal.
        _ => None,
    }
}

#[cfg(test)]
mod tests;
