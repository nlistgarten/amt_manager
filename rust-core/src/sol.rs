//! Serial-over-LAN (SOL) live streaming over the CIRA redirection port.
//!
//! The legacy [`crate::wsman::start_serial`] helper only *registers* a SOL
//! session over WS-MAN; the actual serial bytes ride the binary CIRA
//! protocol on the device's dedicated redirection port (16994 plain /
//! 16995 TLS), implemented in [`crate::cira`]. This module opens that
//! connection directly and keeps it alive in the background so the Flutter
//! side can pull incoming serial bytes and push keystrokes through the FFI
//! surface in [`crate::api`].
//!
//! Each open session gets a `u64` handle. A spawned pump task owns the
//! socket: it unwraps `0x2A` frames into raw serial bytes queued for
//! [`read`], wraps [`write`] payloads in `0x28` data frames, and emits a
//! `0x2B` keepalive every 2 seconds — mirroring the relay server's serial
//! bridge and the original MeshCommander client.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::cira::{self, Protocol, ServerMessage, REDIRECT_PORT, REDIRECT_TLS_PORT};
use crate::wsman::AmtError;

/// Maximum number of unread serial bytes buffered per session before new
/// data is dropped (protects against a stalled Flutter consumer).
const MAX_INCOMING_BYTES: usize = 1 << 20;

/// Maximum buffered pre-parse CIRA frame bytes before closing the session.
const MAX_ACC_BYTES: usize = 128 * 1024;

/// Deadline for a direct SOL or KVM open (TCP connect, optional TLS handshake
/// and the full CIRA authentication exchange). Matches the relay's open
/// deadline and stays below the UI's 30-second wait.
pub(crate) const DIRECT_OPEN_TIMEOUT: Duration = Duration::from_secs(15);

/// Parameters for one direct redirection connection attempt.
pub(crate) struct DirectOpen<'a> {
    pub(crate) host: &'a str,
    pub(crate) redirect_port: u16,
    pub(crate) protocol: Protocol,
    pub(crate) username: &'a str,
    pub(crate) password: &'a str,
    pub(crate) use_tls: bool,
    pub(crate) cert_fingerprint: Option<&'a str>,
    pub(crate) timeout: Duration,
}

/// Object-safe alias for the bidirectional stream the pump tasks own.
pub(crate) trait DuplexStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> DuplexStream for T {}

/// Registry of open SOL sessions keyed by handle id.
static SESSIONS: LazyLock<Mutex<HashMap<u64, Session>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Monotonic source of session handle ids.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// One open SOL session as seen by FFI callers.
pub struct Session {
    /// Raw serial bytes received from the device, awaiting [`read`].
    incoming: Arc<Mutex<VecDeque<u8>>>,
    /// Command channel feeding keystroke payloads to the pump task.
    tx: mpsc::UnboundedSender<Vec<u8>>,
    /// Set when the pump task noticed the socket died.
    closed: Arc<AtomicBool>,
    worker: tokio::task::JoinHandle<()>,
}

impl Session {
    /// Drain all buffered incoming serial bytes.
    fn drain_incoming(&self) -> Vec<u8> {
        let mut queue = self.incoming.lock().expect("SOL incoming lock poisoned");
        queue.drain(..).collect()
    }

    /// Queue one keystroke payload for delivery to the device.
    ///
    /// # Errors
    ///
    /// Returns a string description when the pump task is gone.
    fn write(&self, data: Vec<u8>) -> Result<(), String> {
        self.tx
            .send(data)
            .map_err(|_| "SOL session is closed".to_string())
    }

    /// Whether the background pump observed a disconnect.
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
}

/// Open a SOL session against the device's CIRA redirection port and return
/// its handle id.
///
/// Connects to port 16994 (plain) or 16995 (TLS), runs the full CIRA
/// handshake for the SOL protocol, and spawns the background pump task.
/// TLS requires an approved SHA-256 `cert_fingerprint`. The TLS
/// handshake additionally enforces an exact leaf-certificate match. The whole
/// open has a 15-second deadline; on timeout the socket is dropped and
/// [`AmtError::Timeout`] is returned so the caller can retry.
///
/// # Errors
///
/// Propagates transport, TLS, timeout and authentication failures from the
/// direct open and CIRA handshake.
pub async fn open_session(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    use_tls: bool,
    cert_fingerprint: Option<String>,
) -> Result<u64, AmtError> {
    let redirect_port = if use_tls {
        REDIRECT_TLS_PORT
    } else {
        REDIRECT_PORT
    };
    let _ = port; // management port is unused; SOL always rides the redirection port

    open_session_to(
        host,
        redirect_port,
        username,
        password,
        use_tls,
        cert_fingerprint.as_deref(),
        DIRECT_OPEN_TIMEOUT,
    )
    .await
}

/// Open a SOL session against an explicit redirection port and deadline.
///
/// Production uses ports 16994/16995 and [`DIRECT_OPEN_TIMEOUT`]; the explicit
/// parameters let the timeout tests point at an ephemeral local listener.
async fn open_session_to(
    host: &str,
    redirect_port: u16,
    username: &str,
    password: &str,
    use_tls: bool,
    cert_fingerprint: Option<&str>,
    timeout: Duration,
) -> Result<u64, AmtError> {
    let (stream, redir) = open_redirection(DirectOpen {
        host,
        redirect_port,
        protocol: Protocol::Sol,
        username,
        password,
        use_tls,
        cert_fingerprint,
        timeout,
    })
    .await?;

    start_pump(stream, redir)
}

/// Connect, optionally complete TLS, and run the CIRA handshake within one
/// deadline. Dropping the timed-out future also drops the socket, closing it.
pub(crate) async fn open_redirection(
    open: DirectOpen<'_>,
) -> Result<(Box<dyn DuplexStream>, cira::RedirectionSession), AmtError> {
    let DirectOpen {
        host,
        redirect_port,
        protocol,
        username,
        password,
        use_tls,
        cert_fingerprint,
        timeout,
    } = open;

    let attempt = async {
        let tcp = tokio::net::TcpStream::connect((host, redirect_port))
            .await
            .map_err(|e| AmtError::Auth(format!("redirection connect failed: {e}")))?;

        let mut stream: Box<dyn DuplexStream> = if use_tls {
            let config = build_tls_config(cert_fingerprint)?;
            let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|_| AmtError::Auth(format!("invalid server name {host}")))?;
            let connector = tokio_rustls::TlsConnector::from(config);
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| AmtError::Auth(format!("TLS handshake failed: {e}")))?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };

        let redir = cira::handshake_with(stream.as_mut(), protocol, username, password).await?;
        Ok((stream, redir))
    };

    tokio::time::timeout(timeout, attempt)
        .await
        .map_err(|_| AmtError::Timeout(format!("redirection open timed out after {timeout:?}")))?
}

fn start_pump(
    stream: Box<dyn DuplexStream>,
    redir: cira::RedirectionSession,
) -> Result<u64, AmtError> {
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let incoming: Arc<Mutex<VecDeque<u8>>> = Arc::new(Mutex::new(VecDeque::new()));
    let closed = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();

    let pump_incoming = Arc::clone(&incoming);
    let pump_closed = Arc::clone(&closed);
    let worker = tokio::spawn(async move {
        pump(
            &mut read_half,
            &mut write_half,
            &mut rx,
            &pump_incoming,
            &pump_closed,
            redir.sequence,
            redir.buffered,
        )
        .await;
    });

    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    SESSIONS
        .lock()
        .map_err(|_| AmtError::Auth("SOL session registry poisoned".to_string()))?
        .insert(
            id,
            Session {
                incoming,
                tx,
                closed,
                worker,
            },
        );
    Ok(id)
}

/// Background pump: device → queue, queue → device, plus keepalives.
///
/// `initial_acc` seeds the frame accumulator with bytes that arrived in the
/// same TCP segments as the handshake replies (frequently the `0x21`
/// settings response itself).
async fn pump<R, W>(
    read_half: &mut R,
    write_half: &mut W,
    rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
    incoming: &Mutex<VecDeque<u8>>,
    closed: &AtomicBool,
    mut sequence: u32,
    mut acc: Vec<u8>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 4096];
    // Like the original client, the serial-state acknowledgement (0x27) and
    // the keepalive timer only start once the device's settings response
    // (0x21) has been seen; sending either earlier makes some firmware drop
    // the session immediately.
    let mut settings_pending = true;
    let mut keepalive: Option<tokio::time::Interval> = None;

    // Reject an oversized pre-seeded handshake buffer before processing.
    if acc.len() > MAX_ACC_BYTES {
        log::warn!("SOL: handshake leftover buffer exceeded limit; closing");
        closed.store(true, Ordering::Relaxed);
        return;
    }

    // Process whatever the handshake left behind before touching the socket.
    if let Err(err) = process_buffer(
        &mut acc,
        write_half,
        incoming,
        &mut sequence,
        &mut settings_pending,
        &mut keepalive,
    )
    .await
    {
        log::warn!("SOL: failed to process handshake leftovers: {err}");
        closed.store(true, Ordering::Relaxed);
        return;
    }

    loop {
        tokio::select! {
            read = read_half.read(&mut buf) => {
                match read {
                    Ok(0) => {
                        log::info!("SOL: device closed the redirection connection");
                        break;
                    }
                    Err(err) => {
                        log::warn!("SOL: read failed: {err}");
                        break;
                    }
                    Ok(n) => {
                        if acc.len().saturating_add(n) > MAX_ACC_BYTES {
                            log::warn!("SOL: frame accumulator exceeded limit; closing");
                            break;
                        }
                        acc.extend_from_slice(&buf[..n]);
                    }
                }
                if let Err(err) = process_buffer(
                    &mut acc,
                    write_half,
                    incoming,
                    &mut sequence,
                    &mut settings_pending,
                    &mut keepalive,
                )
                .await
                {
                    log::warn!("SOL: frame processing failed: {err}");
                    break;
                }
            }
            cmd = rx.recv() => {
                let Some(data) = cmd else { break };
                // The device caps SOL payloads at its TX buffer size; chunk
                // anything larger rather than mis-framing it.
                for chunk in data.chunks(u16::MAX as usize) {
                    let frame = cira::build_sol_data(sequence, chunk);
                    sequence = sequence.wrapping_add(1);
                    if write_half.write_all(&frame).await.is_err() {
                        log::warn!("SOL: failed to send keystroke data");
                        closed.store(true, Ordering::Relaxed); return;
                    }
                }
            }
            () = async {
                match keepalive.as_mut() {
                    Some(interval) => { interval.tick().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {
                let frame = cira::build_keepalive(sequence);
                sequence = sequence.wrapping_add(1);
                if write_half.write_all(&frame).await.is_err() {
                    log::warn!("SOL: failed to send keepalive");
                    break;
                }
            }
        }
    }

    closed.store(true, Ordering::Relaxed);
}

/// Consume every complete CIRA message in `acc`, queueing serial data and
/// performing the post-settings acknowledgement the original client makes
/// when the device's `0x21` settings response arrives.
#[allow(clippy::too_many_arguments)]
async fn process_buffer<W: AsyncWrite + Unpin>(
    acc: &mut Vec<u8>,
    write_half: &mut W,
    incoming: &Mutex<VecDeque<u8>>,
    sequence: &mut u32,
    settings_pending: &mut bool,
    keepalive: &mut Option<tokio::time::Interval>,
) -> Result<(), String> {
    loop {
        let (consumed, msg) =
            ServerMessage::parse(acc).map_err(|e| format!("frame parse error: {e}"))?;
        if consumed == 0 {
            return Ok(());
        }
        acc.drain(..consumed);
        match msg {
            Some(ServerMessage::IncomingData(payload)) => {
                let mut queue = incoming.lock().expect("SOL incoming lock poisoned");
                if queue.len() + payload.len() <= MAX_INCOMING_BYTES {
                    queue.extend(payload);
                }
            }
            Some(ServerMessage::SettingsResponse) if *settings_pending => {
                *settings_pending = false;
                let frame = cira::build_serial_state(*sequence);
                *sequence = sequence.wrapping_add(1);
                write_half
                    .write_all(&frame)
                    .await
                    .map_err(|e| format!("serial-state write failed: {e}"))?;
                let mut interval = tokio::time::interval(Duration::from_secs(2));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                interval.tick().await; // consume the immediate first tick
                *keepalive = Some(interval);
                log::debug!("SOL: settings acknowledged, serial state sent");
            }
            Some(ServerMessage::AuthReply { .. }) => {
                return Err("unexpected auth reply during SOL session".to_string());
            }
            _ => {}
        }
    }
}

/// Drain all serial bytes received since the last call.
///
/// # Errors
///
/// Returns a string description when the session id is unknown or the
/// session registry lock is poisoned.
pub fn read(session_id: u64) -> Result<Vec<u8>, String> {
    let sessions = SESSIONS.lock().map_err(|e| e.to_string())?;
    let session = sessions
        .get(&session_id)
        .ok_or_else(|| format!("unknown SOL session {session_id}"))?;
    Ok(session.drain_incoming())
}

/// Send one keystroke payload to the device.
///
/// # Errors
///
/// Returns a string description when the session id is unknown, the session
/// is closed, or the session registry lock is poisoned.
pub fn write(session_id: u64, data: Vec<u8>) -> Result<(), String> {
    let sessions = SESSIONS.lock().map_err(|e| e.to_string())?;
    let session = sessions
        .get(&session_id)
        .ok_or_else(|| format!("unknown SOL session {session_id}"))?;
    session.write(data)
}

/// Close a SOL session and free its resources.
///
/// # Errors
///
/// Returns a string description when the session registry lock is poisoned.
pub fn close(session_id: u64) -> Result<(), String> {
    let mut sessions = SESSIONS.lock().map_err(|e| e.to_string())?;
    if let Some(session) = sessions.remove(&session_id) {
        // A pending socket write cannot observe a dropped channel sender.
        // Abort at the next yield, releasing both halves of the stream.
        session.worker.abort();
    }
    Ok(())
}

/// Whether the session's pump task observed a disconnect.
///
/// # Errors
///
/// Returns a string description when the session id is unknown or the
/// session registry lock is poisoned.
pub fn is_closed(session_id: u64) -> Result<bool, String> {
    let sessions = SESSIONS.lock().map_err(|e| e.to_string())?;
    let session = sessions
        .get(&session_id)
        .ok_or_else(|| format!("unknown SOL session {session_id}"))?;
    Ok(session.is_closed())
}

// ============================================================================
// TLS (port 16995)
// ============================================================================

pub(crate) fn pin_bytes(pin: Option<&str>) -> Result<[u8; 32], AmtError> {
    let normalized: String = pin
        .unwrap_or_default()
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    let mut digest = [0u8; 32];
    hex::decode_to_slice(normalized, &mut digest)
        .map_err(|_| AmtError::Auth("A verified SHA-256 certificate pin is required".into()))?;
    Ok(digest)
}

/// Construct a TLS client for a previously approved AMT leaf certificate.
/// Both direct streams and the relay use this verifier.
///
/// # Errors
/// Rejects missing or malformed SHA-256 pins and unsupported TLS settings.
pub fn build_tls_config(pin: Option<&str>) -> Result<Arc<rustls::ClientConfig>, AmtError> {
    let digest = pin_bytes(pin)?;
    tls_config(PeerVerifier::Pinned(digest))
}

/// Read a peer's leaf certificate, then abort before the handshake can
/// complete. This connection can never carry application data.
pub(crate) async fn observe_leaf(host: &str, port: u16) -> Result<String, AmtError> {
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| AmtError::NotAmt("Invalid TLS server name".into()))?;
    let leaf = Arc::new(std::sync::OnceLock::new());
    let config = tls_config(PeerVerifier::Observe(leaf.clone()))?;
    let tcp = tokio::net::TcpStream::connect((host, port))
        .await
        .map_err(|_| AmtError::Auth("Device connection failed".into()))?;
    let connector = tokio_rustls::TlsConnector::from(config);
    if connector.connect(name, tcp).await.is_ok() {
        return Err(AmtError::Auth(
            "Unexpected certificate probe success".into(),
        ));
    }
    leaf.get()
        .cloned()
        .ok_or_else(|| AmtError::Auth("Device certificate unavailable".into()))
}

fn tls_config(verifier: PeerVerifier) -> Result<Arc<rustls::ClientConfig>, AmtError> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        // The ring provider is deprecated upstream (no post-quantum support),
        // but it is the provider already linked into this crate via reqwest;
        // switching to aws-lc-rs here would pull in a second crypto backend.
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| AmtError::Auth(format!("TLS config error: {e}")))?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(verifier))
    .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Only a matching, previously approved pin may complete the handshake.
#[derive(Debug)]
enum PeerVerifier {
    Pinned([u8; 32]),
    Observe(Arc<std::sync::OnceLock<String>>),
}

impl rustls::client::danger::ServerCertVerifier for PeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::Digest;
        match self {
            Self::Pinned(pin) if sha2::Sha256::digest(end_entity.as_ref()).as_slice() == pin => {
                return Ok(rustls::client::danger::ServerCertVerified::assertion());
            }
            Self::Observe(leaf) => {
                let _ = leaf.set(crate::wsman::der_fingerprint(end_entity.as_ref()));
            }
            Self::Pinned(_) => {}
        }
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &signature_algorithms())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &signature_algorithms())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        signature_algorithms().supported_schemes()
    }
}

fn signature_algorithms() -> rustls::crypto::WebPkiSupportedAlgorithms {
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider().signature_verification_algorithms
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn close_cancels_a_blocked_write_and_allows_reconnect() {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            for _ in 0..2 {
                let (local, mut peer) = tokio::io::duplex(1);
                let id = start_pump(
                    Box::new(local),
                    cira::RedirectionSession {
                        sequence: 1,
                        buffered: vec![],
                    },
                )
                .unwrap();
                write(id, vec![1; 32]).unwrap();
                peer.read_exact(&mut [0]).await.unwrap();
                close(id).unwrap();
                close(id).unwrap();
                assert!(write(id, vec![1]).is_err());
                let mut tail = Vec::new();
                peer.read_to_end(&mut tail).await.unwrap();
                assert!(tail.len() <= 1);
            }
        })
        .await
        .unwrap();
    }

    use super::*;
    use std::time::Instant;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    #[tokio::test]
    async fn direct_sol_open_times_out_and_closes_stalled_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 8];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request[0], cira::OP_START_SESSION);
            let mut byte = [0u8; 1];
            let read = stream.read(&mut byte).await.unwrap();
            assert_eq!(read, 0, "client must close the stalled socket on timeout");
        });

        let started = Instant::now();
        let err = timeout(
            Duration::from_secs(2),
            open_session_to(
                "127.0.0.1",
                addr.port(),
                "admin",
                "secret",
                false,
                None,
                Duration::from_millis(150),
            ),
        )
        .await
        .expect("direct SOL open ignored its deadline")
        .expect_err("stalled listener must not open a session");
        assert!(
            matches!(err, AmtError::Timeout(_)),
            "unexpected error: {err:?}"
        );
        assert!(err.to_string().to_lowercase().contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(1));
        timeout(Duration::from_secs(2), server)
            .await
            .expect("stalled listener task did not finish")
            .unwrap();
    }

    #[tokio::test]
    async fn direct_sol_partial_handshake_times_out_and_retry_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 8];
            first.read_exact(&mut request).await.unwrap();
            first.write_all(&[cira::OP_START_REPLY, 0]).await.unwrap();
            let mut byte = [0u8; 1];
            let read = first.read(&mut byte).await.unwrap();
            assert_eq!(read, 0, "partial handshake socket must close on timeout");

            let (mut second, _) = listener.accept().await.unwrap();
            cira::test_support::serve_handshake(&mut second, Protocol::Sol)
                .await
                .unwrap();
            // Keep the successful peer open until the test closes the session.
            let mut hold = [0u8; 1];
            let _ = second.read(&mut hold).await;
        });

        let err = timeout(
            Duration::from_secs(2),
            open_session_to(
                "127.0.0.1",
                addr.port(),
                "admin",
                "secret",
                false,
                None,
                Duration::from_millis(150),
            ),
        )
        .await
        .expect("partial handshake ignored its deadline")
        .expect_err("partial handshake must time out");
        assert!(
            matches!(err, AmtError::Timeout(_)),
            "unexpected error: {err:?}"
        );

        let id = timeout(
            Duration::from_secs(2),
            open_session_to(
                "127.0.0.1",
                addr.port(),
                "admin",
                "secret",
                false,
                None,
                Duration::from_secs(1),
            ),
        )
        .await
        .expect("retry open ignored its deadline")
        .expect("retry after timeout should open a SOL session");
        close(id).unwrap();
        timeout(Duration::from_secs(2), server)
            .await
            .expect("fake device task did not finish")
            .unwrap();
    }

    #[tokio::test]
    async fn direct_sol_tls_handshake_times_out_and_closes_stalled_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 256];
            let first = stream.read(&mut buf).await.unwrap();
            assert!(first > 0, "client should send a TLS ClientHello");
            while stream.read(&mut buf).await.unwrap() > 0 {}
        });

        let pin = "00".repeat(32);
        let started = Instant::now();
        let err = timeout(
            Duration::from_secs(2),
            open_session_to(
                "127.0.0.1",
                addr.port(),
                "admin",
                "secret",
                true,
                Some(&pin),
                Duration::from_millis(150),
            ),
        )
        .await
        .expect("direct SOL TLS open ignored its deadline")
        .expect_err("stalled TLS peer must not open a session");
        assert!(
            matches!(err, AmtError::Timeout(_)),
            "unexpected error: {err:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        timeout(Duration::from_secs(2), server)
            .await
            .expect("stalled TLS listener task did not finish")
            .unwrap();
    }

    #[tokio::test]
    async fn serial_pump_reassembles_input_and_releases_on_close_or_cancel() {
        timeout(Duration::from_secs(8), async {
            for cancel in [false, true] {
                let (client, mut peer) = tokio::io::duplex(128);
                let (mut read, mut write) = tokio::io::split(client);
                let (tx, mut rx) = mpsc::unbounded_channel();
                let incoming = Mutex::new(VecDeque::new());
                let closed = AtomicBool::new(false);
                let run = pump(
                    &mut read,
                    &mut write,
                    &mut rx,
                    &incoming,
                    &closed,
                    2,
                    vec![0x21, 0],
                );
                let device = async {
                    peer.write_all(&[0; 21]).await.unwrap();
                    let state = cira::build_serial_state(2);
                    let mut response = vec![0; state.len()];
                    peer.read_exact(&mut response).await.unwrap();
                    assert_eq!(response, state);
                    peer.write_all(&[0x2a, 0, 0, 0]).await.unwrap();
                    tokio::task::yield_now().await;
                    peer.write_all(&[
                        0, 0, 0, 0, 2, 0, 65, 66, 0x2b, 0, 0, 0, 0, 0, 0, 0, 0x2a, 0, 0, 0, 0, 0,
                        0, 0, 1, 0, 67,
                    ])
                    .await
                    .unwrap();
                    tx.send(b"hello".to_vec()).unwrap();
                    let expected = cira::build_sol_data(3, b"hello");
                    let mut bytes = vec![0; expected.len()];
                    peer.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(bytes, expected);
                    if cancel {
                        drop(tx);
                        while !closed.load(Ordering::Relaxed) {
                            tokio::task::yield_now().await;
                        }
                    } else {
                        let mut heartbeat = [0; 8];
                        peer.read_exact(&mut heartbeat).await.unwrap();
                        assert_eq!(heartbeat.to_vec(), cira::build_keepalive(4));
                        peer.shutdown().await.unwrap();
                        while !closed.load(Ordering::Relaxed) {
                            tokio::task::yield_now().await;
                        }
                    }
                };
                tokio::join!(run, device);
                assert!(closed.load(Ordering::Relaxed));
                assert_eq!(incoming.into_inner().unwrap(), VecDeque::from(*b"ABC"));
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn sol_rejects_post_handshake_auth_reply_and_bounds_accumulator() {
        let (_client, mut peer) = tokio::io::duplex(64);
        let incoming = Mutex::new(VecDeque::new());
        let mut sequence = 2;
        let mut settings_pending = false;
        let mut keepalive = None;

        // Valid-length AuthReply must still be rejected post-handshake.
        let mut auth = vec![0x14, 0, 0, 0, 4, 0, 0, 0, 0];
        assert!(process_buffer(
            &mut auth,
            &mut peer,
            &incoming,
            &mut sequence,
            &mut settings_pending,
            &mut keepalive,
        )
        .await
        .is_err());

        // Oversized AuthReply (u32::MAX) must fail parse immediately.
        let mut huge_auth = vec![0x14, 1, 0, 0, 4, 0xff, 0xff, 0xff, 0xff];
        assert!(process_buffer(
            &mut huge_auth,
            &mut peer,
            &incoming,
            &mut sequence,
            &mut settings_pending,
            &mut keepalive,
        )
        .await
        .is_err());

        // Oversized initial accumulator must exit pump and mark closed.
        let (client, _device) = tokio::io::duplex(4096);
        let (mut read, mut write) = tokio::io::split(client);
        let (_tx, mut rx) = mpsc::unbounded_channel();
        let closed = AtomicBool::new(false);
        let acc_seed = vec![0x2a; MAX_ACC_BYTES + 1];
        timeout(
            Duration::from_secs(2),
            pump(
                &mut read, &mut write, &mut rx, &incoming, &closed, 2, acc_seed,
            ),
        )
        .await
        .expect("SOL pump did not exit on oversized initial accumulator");
        assert!(closed.load(Ordering::Relaxed));
    }
}

#[cfg(test)]
mod pin_tests {
    #[test]
    fn power_and_serial_accept_the_same_fingerprint_forms() {
        let pin = "aB: ".repeat(31) + "Ab";
        assert_eq!(super::pin_bytes(Some(&pin)).unwrap(), [0xab; 32]);
        for bad in [None, Some("ab"), Some("zz".repeat(32).as_str())] {
            assert!(super::pin_bytes(bad).is_err());
        }
    }
}
