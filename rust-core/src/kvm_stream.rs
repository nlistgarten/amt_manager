//! KVM (keyboard/video/mouse) live streaming over the CIRA redirection port.
//!
//! The legacy [`crate::kvm::start_session`] helper only *registers* a KVM
//! session over WS-MAN; the actual video/input stream rides the binary CIRA
//! protocol on the device's dedicated redirection port (16994 plain /
//! 16995 TLS), implemented in [`crate::cira`]. This module opens that
//! connection directly, runs the RFB conversation of [`crate::rfb`] against
//! it, and keeps decoded desktop frames available for the Flutter side to
//! pull through the FFI surface in [`crate::api`].
//!
//! Each open session gets a `u64` handle. A spawned pump task owns the
//! socket: after the handshake's `0x40` data-transfer-start opener, the
//! device speaks RFB (VNC 3.8). The pump feeds every received byte into the
//! RFB state machine, writes back the messages it produces (version reply,
//! security selection, encoding setup, refresh requests), decodes tiles into
//! a persistent framebuffer, and queues input-event payloads from Dart to
//! the device verbatim.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::cira::{self, Protocol, REDIRECT_PORT, REDIRECT_TLS_PORT};
use crate::rfb::{RfbClient, RfbFrame};
use crate::sol::DuplexStream;
use crate::wsman::AmtError;

/// Maximum number of undecoded stream bytes buffered per session before new
/// data is dropped (protects against a stalled consumer).
const MAX_INCOMING_BYTES: usize = 8 << 20;

/// Registry of open KVM sessions keyed by handle id.
static SESSIONS: LazyLock<Mutex<HashMap<u64, Session>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Monotonic source of session handle ids.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Output produced by feeding KVM device bytes to [`KvmRfbConnection`].
#[derive(Debug, Default)]
pub struct KvmRfbFeed {
    /// Outbound RFB messages to write back to the device, in order.
    pub outbound: Vec<Vec<u8>>,
    /// Decoded desktop snapshots completed by this input.
    pub frames: Vec<RfbFrame>,
}

/// CIRA/RFB adapter shared by direct and relayed KVM sessions.
///
/// The device sends optional leading CIRA keepalives (`0x2B`) and the
/// `0x41` data-transfer-start opener before its RFB stream. This adapter
/// strips only those leading frames, drives [`RfbClient`] over the RFB
/// stream, and returns both outbound RFB messages and decoded snapshots.
/// Direct sessions and the relay therefore use one KVM wire contract.
pub struct KvmRfbConnection {
    rfb: RfbClient,
    kvm_started: bool,
    acc: Vec<u8>,
}

impl KvmRfbConnection {
    /// Create an adapter seeded with bytes read alongside the CIRA
    /// handshake, which may include the `0x41` opener and RFB banner.
    #[must_use]
    pub fn new(initial: Vec<u8>) -> Self {
        Self {
            rfb: RfbClient::new(),
            kvm_started: false,
            acc: initial,
        }
    }

    /// Feed bytes read from the device.
    ///
    /// Returns outbound RFB messages to write back and any decoded desktop
    /// snapshots. Bytes are buffered only until leading CIRA frames are
    /// stripped; after that they go straight to [`RfbClient`].
    ///
    /// # Errors
    ///
    /// Returns a description when the pre-RFB buffer exceeds
    /// [`MAX_INCOMING_BYTES`] before the RFB stream starts.
    pub fn feed(&mut self, data: &[u8]) -> Result<KvmRfbFeed, &'static str> {
        if !self.kvm_started {
            if self.acc.len().saturating_add(data.len()) > MAX_INCOMING_BYTES {
                return Err("pre-RFB buffer saturated");
            }
            self.acc.extend_from_slice(data);
            if !strip_leading_cira(&mut self.acc, &mut self.kvm_started) || self.acc.is_empty() {
                return Ok(KvmRfbFeed::default());
            }
            let pending = std::mem::take(&mut self.acc);
            return Ok(self.push_rfb(&pending));
        }
        Ok(self.push_rfb(data))
    }

    /// Build the periodic refresh message for the device, if streaming.
    #[must_use]
    pub fn poll_refresh(&mut self) -> Option<Vec<u8>> {
        self.rfb.poll_refresh()
    }

    /// Whether the RFB state machine hit a protocol error or was stopped.
    #[must_use]
    pub fn is_dead(&self) -> bool {
        self.rfb.is_dead()
    }

    fn push_rfb(&mut self, data: &[u8]) -> KvmRfbFeed {
        let outbound = self.rfb.feed(data);
        let mut frames = Vec::new();
        while let Some(frame) = self.rfb.next_frame() {
            frames.push(frame);
        }
        KvmRfbFeed { outbound, frames }
    }
}

/// One open KVM session as seen by FFI callers.
pub struct Session {
    /// Decoded desktop snapshots produced by the pump's RFB client.
    frames: Arc<Mutex<VecDeque<RfbFrame>>>,
    /// Command channel feeding input-event payloads to the pump task.
    tx: mpsc::UnboundedSender<Vec<u8>>,
    /// Set when the pump task noticed the socket died or RFB failed.
    closed: Arc<AtomicBool>,
    worker: tokio::task::JoinHandle<()>,
}

impl Session {
    /// Drain all completed frame snapshots.
    fn drain_frames(&self) -> Vec<RfbFrame> {
        self.frames
            .lock()
            .expect("KVM frames lock poisoned")
            .drain(..)
            .collect()
    }

    /// Queue one input-event payload for delivery to the device.
    ///
    /// # Errors
    ///
    /// Returns a string description when the pump task is gone.
    fn write(&self, data: Vec<u8>) -> Result<(), String> {
        self.tx
            .send(data)
            .map_err(|_| "KVM session is closed".to_string())
    }

    /// Whether the background pump observed a disconnect.
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
}

/// Open a KVM session against the device's CIRA redirection port and return
/// its handle id.
///
/// Connects to port 16994 (plain) or 16995 (TLS), runs the full CIRA
/// handshake for the KVM protocol (which sends the `0x40` data-transfer
/// start frame), then starts the RFB conversation and spawns the background
/// pump task. TLS requires a previously approved SHA-256 fingerprint.
/// A mismatch aborts the handshake without retrying over plaintext.
///
/// # Errors
///
/// Propagates transport and authentication failures from the CIRA handshake.
pub async fn open_session(
    host: &str,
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

    let tcp = tokio::net::TcpStream::connect((host, redirect_port))
        .await
        .map_err(|e| AmtError::Auth(format!("redirection connect failed: {e}")))?;

    let mut stream: Box<dyn DuplexStream> = if use_tls {
        let config = crate::sol::build_tls_config(cert_fingerprint.as_deref())?;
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

    let redir = cira::handshake_with(stream.as_mut(), Protocol::Kvm, username, password).await?;

    start_pump(stream, redir)
}

fn start_pump(
    stream: Box<dyn DuplexStream>,
    redir: cira::RedirectionSession,
) -> Result<u64, AmtError> {
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let frames: Arc<Mutex<VecDeque<RfbFrame>>> = Arc::new(Mutex::new(VecDeque::new()));
    let closed = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();

    let pump_frames = Arc::clone(&frames);
    let pump_closed = Arc::clone(&closed);
    let worker = tokio::spawn(async move {
        // Boxed to keep the spawned future small (clippy::large_futures).
        Box::pin(pump(
            &mut read_half,
            &mut write_half,
            &mut rx,
            &pump_frames,
            redir.buffered,
        ))
        .await;
        // Every pump exit, including a failed input write, must wake the UI.
        pump_closed.store(true, Ordering::Relaxed);
    });

    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    SESSIONS
        .lock()
        .map_err(|_| AmtError::Auth("KVM session registry poisoned".to_string()))?
        .insert(
            id,
            Session {
                frames,
                tx,
                closed,
                worker,
            },
        );
    Ok(id)
}

/// Background pump: drives the RFB conversation over the socket.
///
/// Device bytes go into [`RfbClient`]; every message the client produces
/// (version reply, security selection, share flag, `SetEncodings` /
/// `SetPixelFormat`, refresh requests) is written back verbatim. Decoded
/// desktop snapshots land in `frames` for Dart to pull. Input payloads
/// arriving on `rx` are RFB key/pointer messages and go to the device as-is.
///
/// `initial` seeds the accumulator with bytes that arrived alongside the
/// handshake replies — frequently the `0x41` data-transfer-start opener and
/// the first RFB version string.
async fn pump<R, W>(
    read_half: &mut R,
    write_half: &mut W,
    rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
    frames: &Mutex<VecDeque<RfbFrame>>,
    initial: Vec<u8>,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut connection = KvmRfbConnection::new(initial);
    let mut buf = [0u8; 16384];

    // Drain whatever arrived alongside the handshake through the shared
    // CIRA/RFB adapter before waiting on the socket.
    if !apply_feed(&mut connection, &[], write_half, frames).await {
        return;
    }

    // Periodic full-screen refresh: AMT only pushes updates when the
    // desktop changes, so a static screen would otherwise freeze the
    // viewer after the first frames. One request per second is cheap
    // (the device ignores it while nothing changed) and keeps the
    // display in sync.
    let mut refresh_ticker = tokio::time::interval(std::time::Duration::from_secs(1));
    refresh_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            read = read_half.read(&mut buf) => {
                match read {
                    Ok(0) => {
                        log::info!("KVM: device closed the redirection connection");
                        return;
                    }
                    Err(err) => {
                        log::warn!("KVM: read failed: {err}");
                        return;
                    }
                    Ok(n) => {
                        if !apply_feed(&mut connection, &buf[..n], write_half, frames).await {
                            return;
                        }
                    }
                }
            }
            cmd = rx.recv() => {
                let Some(data) = cmd else {
                    return;
                };
                if write_half.write_all(&data).await.is_err() {
                    log::warn!("KVM: failed to send input event");
                    return;
                }
            }
            _ = refresh_ticker.tick() => {
                if let Some(msg) = connection.poll_refresh() {
                    if write_half.write_all(&msg).await.is_err() {
                        log::warn!("KVM: failed to send refresh request");
                        return;
                    }
                }
            }
        }
    }
}

/// Feed device bytes through the shared adapter and flush its output.
async fn apply_feed<W>(
    connection: &mut KvmRfbConnection,
    data: &[u8],
    write_half: &mut W,
    frames: &Mutex<VecDeque<RfbFrame>>,
) -> bool
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let feed = match connection.feed(data) {
        Ok(feed) => feed,
        Err(err) => {
            log::warn!("KVM: {err}; closing");
            return false;
        }
    };
    for message in feed.outbound {
        if write_half.write_all(&message).await.is_err() {
            log::warn!("KVM: failed to send RFB negotiation message");
            return false;
        }
    }
    for frame in feed.frames {
        let mut queue = frames.lock().expect("KVM frames lock poisoned");
        if queue.len() < 4 {
            queue.push_back(frame);
        }
    }
    if connection.is_dead() {
        log::info!("KVM: RFB session ended");
        return false;
    }
    true
}

/// Strip leading CIRA server frames before the raw RFB stream begins.
///
/// Retains partial `< 8`-byte `0x41`/`0x2B` headers in `acc` and returns
/// `false` until complete. Once `0x41` (`OP_KVM_DATA_START`) or any non-CIRA
/// byte (e.g. `b'R'` of `RFB 003.008\n`) is seen, `kvm_started` is set to
/// `true` and all subsequent bytes are passed straight to [`RfbClient`].
fn strip_leading_cira(acc: &mut Vec<u8>, kvm_started: &mut bool) -> bool {
    if *kvm_started {
        return true;
    }
    while !acc.is_empty() {
        match acc[0] {
            crate::cira::OP_KVM_DATA_START => {
                if acc.len() < 8 {
                    return false;
                }
                acc.drain(..8);
                *kvm_started = true;
                return true;
            }
            crate::cira::OP_SERVER_KEEPALIVE => {
                if acc.len() < 8 {
                    return false;
                }
                acc.drain(..8);
            }
            _ => {
                *kvm_started = true;
                return true;
            }
        }
    }
    false
}

/// Drain all decoded frame snapshots received since the last call.
///
/// # Errors
///
/// Returns a string description when the session id is unknown or the
/// session registry lock is poisoned.
pub fn read(session_id: u64) -> Result<Vec<RfbFrame>, String> {
    let sessions = SESSIONS.lock().map_err(|e| e.to_string())?;
    let session = sessions
        .get(&session_id)
        .ok_or_else(|| format!("unknown KVM session {session_id}"))?;
    Ok(session.drain_frames())
}

/// Send one input-event payload (RFB-encoded keyboard/mouse message) to the
/// device.
///
/// # Errors
///
/// Returns a string description when the session id is unknown, the session
/// is closed, or the session registry lock is poisoned.
pub fn write(session_id: u64, data: Vec<u8>) -> Result<(), String> {
    let sessions = SESSIONS.lock().map_err(|e| e.to_string())?;
    let session = sessions
        .get(&session_id)
        .ok_or_else(|| format!("unknown KVM session {session_id}"))?;
    session.write(data)
}

/// Close a KVM session and free its resources.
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
        .ok_or_else(|| format!("unknown KVM session {session_id}"))?;
    Ok(session.is_closed())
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

    #[tokio::test]
    async fn direct_pump_delivers_consecutive_input_messages_before_close() {
        // Simulate a 640x360 server after the CIRA opener. Keep the peer open
        // while draining the channel, as happens on Stop or Reconnect.
        let mut initial = b"RFB 003.008\n".to_vec();
        initial.extend_from_slice(&[1, 1, 0, 0, 0, 0]);
        initial.extend_from_slice(&[2, 128, 1, 104, 8, 8, 0, 1, 0, 7, 0, 7, 0, 3, 5, 2]);
        initial.extend_from_slice(&[0; 8]);
        let mut protocol = RfbClient::new();
        let negotiation = protocol.feed(&initial).concat();
        let (client, _peer) = tokio::io::duplex(1024);
        let (mut reader, _) = tokio::io::split(client);
        let mut wire = Vec::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let click = vec![5, 1, 1, 64, 0, 180];
        let release = vec![5, 0, 1, 64, 0, 180];
        let enter = vec![4, 1, 0, 0, 0, 0, 255, 13];
        for message in [&click, &release, &enter] {
            tx.send(message.clone()).unwrap();
        }
        drop(tx);
        let frames = Mutex::new(VecDeque::new());
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            Box::pin(pump(&mut reader, &mut wire, &mut rx, &frames, initial)),
        )
        .await
        .expect("pump did not exit after the session was closed");
        let mut remaining = wire.strip_prefix(negotiation.as_slice()).unwrap();
        // A refresh may win the select between two queued inputs.
        let mut refresh = protocol.poll_refresh().unwrap();
        for packet in [click, release, enter] {
            while let Some(rest) = remaining.strip_prefix(refresh.as_slice()) {
                remaining = rest;
                refresh = protocol.poll_refresh().unwrap();
            }
            remaining = remaining.strip_prefix(packet.as_slice()).unwrap();
        }
    }

    #[test]
    fn strip_leading_cira_preserves_split_headers_and_post_start_bytes() {
        let mut started = false;
        let mut acc = vec![crate::cira::OP_KVM_DATA_START, 0, 0];
        assert!(!strip_leading_cira(&mut acc, &mut started));
        assert!(!started);
        assert_eq!(acc.len(), 3, "partial header must be preserved");

        acc.extend_from_slice(&[0, 0, 0, 0, 0]);
        acc.extend_from_slice(b"RFB 003.008\n");
        assert!(strip_leading_cira(&mut acc, &mut started));
        assert!(started);
        assert_eq!(acc, b"RFB 003.008\n");

        // Once started, raw RFB bytes equal to 0x41 or 0x2B stay untouched.
        let mut raw = vec![crate::cira::OP_KVM_DATA_START, 0x11, 0x22];
        assert!(strip_leading_cira(&mut raw, &mut started));
        assert_eq!(raw, vec![crate::cira::OP_KVM_DATA_START, 0x11, 0x22]);

        let mut keepalive_like = vec![crate::cira::OP_SERVER_KEEPALIVE, 1, 2, 3, 4, 5, 6, 7, 8];
        assert!(strip_leading_cira(&mut keepalive_like, &mut started));
        assert_eq!(
            keepalive_like,
            vec![crate::cira::OP_SERVER_KEEPALIVE, 1, 2, 3, 4, 5, 6, 7, 8]
        );

        // Split OP_SERVER_KEEPALIVE before OP_KVM_DATA_START stays intact.
        let mut started2 = false;
        let mut split = vec![crate::cira::OP_SERVER_KEEPALIVE, 0, 0];
        assert!(!strip_leading_cira(&mut split, &mut started2));
        assert!(!started2);
        assert_eq!(split.len(), 3);
        split.extend_from_slice(&[0, 0, 0, 0, 0]);
        split.extend_from_slice(&[crate::cira::OP_KVM_DATA_START, 0, 0, 0, 0, 0, 0, 0]);
        split.extend_from_slice(b"RFB 003.008\n");
        assert!(strip_leading_cira(&mut split, &mut started2));
        assert!(started2);
        assert_eq!(split, b"RFB 003.008\n");
    }

    #[test]
    fn shared_connection_strips_cira_and_decodes_rfb_frame() {
        let keepalive = [crate::cira::OP_SERVER_KEEPALIVE, 0, 0, 0, 0, 0, 0, 0];
        let opener = [crate::cira::OP_KVM_DATA_START, 0, 0, 0, 0, 0, 0, 0];
        let mut initial = keepalive.to_vec();
        initial.extend_from_slice(&opener[..3]);
        let mut connection = KvmRfbConnection::new(initial);

        // Partial CIRA headers stay buffered without reaching RFB.
        let feed = connection.feed(&[]).unwrap();
        assert_eq!(feed.outbound, Vec::<Vec<u8>>::new());
        assert_eq!(feed.frames.len(), 0);
        let feed = connection.feed(&opener[3..]).unwrap();
        assert_eq!(feed.outbound, Vec::<Vec<u8>>::new());
        assert_eq!(feed.frames.len(), 0);

        // The RFB banner may arrive split across reads.
        let feed = connection.feed(b"RFB 003.").unwrap();
        assert_eq!(feed.outbound, Vec::<Vec<u8>>::new());
        let feed = connection.feed(b"008\n").unwrap();
        assert_eq!(feed.outbound, vec![b"RFB 003.008\n".to_vec()]);

        // Security types (None + unknown), SecurityResult, then ServerInit.
        let feed = connection.feed(&[2, 1, 128]).unwrap();
        assert_eq!(feed.outbound, vec![vec![1]]);
        let feed = connection.feed(&[0, 0, 0, 0]).unwrap();
        assert_eq!(feed.outbound, vec![vec![1]]);
        let server_init = [
            &[0, 2, 0, 1][..],
            &[8, 8, 0, 1][..],
            &7u16.to_be_bytes()[..],
            &7u16.to_be_bytes()[..],
            &3u16.to_be_bytes()[..],
            &[5, 2, 0, 0, 0, 0, 0, 0, 0, 0][..],
        ]
        .concat();
        let feed = connection.feed(&server_init).unwrap();
        assert_eq!(feed.outbound.len(), 3, "SetEncodings, SetPixelFormat, FUR");
        assert_eq!(feed.outbound[0].len(), 16);
        assert_eq!(feed.outbound[1].len(), 20);
        assert_eq!(feed.outbound[2].len(), 10);
        assert_eq!(feed.frames.len(), 0);

        // One 2x1 RAW tile with RGB332 red and green pixels.
        let mut update = vec![0u8, 0, 0, 1];
        update.extend_from_slice(&[0, 0, 0, 0, 0, 2, 0, 1]);
        update.extend_from_slice(&[0, 0, 0, 0]);
        update.extend_from_slice(&[0xe0, 0x1c]);
        let feed = connection.feed(&update).unwrap();
        assert_eq!(feed.frames.len(), 1);
        let frame = &feed.frames[0];
        assert_eq!((frame.width, frame.height), (2, 1));
        assert_eq!(frame.sequence, 1);
        assert_eq!(frame.rgba, vec![0xe0, 0, 0, 0xff, 0, 0xe0, 0, 0xff]);
        assert_eq!(feed.outbound.len(), 1, "automatic incremental refresh");
        assert_eq!(feed.outbound[0].len(), 10);
        assert!(!connection.is_dead());
        assert!(connection.poll_refresh().is_some());
    }

    #[test]
    fn shared_connection_caps_pre_rfb_buffer_and_rejects_protocol_errors() {
        let mut connection = KvmRfbConnection::new(Vec::new());
        connection.acc.resize(MAX_INCOMING_BYTES, 0);
        let error = connection.feed(&[0]).unwrap_err();
        assert!(error.contains("saturated"));

        let mut connection = KvmRfbConnection::new(b"RFB 003.008\n".to_vec());
        let feed = connection.feed(&[]).unwrap();
        assert!(!connection.is_dead());
        assert_eq!(feed.outbound.len(), 1);
        connection.feed(&[2, 1, 128]).unwrap();
        connection.feed(&[0, 0, 0, 0]).unwrap();
        let server_init = [
            &[0, 2, 0, 1][..],
            &[8, 8, 0, 1][..],
            &7u16.to_be_bytes()[..],
            &7u16.to_be_bytes()[..],
            &3u16.to_be_bytes()[..],
            &[5, 2, 0, 0, 0, 0, 0, 0, 0, 0][..],
        ]
        .concat();
        connection.feed(&server_init).unwrap();
        connection.feed(&[0x7f]).unwrap();
        assert!(connection.is_dead());
    }
}
