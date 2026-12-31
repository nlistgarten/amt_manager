//! Intel AMT CIRA redirection protocol (ports 16994 / 16995).
//!
//! KVM, SOL and IDER do **not** ride the WS-MAN port. The device exposes a
//! dedicated "redirection" TCP port — 16994 for plain connections, 16995 for
//! TLS — that speaks a small binary framing protocol (CIRA). A session is
//! opened with `StartRedirectionSession`, authenticated with an HTTP-Digest
//! style challenge/response, then carries muxed payload frames.
//!
//! Wire formats in this module were extracted from the vendored original
//! MeshCommander transport (`old_meshcommander/amt-redir-node-0.1.0.js`) and
//! have not been verified against real hardware.
//!
//! Message map (client → server):
//! * [`OP_START_SESSION`] `0x10` — open a session for a protocol/tag
//! * [`OP_AUTHENTICATE`] `0x13` — auth method query / digest exchange
//! * [`OP_SOL_SETTINGS`] `0x20` — SOL serial settings (SOL only)
//! * [`OP_SOL_DATA`] `0x28` — SOL keystrokes/data
//! * [`OP_KEEPALIVE`] `0x2B` — periodic keepalive (SOL, every ~2 s)
//! * [`OP_KVM_START`] `0x40` — begin KVM data transfer
//!
//! Server → client messages handled by [`ServerMessage::parse`]:
//! `0x11` start reply, `0x14` auth reply, `0x21` settings response,
//! `0x29` serial settings, `0x2A` incoming display/SOL data, `0x2B`
//! keepalive, `0x41` KVM data-transfer-start, `0xF0` recording notice.

use std::io;

use md5::{Digest as Md5Digest, Md5};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::wsman::AmtError;

// ============================================================================
// Constants
// ============================================================================

/// Plain-text AMT redirection port.
pub const REDIRECT_PORT: u16 = 16994;
/// TLS AMT redirection port.
pub const REDIRECT_TLS_PORT: u16 = 16995;

/// Authentication URI used by the digest exchange.
pub const AUTH_URI: &str = "/RedirectionService";
/// Digest nonce-count sent by the original client.
const SNC: &str = "00000002";

/// Client → server opcodes.
pub const OP_START_SESSION: u8 = 0x10;
pub const OP_AUTHENTICATE: u8 = 0x13;
pub const OP_SOL_SETTINGS: u8 = 0x20;
pub const OP_SOL_DATA: u8 = 0x28;
pub const OP_KEEPALIVE: u8 = 0x2B;
pub const OP_KVM_START: u8 = 0x40;
/// `SetSerialState` — sent by the original client right after the device's
/// settings response (`0x21`) to finalize the SOL session.
pub const OP_SERIAL_STATE: u8 = 0x27;

/// Server → client opcodes.
pub const OP_START_REPLY: u8 = 0x11;
pub const OP_AUTH_REPLY: u8 = 0x14;
pub const OP_SETTINGS_RESPONSE: u8 = 0x21;
pub const OP_SERIAL_SETTINGS: u8 = 0x29;
pub const OP_INCOMING_DATA: u8 = 0x2A;
pub const OP_SERVER_KEEPALIVE: u8 = 0x2B;
pub const OP_KVM_DATA_START: u8 = 0x41;
pub const OP_RECORDING_NOTICE: u8 = 0xF0;

/// Status codes carried in replies.
pub const STATUS_SUCCESS: u8 = 0;
pub const STATUS_BUSY: u8 = 2;
pub const STATUS_UNSUPPORTED: u8 = 3;
pub const STATUS_ERROR: u8 = 0xFF;

/// Auth method identifiers offered by the device in an auth-methods list.
pub const AUTH_METHOD_BASIC: u8 = 1;
pub const AUTH_METHOD_KERBEROS: u8 = 2;
pub const AUTH_METHOD_DIGEST_LEGACY: u8 = 3;
pub const AUTH_METHOD_DIGEST_CNONCE: u8 = 4;

/// Which redirection protocol to negotiate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Serial-over-LAN.
    Sol,
    /// Keyboard/video/mouse redirection.
    Kvm,
    /// IDE redirection.
    Ider,
}

impl Protocol {
    /// `(protocol byte, 4-char tag)` pair sent inside `StartRedirectionSession`.
    fn wire(self) -> (u8, [u8; 4]) {
        match self {
            Self::Sol => (0x00, *b"SOL "),
            Self::Kvm => (0x01, *b"KVMR"),
            Self::Ider => (0x00, *b"IDER"),
        }
    }
}

// ============================================================================
// Encoding helpers
// ============================================================================

fn push_u32_le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u16_le(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Length-prefixed string field: one length byte followed by raw bytes.
fn push_len_prefixed(out: &mut Vec<u8>, value: &[u8]) {
    out.push(u8::try_from(value.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(value);
}

const MD5_HEX: &[u8; 16] = b"0123456789abcdef";

fn md5_hex(input: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(32);
    for byte in digest {
        out.push(MD5_HEX[(byte >> 4) as usize] as char);
        out.push(MD5_HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn random_hex(len: usize) -> String {
    let mut bytes = vec![0u8; len.div_ceil(2)];
    rand::rng().fill_bytes(&mut bytes);
    let hex = {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in &bytes {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
        }
        s
    };
    hex[..len].to_string()
}

// ============================================================================
// Message builders (client → server)
// ============================================================================

/// `StartRedirectionSession` — selects the protocol via its 4-char tag.
#[must_use]
pub fn build_start_session(protocol: Protocol) -> Vec<u8> {
    let (proto_byte, tag) = protocol.wire();
    let mut out = Vec::with_capacity(8);
    out.push(OP_START_SESSION);
    out.push(proto_byte);
    out.push(0x00);
    out.push(0x00);
    out.extend_from_slice(&tag);
    out
}

/// Query the device for its supported authentication methods.
#[must_use]
pub fn build_auth_query_methods() -> Vec<u8> {
    vec![OP_AUTHENTICATE, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// Query for a digest challenge using auth type 4 (digest with cnonce).
///
/// Layout after the opcode: `u32le(total) || u8(userlen) user || 0x00 0x00 ||
/// u8(urilen) uri || 0x00 0x00 0x00 0x00`.
#[must_use]
pub fn build_auth_query_digest(username: &str) -> Vec<u8> {
    let user = username.as_bytes();
    let uri = AUTH_URI.as_bytes();
    let total = u32::try_from(user.len() + uri.len() + 8).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(9 + user.len() + uri.len());
    out.push(OP_AUTHENTICATE);
    out.extend_from_slice(&[0, 0, 0, AUTH_METHOD_DIGEST_CNONCE]);
    push_u32_le(&mut out, total);
    push_len_prefixed(&mut out, user);
    out.extend_from_slice(&[0x00, 0x00]);
    push_len_prefixed(&mut out, uri);
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    out
}

/// Response carrying the computed digest credentials.
///
/// Layout after the opcode: `u32le(total) || u8len user || u8len realm ||
/// u8len nonce || u8len uri || u8len cnonce || u8len snc || u8len digest ||
/// (u8len qop when auth_type == 4)`.
pub fn build_auth_response(
    auth_type: u8,
    username: &str,
    password: &str,
    realm: &str,
    nonce: &str,
    cnonce: &str,
    qop: Option<&str>,
) -> Vec<u8> {
    let user = username.as_bytes();
    let realm_b = realm.as_bytes();
    let nonce_b = nonce.as_bytes();
    let uri = AUTH_URI.as_bytes();
    let cnonce_b = cnonce.as_bytes();
    let snc = SNC.as_bytes();
    let digest = compute_digest(username, password, realm, nonce, cnonce, qop);
    let digest_b = digest.as_bytes();
    let qop_b = qop.map(str::as_bytes);

    // Total = sum of field lengths + 7 (+ qop.len + 1 for type 4), matching
    // the original client byte-for-byte.
    let mut total = user.len()
        + realm_b.len()
        + nonce_b.len()
        + uri.len()
        + cnonce_b.len()
        + snc.len()
        + digest_b.len()
        + 7;
    if let Some(q) = qop_b {
        total += q.len() + 1;
    }
    let total = u32::try_from(total).unwrap_or(u32::MAX);

    let mut out = Vec::with_capacity(9 + total as usize);
    // Header mirrors the original client: `chr(0x13, 0, 0, 0, authType)`
    // followed by the u32 length — a 9-byte header before the field blob.
    out.push(OP_AUTHENTICATE);
    out.extend_from_slice(&[0, 0, 0]);
    out.push(auth_type);
    push_u32_le(&mut out, total);
    push_len_prefixed(&mut out, user);
    push_len_prefixed(&mut out, realm_b);
    push_len_prefixed(&mut out, nonce_b);
    push_len_prefixed(&mut out, uri);
    push_len_prefixed(&mut out, cnonce_b);
    push_len_prefixed(&mut out, snc);
    push_len_prefixed(&mut out, digest_b);
    if let Some(q) = qop_b {
        push_len_prefixed(&mut out, q);
    }
    out
}

/// Compute the AMT CIRA digest:
/// `md5( md5(user:realm:pass) : nonce : extra : md5("POST:" + uri) )` where
/// `extra = "<snc>:<cnonce>:<qop>:"` for auth type 4 and empty otherwise.
#[must_use]
pub fn compute_digest(
    username: &str,
    password: &str,
    realm: &str,
    nonce: &str,
    cnonce: &str,
    qop: Option<&str>,
) -> String {
    let ha1 = md5_hex(format!("{username}:{realm}:{password}").as_bytes());
    let ha2 = md5_hex(format!("POST:{AUTH_URI}").as_bytes());
    let extra = match qop {
        Some(q) => format!("{SNC}:{cnonce}:{q}:"),
        None => String::new(),
    };
    md5_hex(format!("{ha1}:{nonce}:{extra}{ha2}").as_bytes())
}

/// Generate a fresh 32-hex-char client nonce.
#[must_use]
pub fn generate_cnonce() -> String {
    random_hex(32)
}

/// SOL serial settings frame (`SetSerialSettings`).
///
/// Values mirror the original client: large TX buffer, short timeouts, no
/// heartbeat (the client sends explicit keepalives instead).
#[must_use]
pub fn build_sol_settings(sequence: u32) -> Vec<u8> {
    const MAX_TX_BUFFER: u16 = 10000;
    const TX_TIMEOUT: u16 = 100;
    const TX_OVERFLOW_TIMEOUT: u16 = 0;
    const RX_TIMEOUT: u16 = 10000;
    const RX_FLUSH_TIMEOUT: u16 = 100;
    const HEARTBEAT: u16 = 0;

    // Header is opcode + 3 reserved bytes + u32 sequence = 8 bytes, then the
    // six u16 settings and a trailing u32 (23 bytes total).
    let mut out = Vec::with_capacity(23);
    out.push(OP_SOL_SETTINGS);
    out.extend_from_slice(&[0, 0, 0]);
    push_u32_le(&mut out, sequence);
    push_u16_le(&mut out, MAX_TX_BUFFER);
    push_u16_le(&mut out, TX_TIMEOUT);
    push_u16_le(&mut out, TX_OVERFLOW_TIMEOUT);
    push_u16_le(&mut out, RX_TIMEOUT);
    push_u16_le(&mut out, RX_FLUSH_TIMEOUT);
    push_u16_le(&mut out, HEARTBEAT);
    push_u32_le(&mut out, 0);
    out
}

/// SOL data frame wrapping serial bytes typed by the user.
#[must_use]
pub fn build_sol_data(sequence: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + data.len());
    out.push(OP_SOL_DATA);
    out.extend_from_slice(&[0, 0, 0]);
    push_u32_le(&mut out, sequence);
    push_u16_le(&mut out, u16::try_from(data.len()).unwrap_or(u16::MAX));
    out.extend_from_slice(data);
    out
}

/// Keepalive frame; the original client sends one every 2 seconds during SOL.
#[must_use]
pub fn build_keepalive(sequence: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.push(OP_KEEPALIVE);
    out.extend_from_slice(&[0, 0, 0]);
    push_u32_le(&mut out, sequence);
    out
}

/// KVM "start data transfer" frame sent right after authentication.
#[must_use]
pub fn build_kvm_start() -> Vec<u8> {
    vec![OP_KVM_START, 0, 0, 0, 0, 0, 0, 0]
}

/// `SetSerialState` frame (`0x27`) sent after the device acknowledges the
/// SOL settings (`0x21`). The original client sends a fixed payload of
/// `00 00 1B 00 00 00` (14 bytes total).
#[must_use]
pub fn build_serial_state(sequence: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(14);
    out.push(OP_SERIAL_STATE);
    out.extend_from_slice(&[0, 0, 0]);
    push_u32_le(&mut out, sequence);
    out.extend_from_slice(&[0x00, 0x00, 0x1B, 0x00, 0x00, 0x00]);
    out
}

// ============================================================================
// Server message parsing
// ============================================================================

/// A parsed server → client redirection message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMessage {
    /// `StartRedirectionSessionReply`; `status` is one of the `STATUS_*` codes.
    StartReply { status: u8 },
    /// `AuthenticateSessionReply`.
    ///
    /// * `status == 0` — authentication succeeded.
    /// * `status == 1 && auth_type == 0` — `methods` lists supported auth
    ///   methods (see `AUTH_METHOD_*`).
    /// * `status == 1 && (auth_type == 3 | 4)` — digest challenge; `qop` is
    ///   present only for auth type 4.
    AuthReply {
        status: u8,
        auth_type: u8,
        methods: Vec<u8>,
        realm: String,
        nonce: String,
        qop: Option<String>,
    },
    /// Response to the SOL settings frame — the session is established.
    SettingsResponse,
    /// Serial settings notification (baud rate etc.).
    SerialSettings,
    /// Incoming SOL/display payload.
    IncomingData(Vec<u8>),
    /// Server keepalive.
    KeepAlive,
    /// KVM data-transfer-start; any trailing bytes are KVM stream data.
    KvmDataStart(Vec<u8>),
    /// The device announced it is recording the session.
    RecordingNotice,
    /// An opcode this implementation does not know about.
    Unknown(u8),
}

/// Maximum allowed length of `OP_AUTH_REPLY` payload.
const MAX_AUTH_DATA_LEN: usize = 4096;

/// Maximum buffered bytes allowed during the CIRA handshake.
const MAX_HANDSHAKE_ACC_BYTES: usize = 64 * 1024;

/// Maximum authentication challenge rounds permitted per handshake.
const MAX_AUTH_ROUNDS: usize = 4;

impl ServerMessage {
    /// Parse exactly one framed message from `buf`.
    ///
    /// Returns the number of bytes consumed. When more data is needed than
    /// `buf` holds, returns `Ok(0)` so the caller can accumulate more bytes.
    ///
    /// # Errors
    ///
    /// Propagates any I/O error surfaced by the underlying buffer handling;
    /// in practice this parser never fails on well-formed input slices.
    pub fn parse(buf: &[u8]) -> io::Result<(usize, Option<Self>)> {
        let Some((&opcode, _rest)) = buf.split_first() else {
            return Ok((0, None));
        };
        match opcode {
            OP_START_REPLY => Ok(Self::parse_start_reply(buf)),
            OP_AUTH_REPLY => Self::parse_auth_reply(buf),
            OP_SETTINGS_RESPONSE => {
                if buf.len() < 23 {
                    return Ok((0, None));
                }
                Ok((23, Some(Self::SettingsResponse)))
            }
            OP_SERIAL_SETTINGS => {
                if buf.len() < 10 {
                    return Ok((0, None));
                }
                Ok((10, Some(Self::SerialSettings)))
            }
            OP_INCOMING_DATA => {
                if buf.len() < 10 {
                    return Ok((0, None));
                }
                // Matches the original client: `cs = 10 + (accArray[9] << 8)
                // + accArray[8]`, payload = slice(10, cs). So the u16 LE
                // length sits at offsets 8..9 and the payload starts at 10.
                let payload_len = u16::from_le_bytes([buf[8], buf[9]]) as usize;
                let total = 10usize
                    .checked_add(payload_len)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "frame overflow"))?;
                if buf.len() < total {
                    return Ok((0, None));
                }
                Ok((total, Some(Self::IncomingData(buf[10..total].to_vec()))))
            }
            OP_SERVER_KEEPALIVE => {
                if buf.len() < 8 {
                    return Ok((0, None));
                }
                Ok((8, Some(Self::KeepAlive)))
            }
            OP_KVM_DATA_START => {
                if buf.len() < 8 {
                    return Ok((0, None));
                }
                Ok((buf.len(), Some(Self::KvmDataStart(buf[8..].to_vec()))))
            }
            OP_RECORDING_NOTICE => Ok((1, Some(Self::RecordingNotice))),
            other => Ok((1, Some(Self::Unknown(other)))),
        }
    }
}

impl ServerMessage {
    fn parse_start_reply(buf: &[u8]) -> (usize, Option<Self>) {
        // The original client requires 4 bytes before reading the status.
        if buf.len() < 4 {
            return (0, None);
        }
        let status = buf[1];
        if status != STATUS_SUCCESS {
            // Non-success statuses are actionable from the first two bytes
            // (opcode + status), matching the original client.
            return (2, Some(Self::StartReply { status }));
        }
        if buf.len() < 13 {
            return (0, None);
        }
        let oem_len = buf[12] as usize;
        let total = 13 + oem_len;
        if buf.len() < total {
            return (0, None);
        }
        (total, Some(Self::StartReply { status }))
    }

    fn parse_auth_reply(buf: &[u8]) -> io::Result<(usize, Option<Self>)> {
        // Header is 9 bytes; a success reply carries zero-length auth data,
        // so the minimum complete frame is exactly 9 bytes. The `total`
        // check below handles truncated auth data.
        if buf.len() < 9 {
            return Ok((0, None));
        }
        // Mirror of the original client's reads: status @1, authType @4,
        // u32 authDataLen @5..8, authData starts at offset 9.
        let raw_len = u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]);
        let auth_data_len = usize::try_from(raw_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "auth_data_len overflow"))?;
        if auth_data_len > MAX_AUTH_DATA_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "auth_data_len exceeds maximum",
            ));
        }
        let total = 9usize.checked_add(auth_data_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "auth frame length overflow")
        })?;
        if buf.len() < total {
            return Ok((0, None));
        }
        let status = buf[1];
        let auth_type = buf[4];
        let auth_data = &buf[9..total];
        let msg = if auth_type == 0 {
            Self::AuthReply {
                status,
                auth_type,
                methods: auth_data.to_vec(),
                realm: String::new(),
                nonce: String::new(),
                qop: None,
            }
        } else {
            // TLV sequence: each field is u8 length + bytes.
            let read_field = |cursor: &mut usize| -> Option<Vec<u8>> {
                let len = *auth_data.get(*cursor)? as usize;
                *cursor += 1;
                let end = cursor.checked_add(len)?;
                let field = auth_data.get(*cursor..end)?.to_vec();
                *cursor = end;
                Some(field)
            };
            let mut cur = 0usize;
            let field_text = |cursor: &mut usize| {
                read_field(cursor)
                    .map_or_else(String::new, |v| String::from_utf8_lossy(&v).into_owned())
            };
            let realm = field_text(&mut cur);
            let nonce = field_text(&mut cur);
            let qop = if auth_type == AUTH_METHOD_DIGEST_CNONCE {
                read_field(&mut cur).map(|v| String::from_utf8_lossy(&v).into_owned())
            } else {
                None
            };
            Self::AuthReply {
                status,
                auth_type,
                methods: Vec::new(),
                realm,
                nonce,
                qop,
            }
        };
        Ok((total, Some(msg)))
    }
}

// ============================================================================
// Handshake driver
// ============================================================================

/// Outcome of a successful handshake.
#[derive(Debug)]
pub struct RedirectionSession {
    /// Monotonic frame sequence number (starts at 1, like the original).
    pub sequence: u32,
    /// Bytes already read from the device beyond the handshake messages —
    /// e.g. the SOL settings response (`0x21`) or KVM data that arrived in
    /// the same TCP segment as the final auth reply. The caller must feed
    /// these through [`ServerMessage::parse`] before reading the socket.
    pub buffered: Vec<u8>,
}

impl RedirectionSession {
    /// Take the next complete message from the buffered tail, if any.
    ///
    /// # Errors
    ///
    /// Propagates parse errors from [`ServerMessage::parse`].
    pub fn next_buffered_message(&mut self) -> io::Result<Option<ServerMessage>> {
        let (consumed, msg) = ServerMessage::parse(&self.buffered)?;
        if consumed > 0 {
            self.buffered.drain(..consumed);
        }
        Ok(msg)
    }
}

/// Run the full CIRA handshake over an established TCP connection.
///
/// Convenience wrapper around [`handshake_with`] for plain-TCP devices on
/// port 16994. For TLS (port 16995), wrap the `tokio_rustls` stream and call
/// [`handshake_with`] directly.
///
/// # Errors
///
/// Propagates errors from [`handshake_with`].
pub async fn handshake(
    stream: &mut TcpStream,
    protocol: Protocol,
    username: &str,
    password: &str,
) -> Result<RedirectionSession, AmtError> {
    handshake_with(stream, protocol, username, password).await
}

/// Run the full CIRA handshake over any established bidirectional stream.
///
/// Performs `StartRedirectionSession`, then the digest-with-cnonce auth
/// exchange (falling back to legacy digest when the device does not offer
/// cnonce support), and finally the protocol-specific opener:
/// * SOL: sends the serial-settings frame.
/// * KVM: sends the data-transfer-start frame.
/// * IDER: nothing — raw forwarding begins immediately.
///
/// On success the returned [`RedirectionSession`] carries the sequence state
/// the caller needs for SOL keepalive frames plus any bytes the device sent
/// alongside the handshake replies.
///
/// # Errors
///
/// Returns [`AmtError::NotAmt`] when the device closes the connection or
/// rejects the session start, [`AmtError::Auth`] on transport failures or a
/// rejected/unsupported authentication exchange.
pub async fn handshake_with<S>(
    stream: &mut S,
    protocol: Protocol,
    username: &str,
    password: &str,
) -> Result<RedirectionSession, AmtError>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut acc: Vec<u8> = Vec::new();
    wait_for_start_reply(stream, protocol, &mut acc).await?;
    authenticate(stream, username, password, &mut acc).await?;

    // --- Protocol-specific opener -------------------------------------------
    let mut sequence = 1u32;
    match protocol {
        Protocol::Sol => {
            stream
                .write_all(&build_sol_settings(sequence))
                .await
                .map_err(|e| io_error(&e))?;
            sequence += 1;
        }
        Protocol::Kvm => {
            stream
                .write_all(&build_kvm_start())
                .await
                .map_err(|e| io_error(&e))?;
        }
        Protocol::Ider => {}
    }

    Ok(RedirectionSession {
        sequence,
        buffered: acc,
    })
}

/// Send `StartRedirectionSession` and wait for its reply.
async fn wait_for_start_reply<S>(
    stream: &mut S,
    protocol: Protocol,
    acc: &mut Vec<u8>,
) -> Result<(), AmtError>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    stream
        .write_all(&build_start_session(protocol))
        .await
        .map_err(|e| io_error(&e))?;
    let mut chunk = [0u8; 4096];

    // --- Wait for StartRedirectionSessionReply -----------------------------
    loop {
        while let Some(msg) = take_message(acc).map_err(|e| io_error(&e))? {
            match msg {
                ServerMessage::StartReply { status } if status == STATUS_SUCCESS => return Ok(()),
                ServerMessage::StartReply { status } => {
                    return Err(AmtError::NotAmt(describe_start_status(status)));
                }
                _ => {}
            }
        }
        let n = stream.read(&mut chunk).await.map_err(|e| io_error(&e))?;
        if n == 0 {
            return Err(AmtError::NotAmt(
                "device closed the connection during session start".to_string(),
            ));
        }
        if acc.len().saturating_add(n) > MAX_HANDSHAKE_ACC_BYTES {
            return Err(AmtError::NotAmt(
                "handshake buffer exceeded maximum size".to_string(),
            ));
        }
        acc.extend_from_slice(&chunk[..n]);
    }
}

/// Run the digest authentication exchange against an open redirection port.
async fn authenticate<S>(
    stream: &mut S,
    username: &str,
    password: &str,
    acc: &mut Vec<u8>,
) -> Result<(), AmtError>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    stream
        .write_all(&build_auth_query_methods())
        .await
        .map_err(|e| io_error(&e))?;
    let mut chunk = [0u8; 4096];
    let mut rounds = 0usize;

    loop {
        while let Some(msg) = take_message(acc).map_err(|e| io_error(&e))? {
            let ServerMessage::AuthReply {
                status,
                auth_type: reply_type,
                methods,
                realm,
                nonce,
                qop,
            } = msg
            else {
                continue;
            };

            if status == STATUS_SUCCESS && reply_type != 0 {
                return Ok(());
            }

            if reply_type != 0 && status == 1 {
                rounds += 1;
                if rounds > MAX_AUTH_ROUNDS {
                    return Err(AmtError::Auth(
                        "too many authentication challenges".to_string(),
                    ));
                }
            } else if reply_type == 0 {
                // Method list is distinct from challenge rounds; still bound
                // total method-list frames via rounds so a peer cannot loop.
                rounds += 1;
                if rounds > MAX_AUTH_ROUNDS + 1 {
                    return Err(AmtError::Auth(
                        "too many authentication replies".to_string(),
                    ));
                }
            }

            // Dispatch order mirrors the original client exactly: an authType-0
            // reply is ALWAYS the method list (even though it carries status 0),
            // digest challenges arrive as types 3/4 with status 1, and only a
            // status-0 reply with a non-zero authType is the final success.
            if reply_type == 0 {
                // Method list: prefer digest-with-cnonce, fall back to legacy.
                let query = if methods.contains(&AUTH_METHOD_DIGEST_CNONCE) {
                    build_auth_query_digest(username)
                } else if methods.contains(&AUTH_METHOD_DIGEST_LEGACY) {
                    build_auth_query_legacy(username)
                } else {
                    return Err(AmtError::Auth(
                        "device offers no supported digest authentication method".to_string(),
                    ));
                };
                stream.write_all(&query).await.map_err(|e| io_error(&e))?;
                continue;
            }
            if status == STATUS_SUCCESS {
                return Ok(());
            }
            if status != 1 {
                return Err(AmtError::Auth(format!(
                    "authentication rejected with status {status}"
                )));
            }
            if (reply_type == AUTH_METHOD_DIGEST_LEGACY || reply_type == AUTH_METHOD_DIGEST_CNONCE)
                && !nonce.is_empty()
            {
                // Digest challenge: respond with the computed digest.
                let cnonce = generate_cnonce();
                let response = build_auth_response(
                    reply_type,
                    username,
                    password,
                    &realm,
                    &nonce,
                    &cnonce,
                    qop.as_deref(),
                );
                stream
                    .write_all(&response)
                    .await
                    .map_err(|e| io_error(&e))?;
            } else {
                return Err(AmtError::Auth(format!(
                    "unexpected auth reply (status {status}, type {reply_type})"
                )));
            }
        }
        let n = stream.read(&mut chunk).await.map_err(|e| io_error(&e))?;
        if n == 0 {
            return Err(AmtError::NotAmt(
                "device closed the connection during authentication".to_string(),
            ));
        }
        if acc.len().saturating_add(n) > MAX_HANDSHAKE_ACC_BYTES {
            return Err(AmtError::Auth(
                "handshake buffer exceeded maximum size".to_string(),
            ));
        }
        acc.extend_from_slice(&chunk[..n]);
    }
}

/// Query for a digest challenge using auth type 3 (legacy digest, no
/// cnonce/qop). Layout mirrors the type-4 query minus one trailing zero byte.
#[must_use]
pub fn build_auth_query_legacy(username: &str) -> Vec<u8> {
    let user = username.as_bytes();
    let uri = AUTH_URI.as_bytes();
    let total = u32::try_from(user.len() + uri.len() + 7).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(9 + user.len() + uri.len());
    out.push(OP_AUTHENTICATE);
    out.extend_from_slice(&[0, 0, 0, AUTH_METHOD_DIGEST_LEGACY]);
    push_u32_le(&mut out, total);
    push_len_prefixed(&mut out, user);
    out.extend_from_slice(&[0x00, 0x00]);
    push_len_prefixed(&mut out, uri);
    out.push(0x00);
    out
}

/// Pop one complete message off the front of `acc`, if enough bytes arrived.
fn take_message(acc: &mut Vec<u8>) -> io::Result<Option<ServerMessage>> {
    let (consumed, msg) = ServerMessage::parse(acc)?;
    if consumed == 0 {
        return Ok(None);
    }
    acc.drain(..consumed);
    Ok(msg)
}

/// Adapt `io::Error` into the crate's auth error variant (transport failures
/// during the handshake surface as auth-level problems to callers).
fn io_error(err: &io::Error) -> AmtError {
    AmtError::Auth(format!("redirection transport error: {err}"))
}

fn describe_start_status(status: u8) -> String {
    match status {
        STATUS_BUSY => "redirection session busy (another client is connected)".to_string(),
        STATUS_UNSUPPORTED => "device does not support this redirection protocol".to_string(),
        STATUS_ERROR => "device reported an error opening the redirection session".to_string(),
        other => format!("device refused the redirection session (status {other})"),
    }
}

// ============================================================================
// Tests
// ============================================================================

/// Minimal fake AMT redirection peer shared by timeout tests in SOL/KVM.
#[cfg(test)]
pub(crate) mod test_support {
    use std::io;

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    use super::{
        build_auth_query_methods, build_kvm_start, build_sol_settings, Protocol,
        AUTH_METHOD_DIGEST_CNONCE, AUTH_METHOD_DIGEST_LEGACY, OP_AUTHENTICATE, OP_AUTH_REPLY,
        OP_KVM_START, OP_SOL_SETTINGS, OP_START_REPLY, OP_START_SESSION, STATUS_SUCCESS,
    };

    fn start_reply(status: u8) -> Vec<u8> {
        vec![OP_START_REPLY, status, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    }

    fn auth_reply(status: u8, auth_type: u8, tlv: &[u8]) -> Vec<u8> {
        let mut out = vec![OP_AUTH_REPLY, status, 0, 0, auth_type];
        out.extend_from_slice(&u32::try_from(tlv.len()).unwrap().to_le_bytes());
        out.extend_from_slice(tlv);
        out
    }

    fn methods_body(methods: &[u8]) -> Vec<u8> {
        let mut out = vec![u8::try_from(methods.len()).unwrap()];
        out.extend_from_slice(methods);
        out
    }

    fn field(value: &[u8]) -> Vec<u8> {
        let mut out = vec![u8::try_from(value.len()).unwrap()];
        out.extend_from_slice(value);
        out
    }

    async fn read_exact_n<S>(stream: &mut S, n: usize) -> io::Result<Vec<u8>>
    where
        S: AsyncRead + Unpin,
    {
        let mut buf = vec![0u8; n];
        stream.read_exact(&mut buf).await?;
        Ok(buf)
    }

    /// Drive one full CIRA handshake against a test client.
    pub(crate) async fn serve_handshake<S>(stream: &mut S, protocol: Protocol) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let req = read_exact_n(stream, 8).await?;
        if req[0] != OP_START_SESSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected start session",
            ));
        }
        stream.write_all(&start_reply(STATUS_SUCCESS)).await?;

        let req = read_exact_n(stream, 9).await?;
        if req != build_auth_query_methods() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected auth methods query",
            ));
        }
        let methods = auth_reply(
            STATUS_SUCCESS,
            0,
            &methods_body(&[AUTH_METHOD_DIGEST_CNONCE, AUTH_METHOD_DIGEST_LEGACY]),
        );
        stream.write_all(&methods).await?;

        let req = read_exact_n(stream, 9).await?;
        if req[0] != OP_AUTHENTICATE || req[4] != AUTH_METHOD_DIGEST_CNONCE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected digest query",
            ));
        }
        let total = u32::from_le_bytes([req[5], req[6], req[7], req[8]]) as usize;
        let _ = read_exact_n(stream, total).await?;
        let mut challenge = field(b"AMT realm");
        challenge.extend_from_slice(&field(b"deadbeefnonce"));
        challenge.extend_from_slice(&field(b"auth"));
        stream
            .write_all(&auth_reply(1, AUTH_METHOD_DIGEST_CNONCE, &challenge))
            .await?;

        let resp = read_exact_n(stream, 9).await?;
        if resp[0] != OP_AUTHENTICATE || resp[4] != AUTH_METHOD_DIGEST_CNONCE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected digest response",
            ));
        }
        let total = u32::from_le_bytes([resp[5], resp[6], resp[7], resp[8]]) as usize;
        let _ = read_exact_n(stream, total).await?;
        stream
            .write_all(&auth_reply(STATUS_SUCCESS, AUTH_METHOD_DIGEST_CNONCE, &[]))
            .await?;

        match protocol {
            Protocol::Sol => {
                let req = read_exact_n(stream, build_sol_settings(1).len()).await?;
                if req[0] != OP_SOL_SETTINGS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected SOL settings",
                    ));
                }
            }
            Protocol::Kvm => {
                let req = read_exact_n(stream, build_kvm_start().len()).await?;
                if req[0] != OP_KVM_START {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected KVM opener",
                    ));
                }
            }
            Protocol::Ider => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_session_frames_match_original_client() {
        assert_eq!(
            build_start_session(Protocol::Sol),
            vec![0x10, 0x00, 0x00, 0x00, b'S', b'O', b'L', b' ']
        );
        assert_eq!(
            build_start_session(Protocol::Kvm),
            vec![0x10, 0x01, 0x00, 0x00, b'K', b'V', b'M', b'R']
        );
        assert_eq!(
            build_start_session(Protocol::Ider),
            vec![0x10, 0x00, 0x00, 0x00, b'I', b'D', b'E', b'R']
        );
    }

    #[test]
    fn serial_state_frame_matches_original_client() {
        // chr(0x27,0,0,0) + u32 seq + chr(0x00,0x00,0x1B,0x00,0x00,0x00).
        let frame = build_serial_state(7);
        assert_eq!(frame.len(), 14);
        assert_eq!(frame[0], OP_SERIAL_STATE);
        assert_eq!(&frame[4..8], &7u32.to_le_bytes());
        assert_eq!(&frame[8..14], &[0x00, 0x00, 0x1B, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn sol_settings_frame_layout() {
        // opcode + 3 reserved + u32 seq + 6×u16 + u32 = 24 bytes.
        let frame = build_sol_settings(1);
        assert_eq!(frame.len(), 24);
        assert_eq!(frame[0], OP_SOL_SETTINGS);
        assert_eq!(&frame[4..8], &1u32.to_le_bytes());
        assert_eq!(&frame[8..10], &10000u16.to_le_bytes()); // MaxTxBuffer
        assert_eq!(&frame[10..12], &100u16.to_le_bytes()); // TxTimeout
        assert_eq!(&frame[12..14], &0u16.to_le_bytes()); // TxOverflowTimeout
        assert_eq!(&frame[14..16], &10000u16.to_le_bytes()); // RxTimeout
        assert_eq!(&frame[16..18], &100u16.to_le_bytes()); // RxFlushTimeout
        assert_eq!(&frame[18..20], &0u16.to_le_bytes()); // Heartbeat
        assert_eq!(&frame[20..24], &0u32.to_le_bytes());
    }

    #[test]
    fn keepalive_and_kvm_start_frames() {
        assert_eq!(build_keepalive(7), vec![0x2B, 0, 0, 0, 7, 0, 0, 0]);
        assert_eq!(build_kvm_start(), vec![0x40, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn sol_data_frame_wraps_payload_with_length() {
        let frame = build_sol_data(3, b"hi");
        assert_eq!(frame[0], OP_SOL_DATA);
        assert_eq!(&frame[4..8], &3u32.to_le_bytes());
        assert_eq!(&frame[8..10], &2u16.to_le_bytes());
        assert_eq!(&frame[10..], b"hi");
    }

    #[test]
    fn digest_matches_reference_computation() {
        // Independently recomputed per the documented formula:
        // md5(md5(user:realm:pass):nonce:<snc>:<cnonce>:<qop>:md5("POST:"+uri))
        let user = "admin";
        let pass = "secret";
        let realm = "AMT";
        let nonce = "abc123";
        let cnonce = "0".repeat(32);
        let ha1 = md5_hex(format!("{user}:{realm}:{pass}").as_bytes());
        let ha2 = md5_hex(b"POST:/RedirectionService");
        let expected = md5_hex(format!("{ha1}:{nonce}:00000002:{cnonce}:auth:{ha2}").as_bytes());
        assert_eq!(
            compute_digest(user, pass, realm, nonce, &cnonce, Some("auth")),
            expected
        );
        // Legacy (no qop) uses an empty extra segment.
        let expected_legacy = md5_hex(format!("{ha1}:{nonce}:{ha2}").as_bytes());
        assert_eq!(
            compute_digest(user, pass, realm, nonce, &cnonce, None),
            expected_legacy
        );
    }

    #[test]
    fn auth_response_total_length_field_is_consistent() {
        let frame = build_auth_response(
            4,
            "admin",
            "pw",
            "realm",
            "nonce",
            &"a".repeat(32),
            Some("auth"),
        );
        let declared = u32::from_le_bytes([frame[5], frame[6], frame[7], frame[8]]) as usize;
        // Everything after the 9-byte header belongs to the declared blob.
        assert_eq!(declared, frame.len() - 9);
        // user(5)+realm(5)+nonce(5)+uri(18)+cnonce(32)+snc(8)+digest(32)
        // = 105 content bytes + 7 length bytes + qop(4+1) = 118.
        assert_eq!(declared, 118);
    }

    #[test]
    fn parses_start_reply_with_oem_data() {
        // 13-byte header (oemlen at offset 12) followed by 2 OEM bytes.
        let mut buf = vec![0x11, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];
        buf.extend_from_slice(&[0xAA, 0xBB]);
        let (consumed, msg) = ServerMessage::parse(&buf).expect("parsed");
        assert_eq!(consumed, 15);
        assert_eq!(msg, Some(ServerMessage::StartReply { status: 0 }));
    }

    #[test]
    fn start_reply_busy_reports_immediately() {
        // Non-success statuses are actionable once the 4-byte minimum header
        // has arrived (matching the original client's length check).
        let (consumed, msg) = ServerMessage::parse(&[0x11, STATUS_BUSY, 0, 0]).expect("parsed");
        assert_eq!(consumed, 2);
        assert_eq!(
            msg,
            Some(ServerMessage::StartReply {
                status: STATUS_BUSY
            })
        );
    }

    #[test]
    fn parses_auth_method_list() {
        // opcode, status=1, reserved×2, authType=0, len=3 LE, methods [1,3,4]
        let buf = [
            0x14, 0x01, 0, 0, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x03, 0x04,
        ];
        let (consumed, msg) = ServerMessage::parse(&buf).expect("parsed");
        assert_eq!(consumed, 12);
        assert_eq!(
            msg,
            Some(ServerMessage::AuthReply {
                status: 1,
                auth_type: 0,
                methods: vec![1, 3, 4],
                realm: String::new(),
                nonce: String::new(),
                qop: None,
            })
        );
    }

    #[test]
    fn parses_digest_challenge_tlv() {
        // realm="AMT", nonce="N1", qop="auth" (type 4)
        let mut buf = vec![0x14, 0x01, 0, 0, 0x04];
        let tlv: Vec<u8> = [
            3, b'A', b'M', b'T', // realm
            2, b'N', b'1', // nonce
            4, b'a', b'u', b't', b'h', // qop
        ]
        .to_vec();
        buf.extend_from_slice(&u32::try_from(tlv.len()).expect("small").to_le_bytes());
        buf.extend_from_slice(&tlv);
        let (_, msg) = ServerMessage::parse(&buf).expect("parsed");
        assert_eq!(
            msg,
            Some(ServerMessage::AuthReply {
                status: 1,
                auth_type: 4,
                methods: Vec::new(),
                realm: "AMT".to_string(),
                nonce: "N1".to_string(),
                qop: Some("auth".to_string()),
            })
        );
    }

    #[test]
    fn parses_incoming_data_with_payload_length() {
        // 10-byte header: opcode + 7 reserved + u16 payload length @ 8..9.
        let mut buf = vec![0x2A, 0, 0, 0, 0, 0, 0, 0];
        buf.extend_from_slice(&3u16.to_le_bytes());
        buf.extend_from_slice(b"abc");
        let (consumed, msg) = ServerMessage::parse(&buf).expect("parsed");
        assert_eq!(consumed, 13);
        assert_eq!(msg, Some(ServerMessage::IncomingData(b"abc".to_vec())));
    }

    #[test]
    fn partial_frames_request_more_data() {
        // Truncated start reply: must ask for more bytes, not misparse.
        let (consumed, msg) = ServerMessage::parse(&[0x11, 0x00]).expect("none");
        assert_eq!(consumed, 0);
        assert!(msg.is_none());
        // Truncated incoming-data header.
        let (consumed, _) = ServerMessage::parse(&[0x2A, 0, 0]).expect("none");
        assert_eq!(consumed, 0);
    }

    #[test]
    fn kvm_data_start_consumes_trailing_stream_bytes() {
        let buf = [0x41, 0, 0, 0, 0, 0, 0, 0, 0xDE, 0xAD];
        let (consumed, msg) = ServerMessage::parse(&buf).expect("parsed");
        assert_eq!(consumed, 10);
        assert_eq!(msg, Some(ServerMessage::KvmDataStart(vec![0xDE, 0xAD])));
    }

    #[test]
    fn unknown_opcode_is_reported_not_fatal() {
        let (consumed, msg) = ServerMessage::parse(&[0x99]).expect("parsed");
        assert_eq!(consumed, 1);
        assert_eq!(msg, Some(ServerMessage::Unknown(0x99)));
    }

    #[test]
    fn cnonce_is_32_lowercase_hex_chars() {
        let cnonce = generate_cnonce();
        assert_eq!(cnonce.len(), 32);
        assert!(cnonce
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()));
    }

    // ========================================================================
    // End-to-end handshake against a fake AMT device over localhost.
    //
    // The fake server speaks just enough CIRA to drive the real client code:
    // session-start reply, auth method list, digest-with-cnonce challenge,
    // success reply, and the KVM data-start opener. This substitutes for
    // physical hardware in CI-style verification.
    // ========================================================================

    /// Read exactly `n` bytes from the stream (fake-server helper).
    async fn read_exact_n<S>(stream: &mut S, n: usize) -> Vec<u8>
    where
        S: AsyncRead + Unpin,
    {
        let mut buf = vec![0u8; n];
        stream.read_exact(&mut buf).await.expect("read");
        buf
    }

    /// Build a `StartRedirectionSessionReply` frame. Success replies carry a
    /// trailing OEM-data length byte (the parser expects 13 bytes total).
    fn start_reply(status: u8) -> Vec<u8> {
        vec![OP_START_REPLY, status, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    }

    /// Build an `AuthReply` frame with the given status/auth-type and TLV body.
    fn auth_reply(status: u8, auth_type: u8, tlv: &[u8]) -> Vec<u8> {
        let mut out = vec![OP_AUTH_REPLY, status, 0, 0, auth_type];
        out.extend_from_slice(&u32::try_from(tlv.len()).unwrap().to_le_bytes());
        out.extend_from_slice(tlv);
        out
    }

    /// `AuthReply` body for a method list: raw list of auth-type bytes.
    fn methods_body(methods: &[u8]) -> Vec<u8> {
        let mut out = vec![u8::try_from(methods.len()).unwrap()];
        out.extend_from_slice(methods);
        out
    }

    /// Raw length-prefixed field (no tag) matching what the client parser
    /// expects: u8 length + bytes.
    fn field(value: &[u8]) -> Vec<u8> {
        let mut out = vec![u8::try_from(value.len()).unwrap()];
        out.extend_from_slice(value);
        out
    }

    /// Run the full handshake against a scripted fake device and verify the
    /// exact byte exchange on both sides.
    #[tokio::test]
    async fn handshake_completes_against_fake_device() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();

            // --- StartRedirectionSession -> success reply -------------------
            let req = read_exact_n(&mut stream, 8).await;
            assert_eq!(req[0], OP_START_SESSION);
            assert_eq!(&req[4..8], b"KVMR");
            stream
                .write_all(&start_reply(STATUS_SUCCESS))
                .await
                .unwrap();

            // --- Auth method query -> method list [cnonce-digest, legacy] ---
            // The methods query is a fixed 9-byte frame with no body.
            let req = read_exact_n(&mut stream, 9).await;
            assert_eq!(req, build_auth_query_methods());
            let methods = auth_reply(
                STATUS_SUCCESS,
                0,
                &methods_body(&[AUTH_METHOD_DIGEST_CNONCE, AUTH_METHOD_DIGEST_LEGACY]),
            );
            stream.write_all(&methods).await.unwrap();

            // --- Digest query -> challenge with realm/nonce/qop -------------
            // Query layout: 5-byte head (opcode + reserved + auth type),
            // u32le(total), then the field blob of exactly `total` bytes.
            let req = read_exact_n(&mut stream, 9).await;
            assert_eq!(req[0], OP_AUTHENTICATE);
            assert_eq!(req[4], AUTH_METHOD_DIGEST_CNONCE);
            let q_total = u32::from_le_bytes([req[5], req[6], req[7], req[8]]) as usize;
            let _q_body = read_exact_n(&mut stream, q_total).await;
            let mut challenge = field(b"AMT realm");
            challenge.extend_from_slice(&field(b"deadbeefnonce"));
            challenge.extend_from_slice(&field(b"auth"));
            stream
                .write_all(&auth_reply(1, AUTH_METHOD_DIGEST_CNONCE, &challenge))
                .await
                .unwrap();

            // --- Auth response -> verify digest, then success ---------------
            let resp = read_exact_n(&mut stream, 9).await;

            assert_eq!(resp[0], OP_AUTHENTICATE);
            assert_eq!(resp[4], AUTH_METHOD_DIGEST_CNONCE);
            // The u32 length covers the field blob plus a trailing zero byte.
            let total = u32::from_le_bytes([resp[5], resp[6], resp[7], resp[8]]) as usize;
            let body = read_exact_n(&mut stream, total).await;

            // Fields are u8-length-prefixed: user, realm, nonce, uri, cnonce,
            // snc, digest, qop.
            let mut fields = Vec::new();
            let mut i = 0;
            while i < body.len() {
                let len = body[i] as usize;
                i += 1;
                fields.push(String::from_utf8_lossy(&body[i..i + len]).to_string());
                i += len;
            }
            assert_eq!(fields[0], "admin");
            assert_eq!(fields[1], "AMT realm");
            assert_eq!(fields[2], "deadbeefnonce");
            assert_eq!(fields[3], "/RedirectionService");
            assert_eq!(fields[5], SNC);
            let expected = compute_digest(
                "admin",
                "secret",
                "AMT realm",
                "deadbeefnonce",
                &fields[4],
                Some("auth"),
            );
            assert_eq!(fields[6], expected);
            assert_eq!(fields[7], "auth");
            stream
                .write_all(&auth_reply(STATUS_SUCCESS, AUTH_METHOD_DIGEST_CNONCE, &[]))
                .await
                .unwrap();

            // --- KVM opener --------------------------------------------------
            // Read with a per-read timeout so a stalled client fails fast
            // instead of wedging the test.
            let mut buf = [0u8; 8];
            let mut filled = 0usize;
            while filled < 8 {
                let work = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    stream.read(&mut buf[filled..]),
                )
                .await;
                assert!(work.is_ok(), "timed out waiting for the KVM opener");
                match work.unwrap() {
                    Err(e) => panic!("opener read error: {e}"),
                    Ok(0) => panic!("device closed before the KVM opener"),
                    Ok(n) => filled += n,
                }
            }
            assert_eq!(buf.to_vec(), build_kvm_start());
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            handshake(&mut stream, Protocol::Kvm, "admin", "secret"),
        )
        .await;
        let session = result
            .expect("client handshake stalled (5s timeout)")
            .expect("handshake");
        assert_eq!(session.sequence, 1);
        assert_eq!(session.buffered.len(), 0);
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("fake device task stalled")
            .unwrap();
    }

    /// A busy device must surface a descriptive error instead of hanging.
    #[tokio::test]
    async fn handshake_reports_busy_device() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _req = read_exact_n(&mut stream, 8).await;
            stream.write_all(&start_reply(STATUS_BUSY)).await.unwrap();
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let err = handshake(&mut stream, Protocol::Sol, "admin", "secret")
            .await
            .expect_err("busy device must fail");
        match err {
            AmtError::NotAmt(msg) => assert!(msg.contains("busy"), "unexpected message: {msg}"),
            other => panic!("expected NotAmt, got {other:?}"),
        }
        server.await.unwrap();
    }

    #[test]
    fn auth_reply_rejects_oversized_and_u32_max_length() {
        let mut max_frame = vec![OP_AUTH_REPLY, 1, 0, 0, 4];
        max_frame.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(ServerMessage::parse(&max_frame).is_err());

        let mut big_frame = vec![OP_AUTH_REPLY, 1, 0, 0, 4];
        big_frame.extend_from_slice(
            &(u32::try_from(MAX_AUTH_DATA_LEN).expect("fits u32") + 1).to_le_bytes(),
        );
        assert!(ServerMessage::parse(&big_frame).is_err());
    }

    #[tokio::test]
    async fn handshake_drains_coalesced_frames_without_deadlock() {
        let (mut client, mut peer) = tokio::io::duplex(256);
        let mut acc = Vec::new();
        let mut coalesced = vec![OP_RECORDING_NOTICE];
        coalesced.extend_from_slice(&start_reply(STATUS_SUCCESS));
        peer.write_all(&coalesced).await.unwrap();

        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            wait_for_start_reply(&mut client, Protocol::Kvm, &mut acc),
        )
        .await
        .expect("wait_for_start_reply deadlocked on coalesced frames")
        .expect("start reply should succeed");
        assert_eq!(acc, [] as [u8; 0]);

        let mut coalesced_auth = vec![OP_SERVER_KEEPALIVE, 0, 0, 0, 0, 0, 0, 0];
        let mut ok_reply = vec![
            OP_AUTH_REPLY,
            STATUS_SUCCESS,
            0,
            0,
            AUTH_METHOD_DIGEST_CNONCE,
        ];
        ok_reply.extend_from_slice(&0u32.to_le_bytes());
        coalesced_auth.extend_from_slice(&ok_reply);
        peer.write_all(&coalesced_auth).await.unwrap();

        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            authenticate(&mut client, "admin", "secret", &mut acc),
        )
        .await
        .expect("authenticate deadlocked on coalesced frames")
        .expect("auth should succeed");
    }

    #[tokio::test]
    async fn authenticate_rejects_excessive_challenge_rounds() {
        let (mut client, mut peer) = tokio::io::duplex(1024);
        let mut acc = Vec::new();
        let mut challenge = Vec::new();
        let mut tlv = Vec::new();
        push_len_prefixed(&mut tlv, b"Digest:realm");
        push_len_prefixed(&mut tlv, b"nonce123");
        push_len_prefixed(&mut tlv, b"auth");
        for _ in 0..=MAX_AUTH_ROUNDS {
            challenge.push(OP_AUTH_REPLY);
            challenge.extend_from_slice(&[1, 0, 0, AUTH_METHOD_DIGEST_CNONCE]);
            push_u32_le(&mut challenge, u32::try_from(tlv.len()).unwrap());
            challenge.extend_from_slice(&tlv);
        }
        peer.write_all(&challenge).await.unwrap();

        let err = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            authenticate(&mut client, "admin", "secret", &mut acc),
        )
        .await
        .expect("authenticate looped infinitely")
        .expect_err("excessive challenges must fail");
        assert!(matches!(err, AmtError::Auth(_)));
    }

    #[tokio::test]
    async fn handshake_rejects_oversized_accumulator() {
        let (mut client, mut peer) = tokio::io::duplex(4096);
        let mut acc = vec![OP_INCOMING_DATA, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
        // Wait: OP_INCOMING_DATA max payload is u16::MAX (65_535 < 65_536); use
        // a truncated frame at MAX_HANDSHAKE_ACC_BYTES so read overflows by 1.
        acc.clear();
        acc.resize(MAX_HANDSHAKE_ACC_BYTES, 0);
        acc[0] = OP_INCOMING_DATA;
        acc[8] = 0xff;
        acc[9] = 0xff;
        peer.write_all(&[0u8]).await.unwrap();
        let err = wait_for_start_reply(&mut client, Protocol::Kvm, &mut acc)
            .await
            .expect_err("oversized start acc must fail");
        assert!(matches!(err, AmtError::NotAmt(_)));

        let (mut client2, mut peer2) = tokio::io::duplex(4096);
        let mut acc2 = vec![0u8; MAX_HANDSHAKE_ACC_BYTES];
        acc2[0] = OP_INCOMING_DATA;
        acc2[8] = 0xff;
        acc2[9] = 0xff;
        peer2.write_all(&[0u8]).await.unwrap();
        let err2 = authenticate(&mut client2, "admin", "secret", &mut acc2)
            .await
            .expect_err("oversized auth acc must fail");
        assert!(matches!(err2, AmtError::Auth(_)));
    }
}
