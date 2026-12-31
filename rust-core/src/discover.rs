//! Intel AMT device discovery.
//!
//! Two complementary techniques are implemented:
//!
//! * **RMCP Presence Ping** — an IPMI "Get Device ID" probe sent to UDP 623 on
//!   each address in a range. AMT firmware answers with a presence response
//!   that encodes the redirection port, protocol version and current state.
//!   This is the primary mechanism; it works without any multicast support.
//! * **SSDP** — an `M-SEARCH` for `ssdp:all` on 239.255.255.250:1900, which
//!   catches devices advertising an AMT descriptor document.
//!
//! Results are merged and de-duplicated by host address.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::Duration;

use tokio::net::UdpSocket as TokioUdpSocket;

use crate::api::DeviceInfo;

// ============================================================================
// Constants
// ============================================================================

/// IPMI / RMCP port used by AMT presence ping.
const RMCP_PORT: u16 = 623;

/// RMCP class for presence-ping requests and responses.
const RMCP_AF_IPMI: u8 = 0x06;

/// IPMI sessionless message header length.
const IPMI_HEADER_LEN: usize = 8;

/// IPMI "Get Device ID" command over the App layer.
const IPMI_NETFN_APP: u8 = 0x06;
const IPMI_CMD_GET_DEVICE_ID: u8 = 0x01;

/// Default AMT HTTP(S) ports.
#[allow(dead_code)] // HTTP port reserved for dual-port devices
pub const AMT_HTTP_PORT: u16 = 16992;
pub const AMT_HTTPS_PORT: u16 = 16993;

/// SSDP multicast group and port.
const SSDP_ADDR: &str = "239.255.255.250:1900";

/// Minimum length of a parseable RMCP presence response.
const MIN_RMCP_RESPONSE_LEN: usize = 20;

/// Maximum number of hosts a single scan may cover.
const MAX_HOSTS: u64 = 65_536;
/// Maximum unique devices returned by one scan, including both protocols.
pub const MAX_RESULTS: usize = 256;
const MAX_DATAGRAMS: usize = 4096;
static SCAN: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

// ============================================================================
// Public API
// ============================================================================

/// Discover devices in the requested range. Only local discovery includes SSDP.
///
/// `range` accepts the notations used by the original `MeshCommander` scanner:
///
/// * `"192.168.1.1"` — a single host
/// * `"192.168.1.0/24"` — CIDR notation
/// * `"192.168.1.1-192.168.1.254"` — an inclusive range
///
/// Pass `None` to scan the local subnet derived from the default route.
///
/// # Errors
///
/// Returns [`AmtError::Discovery`] when no scan range can be determined or
/// the requested range is invalid; transport errors surface as
/// [`AmtError::Network`].
pub async fn discover_amd_devices(
    timeout_secs: u64,
    range: Option<&str>,
) -> Result<Vec<DeviceInfo>, AmtError> {
    // Do not queue overlapping discovery work. Dropping the scan releases
    // the permit, socket and bounded accumulator together.
    let _permit = SCAN
        .try_acquire()
        .map_err(|_| AmtError::Discovery("Discovery already running".into()))?;
    let timeout = Duration::from_secs(timeout_secs.clamp(1, 30));
    let mut devices = Vec::new();

    // Explicit ranges must never broaden into local multicast, even on
    // parsing or transport failure.
    if range.is_some() {
        return discover_rmcp(range, timeout).await;
    }
    let local =
        local_subnet_cidr().ok_or_else(|| AmtError::Discovery("No local IPv4 scope".into()))?;
    let scope = parse_ipv4_range(&local)
        .ok_or_else(|| AmtError::Discovery("Invalid local IPv4 scope".into()))?;
    match discover_rmcp(Some(&local), timeout).await {
        Ok(found) => devices.extend(found),
        Err(err) => log::warn!("RMCP discovery failed: {err}"),
    }

    // SSDP adds devices that advertise a descriptor document.
    if devices.len() == MAX_RESULTS {
        return Ok(devices);
    }
    match ssdp_in_scope(timeout, scope).await {
        Ok(found) => {
            let mut seen: HashSet<String> = devices.iter().map(|d| d.host.clone()).collect();
            for device in found {
                if devices.len() == MAX_RESULTS {
                    break;
                }
                if seen.insert(device.host.clone()) {
                    devices.push(device);
                }
            }
        }
        Err(err) => log::warn!("SSDP discovery failed: {err}"),
    }

    log::info!("Discovery found {} device(s)", devices.len());
    Ok(devices)
}

/// Convenience wrapper that scans the automatically-detected local subnet.
#[allow(dead_code)] // exposed via FFI once bindings are regenerated
///
/// # Errors
///
/// Same errors as [`discover_amd_devices`], plus [`AmtError::Discovery`] when
/// no local subnet can be detected.
pub async fn discover_local(timeout_secs: u64) -> Result<Vec<DeviceInfo>, AmtError> {
    discover_amd_devices(timeout_secs, None).await
}

// ============================================================================
// IPv4 Range Parsing
// ============================================================================

/// An inclusive range of IPv4 addresses expressed as 32-bit integers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Range {
    /// Lowest address, inclusive.
    pub min: u32,
    /// Highest address, inclusive.
    pub max: u32,
}

impl Ipv4Range {
    /// Number of addresses in the range.
    #[must_use]
    pub fn len(self) -> u64 {
        if self.max < self.min {
            return 0;
        }
        u64::from(self.max) - u64::from(self.min) + 1
    }

    /// Whether the range covers no addresses (never true for parsed ranges).
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.max < self.min
    }

    /// Iterate every address in the range.
    pub fn iter(self) -> impl Iterator<Item = Ipv4Addr> {
        (self.min..=self.max).map(Ipv4Addr::from)
    }
}

/// Parse `"ip"`, `"ip/mask"` or `"start-end"` into an [`Ipv4Range`].
///
/// Returns `None` for malformed input, inverted ranges, or masks narrower than
/// `/16` (which would imply scanning more than 65k hosts).
#[must_use]
pub fn parse_ipv4_range(range: &str) -> Option<Ipv4Range> {
    let range = range.trim();

    if let Some((start, end)) = range.split_once('-') {
        let min = parse_ipv4_addr(start)?;
        let max = parse_ipv4_addr(end)?;
        return (min <= max).then_some(Ipv4Range { min, max });
    }

    if let Some((addr, mask_str)) = range.split_once('/') {
        let mask_bits: u32 = mask_str.trim().parse().ok()?;
        if !(16..=32).contains(&mask_bits) {
            return None;
        }
        let ip = parse_ipv4_addr(addr)?;
        let host_bits = 32 - mask_bits;
        // Network mask has the top `mask_bits` bits set.
        let mask = u32::MAX << host_bits;
        let network = ip & mask;
        let broadcast = network | !mask;
        return Some(Ipv4Range {
            min: network,
            max: broadcast,
        });
    }

    let ip = parse_ipv4_addr(range)?;
    Some(Ipv4Range { min: ip, max: ip })
}

/// Parse a dotted-quad IPv4 address into a 32-bit integer.
#[must_use]
pub fn parse_ipv4_addr(addr: &str) -> Option<u32> {
    let octets: Vec<&str> = addr.split('.').collect();
    if octets.len() != 4 {
        return None;
    }

    let mut value = 0u32;
    for octet in octets {
        if octet.is_empty() || octet.len() > 3 || !octet.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: u32 = octet.parse().ok()?;
        if n > 255 {
            return None;
        }
        value = (value << 8) | n;
    }

    Some(value)
}

/// Format a 32-bit integer as a dotted-quad IPv4 address.
#[must_use]
#[allow(dead_code)] // used by tests and future range display
pub fn ipv4_num_to_str(num: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (num >> 24) & 0xff,
        (num >> 16) & 0xff,
        (num >> 8) & 0xff,
        num & 0xff
    )
}

/// Guess the local /24 subnet from the system's outbound interface.
///
/// Uses a connected UDP socket (which does not send packets) to determine the
/// local address, then derives the subnet from its first three octets.
#[must_use]
pub fn local_subnet_cidr() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    let local = socket.local_addr().ok()?;

    match local.ip() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            Some(format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]))
        }
        IpAddr::V6(_) => None,
    }
}

// ============================================================================
// RMCP Presence Ping
// ============================================================================

/// A parsed RMCP presence-ping response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RmcpPresence {
    /// Request tag echoed from the probe.
    pub tag: u8,
    /// Redirection port advertised by the device.
    pub port: u16,
    /// Whether the device supports both HTTP and HTTPS redirection.
    pub dual_port: bool,
    /// AMT protocol version, e.g. `"2.5"`.
    pub version: String,
    /// Raw presence state bits (`data[19] & 0x03`).
    pub state: u8,
    /// Address the response came from.
    pub address: Ipv4Addr,
}

impl RmcpPresence {
    /// The HTTPS port to use for WS-MAN, given the advertised port.
    #[must_use]
    pub fn https_port(&self) -> u16 {
        if self.dual_port || self.port == AMT_HTTPS_PORT {
            AMT_HTTPS_PORT
        } else {
            self.port
        }
    }

    /// Convert into a [`DeviceInfo`] suitable for the device list.
    #[must_use]
    pub fn to_device_info(&self) -> DeviceInfo {
        DeviceInfo {
            // Stable per-host identifier so credentials survive re-discovery.
            id: stable_device_id(&self.address.to_string()),
            host: self.address.to_string(),
            port: self.https_port(),
            version: self.version.clone(),
            mode: "Out-of-band".to_string(),
            status: rmcp_state_to_status(self.state),
            mac_address: String::new(),
            uuid: String::new(),
            serial_number: String::new(),
            manufacturer: "Intel".to_string(),
            model: "AMT Device".to_string(),
            firmware_version: String::new(),
            cert_fingerprint: String::new(),
            has_credentials: false,
        }
    }
}

/// Map RMCP presence state bits to the UI status vocabulary.
fn rmcp_state_to_status(state: u8) -> String {
    match state & 0x03 {
        0 => "Not configured".to_string(),
        1 => "Unlocked".to_string(),
        2 => "Locked".to_string(),
        _ => "Unknown".to_string(),
    }
}

/// Build an RMCP presence-ping ("Get Device ID") packet.
///
/// Layout matches the packet the original `MeshCommander` scanner emits:
/// `06 00 ff 06 00 00 00 <tag>` followed by the IPMI App/Get-Device-ID
/// request and the RMCP trailer.
#[must_use]
pub fn build_rmcp_ping(tag: u8) -> Vec<u8> {
    let mut packet = vec![
        RMCP_AF_IPMI, // rmcp version / class
        0x00,         // sequence
        0x00,         // resv
        RMCP_AF_IPMI, // checksum reserved
        0x00,
        0x00,
        0x00,
        tag, // auth type / tag
    ];

    // IPMI sessionless header: rq addr, netfn, checksum, seq, cmd.
    packet.extend_from_slice(&[
        0x20,                   // sq bits + rq addr + peer
        IPMI_NETFN_APP,         // netfn (request direction)
        0x00,                   // cmd checksum (filled below)
        0x00,                   // data seq / rq addr
        IPMI_CMD_GET_DEVICE_ID, // command
    ]);

    // The IPMI checksum covers the IPMI message (RMCP header excluded) and
    // makes the sum of those bytes zero modulo 256.
    let sum: u32 = packet[IPMI_HEADER_LEN..]
        .iter()
        .map(|&b| u32::from(b))
        .sum();
    #[allow(clippy::cast_possible_truncation)] // masked to 8 bits by construction
    let checksum = ((!(sum & 0xff)).wrapping_add(1)) as u8;
    packet[IPMI_HEADER_LEN + 2] = checksum;

    packet
}

/// Parse an RMCP presence-ping response, if the datagram is one.
///
/// Returns `None` for anything that is not an AMT presence response.
#[must_use]
pub fn parse_rmcp_presence(data: &[u8], address: Ipv4Addr) -> Option<RmcpPresence> {
    if data.len() < MIN_RMCP_RESPONSE_LEN {
        return None;
    }

    // Bytes 12..16 must be 00 00 01 57 for an AMT presence response, or the
    // RMCP flag bit must be set in byte 21 (as in the reference scanner).
    let amt_signature = data[12] == 0 && data[13] == 0 && data[14] == 1 && data[15] == 0x57;
    let rmcp_flag = data.get(21).is_some_and(|&b| b & 0x20 != 0);
    if !amt_signature && !rmcp_flag {
        return None;
    }

    let major = (data[18] >> 4) & 0x0f;
    let minor = data[18] & 0x0f;

    Some(RmcpPresence {
        tag: data[9],
        port: u16::from(data[16]) * 256 + u16::from(data[17]),
        dual_port: data[19] & 0x04 != 0,
        version: format!("{major}.{minor}"),
        state: data[19] & 0x03,
        address,
    })
}

/// Scan `range` for AMT devices via RMCP presence ping.
///
/// When `range` is `None`, the local /24 subnet is used.
///
/// # Errors
///
/// Returns [`AmtError::Discovery`] for an invalid or oversized range and
/// [`AmtError::Network`] when the probe socket cannot be bound.
pub async fn discover_rmcp(
    range: Option<&str>,
    timeout: Duration,
) -> Result<Vec<DeviceInfo>, AmtError> {
    let range_str = match range {
        Some(r) => r.to_string(),
        None => local_subnet_cidr().ok_or(AmtError::Discovery(
            "Could not determine a local subnet to scan".to_string(),
        ))?,
    };

    let parsed = parse_ipv4_range(&range_str)
        .ok_or_else(|| AmtError::Discovery(format!("Invalid scan range: {range_str}")))?;

    // Guard against accidentally scanning the entire internet.
    if parsed.len() > MAX_HOSTS {
        return Err(AmtError::Discovery(format!(
            "Range {range_str} covers {} hosts; maximum is {MAX_HOSTS}",
            parsed.len()
        )));
    }

    let socket = TokioUdpSocket::bind("0.0.0.0:0").await?;
    socket.set_broadcast(true)?;

    let tag = 0;
    let packet = build_rmcp_ping(tag);
    let mut targets = HashSet::new();

    for addr in parsed.iter() {
        let target = SocketAddrV4::new(addr, RMCP_PORT);
        // Fire two probes per host, matching the reference implementation.
        for _ in 0..2 {
            if socket.send_to(&packet, target).await.is_ok() {
                targets.insert(addr);
            }
        }
    }

    if targets.is_empty() {
        return Ok(Vec::new());
    }

    collect_replies(&socket, timeout, |sender, bytes| {
        rmcp_reply(&targets, tag, sender, bytes)
    })
    .await
}

fn rmcp_reply(
    targets: &HashSet<Ipv4Addr>,
    tag: u8,
    sender: std::net::SocketAddr,
    bytes: &[u8],
) -> Option<DeviceInfo> {
    let std::net::SocketAddr::V4(src) = sender else {
        return None;
    };
    if src.port() != RMCP_PORT || !targets.contains(src.ip()) {
        return None;
    }
    let reply = parse_rmcp_presence(bytes, *src.ip())?;
    if !matches!(reply.port, AMT_HTTP_PORT | AMT_HTTPS_PORT) || reply.tag != tag {
        return None;
    }
    Some(reply.to_device_info())
}

trait DatagramSource {
    async fn receive(&self, buffer: &mut [u8]) -> std::io::Result<(usize, std::net::SocketAddr)>;
}

impl DatagramSource for TokioUdpSocket {
    async fn receive(&self, buffer: &mut [u8]) -> std::io::Result<(usize, std::net::SocketAddr)> {
        self.recv_from(buffer).await
    }
}

// Receive and validate inline. There is no task or channel per reply, even
// if the caller is slow. Count dropped datagrams against the work limit.
async fn collect_replies(
    socket: &impl DatagramSource,
    timeout: Duration,
    parse: impl Fn(std::net::SocketAddr, &[u8]) -> Option<DeviceInfo>,
) -> Result<Vec<DeviceInfo>, AmtError> {
    use std::io::ErrorKind;

    let mut replies = Replies::default();
    let mut logged_error = false;
    let mut buf = [0; 4097];
    let deadline = tokio::time::Instant::now() + timeout.min(Duration::from_secs(30));
    while !replies.full() && tokio::time::Instant::now() < deadline {
        let Ok(result) = tokio::time::timeout_at(deadline, socket.receive(&mut buf)).await else {
            break;
        };
        // A UDP socket may report an earlier destination's ICMP error on
        // the next receive. Keep listening within the original work budget.
        let (len, sender) = match result {
            Ok(packet) => packet,
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::ConnectionRefused
                        | ErrorKind::ConnectionReset
                        | ErrorKind::HostUnreachable
                        | ErrorKind::NetworkUnreachable
                        | ErrorKind::Interrupted
                        | ErrorKind::TimedOut
                ) =>
            {
                replies.processed += 1;
                if !logged_error {
                    log::debug!("Ignoring transient discovery receive error: {}", err.kind());
                    logged_error = true;
                }
                continue;
            }
            Err(err) => return Err(err.into()),
        };
        replies.accept(|| {
            if len == buf.len() {
                None
            } else {
                parse(sender, &buf[..len])
            }
        });
    }
    Ok(replies.devices)
}

#[derive(Default)]
struct Replies {
    processed: usize,
    seen: HashSet<String>,
    devices: Vec<DeviceInfo>,
}

impl Replies {
    fn full(&self) -> bool {
        self.processed >= MAX_DATAGRAMS || self.devices.len() >= MAX_RESULTS
    }

    fn accept(&mut self, parse: impl FnOnce() -> Option<DeviceInfo>) {
        if self.full() {
            return;
        }
        self.processed += 1;
        if let Some(device) = parse() {
            if self.seen.insert(device.host.clone()) {
                self.devices.push(device);
            }
        }
    }
}

// ============================================================================
// SSDP Discovery
// ============================================================================

/// Send an SSDP `M-SEARCH` and collect AMT devices that respond.
///
/// # Errors
///
/// Returns [`AmtError::Network`] when the multicast socket cannot be bound;
/// send failures are treated as "no devices" rather than errors.
pub async fn discover_ssdp(timeout: Duration) -> Result<Vec<DeviceInfo>, AmtError> {
    let scope = local_subnet_cidr()
        .and_then(|local| parse_ipv4_range(&local))
        .ok_or_else(|| AmtError::Discovery("No local IPv4 scope".into()))?;
    ssdp_in_scope(timeout, scope).await
}

async fn ssdp_in_scope(timeout: Duration, scope: Ipv4Range) -> Result<Vec<DeviceInfo>, AmtError> {
    let socket = TokioUdpSocket::bind("0.0.0.0:0").await?;

    let mx = timeout.as_secs().min(5).to_string();
    let request = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {SSDP_ADDR}\r\nMAN: \"ssdp:discover\"\r\nMX: {mx}\r\nST: ssdp:all\r\n\r\n"
    );

    if socket.send_to(request.as_bytes(), SSDP_ADDR).await.is_err() {
        // Multicast may be unavailable; treat as "no devices" rather than an error.
        log::debug!("SSDP multicast send failed");
        return Ok(Vec::new());
    }

    collect_replies(&socket, timeout, |sender, data| {
        ssdp_reply(scope, sender.ip(), data)
    })
    .await
}

fn ssdp_reply(scope: Ipv4Range, sender: IpAddr, data: &[u8]) -> Option<DeviceInfo> {
    let IpAddr::V4(ip) = sender else {
        return None;
    };
    if !(scope.min..=scope.max).contains(&u32::from(ip))
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return None;
    }
    let response = std::str::from_utf8(data).ok()?;
    if !response.starts_with("HTTP/1.1 200 ") || !response.to_ascii_lowercase().contains("intel") {
        return None;
    }
    let location = reqwest::Url::parse(&extract_header(response, "LOCATION")?).ok()?;
    let host = ip.to_string();
    if !location.username().is_empty()
        || location.password().is_some()
        || location.host_str()? != host
    {
        return None;
    }
    let port = match (location.scheme(), location.port()) {
        ("https", Some(AMT_HTTPS_PORT)) => AMT_HTTPS_PORT,
        ("http", Some(AMT_HTTP_PORT)) => AMT_HTTP_PORT,
        _ => return None,
    };
    Some(DeviceInfo {
        id: stable_device_id(&host),
        host,
        port,
        version: "Unknown".to_string(),
        mode: "Out-of-band".to_string(),
        status: "Unknown".to_string(),
        mac_address: String::new(),
        uuid: String::new(),
        serial_number: String::new(),
        manufacturer: "Intel".to_string(),
        model: "AMT Device".to_string(),
        firmware_version: String::new(),
        cert_fingerprint: String::new(),
        has_credentials: false,
    })
}

fn extract_header(block: &str, name: &str) -> Option<String> {
    let mut values = block
        .lines()
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim());
    let value = values.next()?;
    (!value.is_empty() && values.next().is_none()).then(|| value.to_owned())
}

/// Pull the hostname out of an `http://host:port/path` URL.
#[must_use]
pub fn host_from_url(url: &str) -> Option<String> {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = host.split(':').next()?.trim();
    (!host.is_empty()).then(|| host.to_string())
}

/// Pull the port out of an `http://host:port/path` URL, if explicit.
#[must_use]
pub fn port_from_url(url: &str) -> Option<u16> {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let port_str = authority.split(':').nth(1)?;
    port_str.parse().ok()
}

// ============================================================================
// Error Types
fn normalize_device_host(host: &str) -> String {
    let lowered = host.trim().to_lowercase();
    lowered.trim_end_matches('.').to_owned()
}

/// Derive a stable device identifier from the host address.
///
/// Discovery must not mint fresh UUIDs on every scan, otherwise stored
/// credentials (keyed by device id) would never match a re-discovered device.
/// Normalization matches Dart's `ManualDeviceService.stableDeviceId`.
fn stable_device_id(host: &str) -> String {
    use sha2::{Digest as Sha2Digest, Sha256};
    let normalized = normalize_device_host(host);
    let digest = Sha256::digest(normalized.as_bytes());
    format!("amt-{}", &hex::encode(digest)[..16])
}

// ============================================================================

/// Errors produced by the discovery layer.
#[derive(Debug, thiserror::Error)]
pub enum AmtError {
    /// Transport-level failure.
    #[error("Network error: {0}")]
    Network(#[from] std::io::Error),

    /// The scan could not be performed.
    #[error("Discovery failed: {0}")]
    Discovery(String),
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_matching_standard_endpoints_are_retained() {
        let scope = parse_ipv4_range("192.0.2.0/24").unwrap();
        let input = |sender: &str, location: &str| {
            let wire = format!("HTTP/1.1 200 OK\r\nServer: Intel\r\nLOCATION: {location}\r\n\r\n");
            ssdp_reply(scope, sender.parse().unwrap(), wire.as_bytes())
        };
        for invalid in [
            "https://192.0.2.9:16993/",
            "http://192.0.2.1:16993/",
            "https://192.0.2.1:9999/",
            "https://host.invalid:16993/",
            "https://user@192.0.2.1:16993/",
        ] {
            assert!(input("192.0.2.1", invalid).is_none());
        }
        assert!(input("198.51.100.1", "https://198.51.100.1:16993/").is_none());
        let mut replies = Replies::default();
        for _ in 0..=MAX_DATAGRAMS {
            replies.accept(|| input("192.0.2.1", "https://192.0.2.1:16993/"));
        }
        assert_eq!(replies.devices.len(), 1);
        assert_eq!(replies.devices[0].host, "192.0.2.1");
        assert_eq!(replies.devices[0].id, stable_device_id("192.0.2.1"));
        assert_eq!(replies.devices[0].cert_fingerprint, "");
        assert_eq!(replies.processed, MAX_DATAGRAMS);
    }

    #[tokio::test]
    async fn bounded_in_memory_replies_do_not_queue_after_saturation_or_cancel() {
        let mut replies = Replies::default();
        let scope = parse_ipv4_range("192.0.2.0/23").unwrap();
        for suffix in 0..=MAX_RESULTS {
            let ip = Ipv4Addr::from(scope.min + u32::try_from(suffix).unwrap());
            let wire =
                format!("HTTP/1.1 200 OK\r\nServer: Intel\r\nLOCATION: http://{ip}:16992/\r\n\r\n");
            replies.accept(|| ssdp_reply(scope, ip.into(), wire.as_bytes()));
            tokio::task::yield_now().await;
        }
        assert_eq!(replies.devices.len(), MAX_RESULTS);
        replies.accept(|| panic!("producer still running"));
    }

    struct ReceiveErrors {
        attempts: std::cell::Cell<usize>,
        kind: std::io::ErrorKind,
    }

    impl DatagramSource for ReceiveErrors {
        async fn receive(&self, buf: &mut [u8]) -> std::io::Result<(usize, std::net::SocketAddr)> {
            tokio::task::yield_now().await;
            let attempt = self.attempts.get() + 1;
            assert!(attempt <= MAX_DATAGRAMS, "receive budget exceeded");
            self.attempts.set(attempt);
            if attempt != 2 {
                return Err(self.kind.into());
            }
            let reply =
                b"HTTP/1.1 200 OK\r\nServer: Intel\r\nLOCATION: https://192.0.2.1:16993/\r\n\r\n";
            buf[..reply.len()].copy_from_slice(reply);
            Ok((reply.len(), "192.0.2.1:1900".parse().unwrap()))
        }
    }

    #[tokio::test]
    async fn receive_errors_count_toward_the_limit_without_losing_later_replies() {
        let scope = parse_ipv4_range("192.0.2.0/24").unwrap();
        let source = ReceiveErrors {
            attempts: std::cell::Cell::new(0),
            kind: std::io::ErrorKind::ConnectionRefused,
        };
        let devices = collect_replies(&source, Duration::from_secs(5), |sender, bytes| {
            ssdp_reply(scope, sender.ip(), bytes)
        })
        .await
        .unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].host, "192.0.2.1");
        assert_eq!(source.attempts.get(), MAX_DATAGRAMS);
    }

    #[tokio::test]
    async fn fatal_receive_errors_stop_immediately() {
        let source = ReceiveErrors {
            attempts: std::cell::Cell::new(0),
            kind: std::io::ErrorKind::PermissionDenied,
        };
        let result = collect_replies(&source, Duration::from_secs(5), |_, _| None).await;
        assert!(matches!(result, Err(AmtError::Network(e)) if e.kind() == source.kind));
        assert_eq!(source.attempts.get(), 1);
    }

    struct Fixture(tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>);
    impl DatagramSource for Fixture {
        async fn receive(&self, buf: &mut [u8]) -> std::io::Result<(usize, std::net::SocketAddr)> {
            let data = self.0.lock().await.recv().await.unwrap();
            buf[..data.len()].copy_from_slice(&data);
            Ok((data.len(), "192.0.2.1:623".parse().unwrap()))
        }
    }

    #[tokio::test]
    async fn cancelling_a_stalled_reader_drops_its_only_pending_datagram() {
        let targets = HashSet::from([Ipv4Addr::new(192, 0, 2, 1)]);
        let mut data = vec![0; 22];
        data[21] = 0x20;
        data[16..18].copy_from_slice(&AMT_HTTPS_PORT.to_be_bytes());
        for src in ["192.0.2.2:623", "192.0.2.1:1234"] {
            assert!(rmcp_reply(&targets, 0, src.parse().unwrap(), &data).is_none());
        }
        let src = "192.0.2.1:623".parse().unwrap();
        assert!(rmcp_reply(&targets, 0, src, &data).is_some());
        assert!(rmcp_reply(&targets, 1, src, &data).is_none());
        data[16..18].copy_from_slice(&9999u16.to_be_bytes());
        assert!(rmcp_reply(&targets, 0, src, &data).is_none());
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(data).unwrap();
        assert!(tx.try_send(Vec::new()).is_err());
        let fixture = Fixture(tokio::sync::Mutex::new(rx));
        let gate = tokio::sync::Semaphore::new(1);
        {
            let stalled = async {
                let _slot = gate.try_acquire().unwrap();
                let socket = fixture;
                collect_replies(&socket, Duration::from_secs(5), |src, bytes| {
                    rmcp_reply(&targets, 0, src, bytes)
                })
                .await
            };
            tokio::pin!(stalled);
            tokio::select! {
                biased;
                _ = &mut stalled => unreachable!(),
                () = tokio::task::yield_now() => {}
            }
            assert!(gate.try_acquire().is_err());
            assert_eq!(tx.capacity(), 1);
        }
        assert!(tx.is_closed());
        assert!(gate.try_acquire().is_ok());
    }

    #[tokio::test]
    async fn invalid_explicit_scope_does_not_fall_back_to_local_discovery() {
        assert!(matches!(
            discover_amd_devices(1, Some("invalid")).await,
            Err(AmtError::Discovery(_))
        ));
    }

    #[test]
    fn stable_device_id_matches_dart_normalization() {
        // Golden values shared with test/manual_device_test.dart.
        assert_eq!(stable_device_id("192.168.1.100"), "amt-2a39f1eedcd9f986");
        for host in [
            "nuc01.local",
            "Nuc01.local",
            "nuc01.local.",
            "  NUC01.LOCAL.. ",
        ] {
            assert_eq!(stable_device_id(host), "amt-aec7fd27f9830158", "{host}");
        }
        for host in ["büro.local", "  BÜRO.LOCAL. "] {
            assert_eq!(stable_device_id(host), "amt-d25d5ec6b895664d", "{host}");
        }
        assert_eq!(normalize_device_host("..."), "");
        assert_eq!(normalize_device_host("   "), "");
        assert_eq!(normalize_device_host("Nuc01.local."), "nuc01.local");
    }

    #[test]
    fn parses_single_host_range() {
        let range = parse_ipv4_range("192.168.1.42").expect("should parse");
        assert_eq!(range.min, range.max);
        assert_eq!(range.len(), 1);
        assert_eq!(ipv4_num_to_str(range.min), "192.168.1.42");
    }

    #[test]
    fn parses_cidr_range() {
        let range = parse_ipv4_range("10.0.0.0/24").expect("should parse");
        assert_eq!(range.len(), 256);
        assert_eq!(ipv4_num_to_str(range.min), "10.0.0.0");
        assert_eq!(ipv4_num_to_str(range.max), "10.0.0.255");
    }

    #[test]
    fn parses_cidr_with_non_zero_network_bits() {
        let range = parse_ipv4_range("192.168.5.77/24").expect("should parse");
        assert_eq!(ipv4_num_to_str(range.min), "192.168.5.0");
        assert_eq!(ipv4_num_to_str(range.max), "192.168.5.255");
    }

    #[test]
    fn parses_explicit_range() {
        let range = parse_ipv4_range("1.2.3.4-1.2.3.9").expect("should parse");
        assert_eq!(range.len(), 6);
        assert_eq!(ipv4_num_to_str(range.max), "1.2.3.9");
    }

    #[test]
    fn rejects_malformed_ranges() {
        assert!(parse_ipv4_range("not-an-ip").is_none());
        assert!(parse_ipv4_range("256.0.0.1").is_none());
        assert!(parse_ipv4_range("1.2.3").is_none());
        assert!(parse_ipv4_range("10.0.0.0/8").is_none()); // too broad
        assert!(parse_ipv4_range("1.2.3.9-1.2.3.4").is_none()); // inverted
    }

    #[test]
    fn builds_valid_rmcp_ping_with_correct_checksum() {
        let packet = build_rmcp_ping(0x42);

        // Reference layout from the original `MeshCommander` scanner.
        assert_eq!(
            &packet[..8],
            &[0x06, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x42]
        );
        assert_eq!(packet[IPMI_HEADER_LEN + 4], IPMI_CMD_GET_DEVICE_ID);

        // The IPMI portion (RMCP header excluded) must sum to zero mod 256.
        let sum: u32 = packet[IPMI_HEADER_LEN..]
            .iter()
            .map(|&b| u32::from(b))
            .sum();
        assert_eq!(sum % 256, 0, "checksum invalid: sum={sum}");
    }

    #[test]
    fn parses_amt_presence_response() {
        // Construct a response with port 16993, version 2.5, state Locked,
        // and the AMT signature at bytes 12..16.
        let mut data = vec![0u8; 24];
        data[9] = 0x42; // tag
        data[12..16].copy_from_slice(&[0x00, 0x00, 0x01, 0x57]);
        data[16] = (AMT_HTTPS_PORT >> 8) as u8; // high byte of port
        data[17] = (AMT_HTTPS_PORT & 0xff) as u8;
        data[18] = (2 << 4) | 5; // version 2.5
        data[19] = 0x02; // state = Locked

        let presence =
            parse_rmcp_presence(&data, Ipv4Addr::new(192, 168, 1, 50)).expect("should parse");

        assert_eq!(presence.tag, 0x42);
        assert_eq!(presence.port, AMT_HTTPS_PORT);
        assert_eq!(presence.version, "2.5");
        assert_eq!(presence.state, 2);
        assert!(!presence.dual_port);
        assert_eq!(presence.address.to_string(), "192.168.1.50");
        assert_eq!(rmcp_state_to_status(presence.state), "Locked");
    }

    #[test]
    fn detects_dual_port_and_unlocked_state() {
        let mut data = vec![0u8; 24];
        data[12..16].copy_from_slice(&[0x00, 0x00, 0x01, 0x57]);
        data[16] = 0x42; // 0x4200 = 16896
        data[17] = 0x00;
        data[19] = 0x05; // dual-port bit + state Unlocked

        let presence = parse_rmcp_presence(&data, Ipv4Addr::LOCALHOST).expect("should parse");
        assert!(presence.dual_port);
        assert_eq!(presence.https_port(), AMT_HTTPS_PORT);
        assert_eq!(rmcp_state_to_status(presence.state), "Unlocked");
    }

    #[test]
    fn ignores_non_amt_datagrams() {
        let short = vec![0u8; 10];
        assert!(parse_rmcp_presence(&short, Ipv4Addr::LOCALHOST).is_none());

        let wrong_signature = vec![0u8; 24];
        assert!(parse_rmcp_presence(&wrong_signature, Ipv4Addr::LOCALHOST).is_none());
    }

    #[test]
    fn converts_presence_to_device_info() {
        let mut data = vec![0u8; 24];
        data[12..16].copy_from_slice(&[0x00, 0x00, 0x01, 0x57]);
        data[16] = 0x42;
        data[17] = 0x00;
        data[18] = (11 << 4) | 8;

        let presence = parse_rmcp_presence(&data, Ipv4Addr::new(10, 0, 0, 5)).expect("parse");
        let info = presence.to_device_info();

        assert_eq!(info.host, "10.0.0.5");
        assert_eq!(info.version, "11.8");
        assert_eq!(info.manufacturer, "Intel");
    }

    #[test]
    fn extracts_ssdp_headers_case_insensitively() {
        let block =
            "HTTP/1.1 200 OK\r\nLocation: http://10.0.0.9:8080/d.xml\r\nServer: OS/Intel\r\n";
        assert_eq!(
            extract_header(block, "LOCATION").as_deref(),
            Some("http://10.0.0.9:8080/d.xml")
        );
        assert_eq!(extract_header(block, "X-Missing"), None);
    }

    #[test]
    fn parses_host_and_port_from_urls() {
        assert_eq!(
            host_from_url("http://10.0.0.9:8080/d.xml").as_deref(),
            Some("10.0.0.9")
        );
        assert_eq!(port_from_url("http://10.0.0.9:8080/d.xml"), Some(8080));
        assert_eq!(
            host_from_url("http://amt-local/d.xml").as_deref(),
            Some("amt-local")
        );
        assert_eq!(port_from_url("http://amt-local/d.xml"), None);
    }

    #[test]
    fn iterates_range_addresses() {
        let range = parse_ipv4_range("192.168.7.1-192.168.7.3").expect("parse");
        let addrs: Vec<Ipv4Addr> = range.iter().collect();
        assert_eq!(addrs.len(), 3);
        assert_eq!(addrs[0], Ipv4Addr::new(192, 168, 7, 1));
        assert_eq!(addrs[2], Ipv4Addr::new(192, 168, 7, 3));
    }

    #[test]
    fn ipv4_range_len_widens_before_arithmetic() {
        let full = parse_ipv4_range("0.0.0.0-255.255.255.255").expect("should parse");
        assert_eq!(full.len(), 1u64 << 32);
        assert!(full.len() > MAX_HOSTS);

        let inverted = Ipv4Range { min: 10, max: 5 };
        assert_eq!(inverted.len(), 0);
        assert!(inverted.is_empty());
    }

    #[tokio::test]
    async fn full_ipv4_range_is_rejected_by_max_hosts() {
        let err = discover_rmcp(Some("0.0.0.0-255.255.255.255"), Duration::from_secs(1))
            .await
            .expect_err("full IPv4 range must be rejected");
        assert!(matches!(err, AmtError::Discovery(_)));
    }

    #[test]
    fn short_rmcp_datagrams_do_not_panic() {
        for len in [20usize, 21] {
            let mut amt = vec![0u8; len];
            amt[12..16].copy_from_slice(&[0x00, 0x00, 0x01, 0x57]);
            assert!(parse_rmcp_presence(&amt, Ipv4Addr::new(192, 0, 2, 10)).is_some());

            let non_amt = vec![0u8; len];
            assert!(parse_rmcp_presence(&non_amt, Ipv4Addr::new(192, 0, 2, 10)).is_none());
        }
    }
}
