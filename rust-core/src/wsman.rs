//! Intel AMT WS-MAN communication layer.
//!
//! Implements the subset of the WS-Management protocol that Intel AMT devices
//! expose over HTTP(S) on ports 16992 (HTTP) and 16993 (HTTPS):
//!
//! * HTTP Digest authentication (RFC 7616, MD5 / MD5-sess / SHA-256)
//! * SOAP 1.2 envelope construction and response parsing
//! * Device capability and identity queries
//! * Redirection session control (KVM / SOL / IDER), see [`crate::kvm`] and
//!   [`crate::ider`]

mod xml;

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use md5::{Digest as Md5Digest, Md5};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use reqwest::Client;
#[allow(unused_imports)]
use sha2::{Digest as Sha2Digest, Sha256};
use uuid::Uuid;

use crate::api::DeviceInfo;

// ============================================================================
// Constants
// ============================================================================

/// Default WS-MAN resource path on an AMT device.
pub const WSMAN_PATH: &str = "/wsman";

/// AMT `RedirectionService` — controls KVM, SOL and IDER sessions.
pub const REDIRECTION_SERVICE_URI: &str =
    "http://intel.com/wbem/wscim/1/amt-schema/1/AMT_RedirectionService";

/// `AMT_SetupAndConfigurationService` — device identity and configuration.
pub const SETUP_SERVICE_URI: &str =
    "http://intel.com/wbem/wscim/1/amt-schema/1/AMT_SetupAndConfigurationService";

/// `AMT_ProtectionService` — presence/state information.
pub const PROTECTION_SERVICE_URI: &str =
    "http://intel.com/wbem/wscim/1/amt-schema/1/AMT_ProtectionService";

/// `CIM_SoftwareIdentity` — firmware version strings (`InstanceID` + `VersionString`).
const SOFTWARE_IDENTITY_URI: &str =
    "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_SoftwareIdentity";

/// `AMT_EthernetPortSettings` — MAC address and network configuration.
const ETHERNET_PORT_URI: &str =
    "http://intel.com/wbem/wscim/1/amt-schema/1/AMT_EthernetPortSettings";

/// `CIM_ComputerSystem` — host identity, including the AMT subsystem instance.
const COMPUTER_SYSTEM_URI: &str =
    "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ComputerSystem";

const SOAP_ENVELOPE_NS: &str = "http://www.w3.org/2003/05/soap-envelope";
/// WS-Addressing namespace AMT devices require (the 2004/08 revision; the
/// 2005/08 one is rejected with `MessageInformationHeaderRequired`).
const WSA_NS: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
const WSMAN_NS: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
const ENUMERATION_NS: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration";
const TRANSFER_NS: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer";

/// Map a bare WS-MAN operation name to its full WS-Addressing action URI.
/// Already-qualified URIs (containing `://`) pass through unchanged.
fn action_uri(action: &str) -> String {
    if action.contains("://") {
        return action.to_string();
    }
    match action {
        "Enumerate" | "Pull" => format!("{ENUMERATION_NS}/{action}"),
        other => format!("{TRANSFER_NS}/{other}"),
    }
}

// ============================================================================
// Digest Authentication
// ============================================================================

/// Hash algorithm negotiated with the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DigestAlgorithm {
    /// RFC 2617 default (`MD5`). This is what AMT devices negotiate by default.
    #[default]
    Md5,
    /// `MD5-sess` — session-based client nonce handling.
    Md5Sess,
    /// `SHA-256` (RFC 7616). Supported for newer firmware.
    Sha256,
}

impl DigestAlgorithm {
    /// Parse the value of the `algorithm=` challenge parameter.
    fn from_challenge(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "sha-256" | "sha256" => Some(Self::Sha256),
            "md5-sess" => Some(Self::Md5Sess),
            "md5" => Some(Self::Md5),
            _ => None,
        }
    }

    /// Compute HA1 = H(username:realm:password), applying the `-sess` variant
    /// when required.
    fn ha1(self, username: &str, realm: &str, password: &str, cnonce: &str, nonce: &str) -> String {
        let base = format!("{username}:{realm}:{password}");
        match self {
            DigestAlgorithm::Md5Sess => {
                // HA1 = H(H(username:realm:password):nonce:cnonce)
                let inner = hex_lower(md5_hash(base.as_bytes()));
                hex_lower(md5_hash(format!("{inner}:{nonce}:{cnonce}").as_bytes()))
            }
            DigestAlgorithm::Sha256 => hex_lower(sha256_hash(base.as_bytes())),
            Self::Md5 => hex_lower(md5_hash(base.as_bytes())),
        }
    }

    /// Compute HA2 = H(method:uri).
    fn ha2(self, method: &str, uri: &str) -> String {
        let input = format!("{method}:{uri}");
        match self {
            DigestAlgorithm::Sha256 => hex_lower(sha256_hash(input.as_bytes())),
            DigestAlgorithm::Md5 | DigestAlgorithm::Md5Sess => {
                hex_lower(md5_hash(input.as_bytes()))
            }
        }
    }

    /// Hex-digest arbitrary input with this algorithm.
    fn hash_hex(self, input: &[u8]) -> String {
        match self {
            DigestAlgorithm::Sha256 => hex_lower(sha256_hash(input)),
            DigestAlgorithm::Md5 | DigestAlgorithm::Md5Sess => hex_lower(md5_hash(input)),
        }
    }
}

fn md5_hash(input: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(input);
    hasher.finalize().into()
}

fn sha256_hash(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.finalize().into()
}

fn hex_lower(bytes: impl AsRef<[u8]>) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.as_ref().len() * 2);
    for byte in bytes.as_ref() {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// A parsed `WWW-Authenticate: Digest ...` challenge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DigestChallenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: String,
    pub algorithm: DigestAlgorithm,
    /// `qop` values offered by the server, e.g. `["auth"]`.
    pub qop: Vec<String>,
    /// `stale=true` means the nonce expired but credentials were valid.
    pub stale: bool,
    /// Server domain parameter, echoed back verbatim.
    pub domain: String,
}

impl DigestChallenge {
    /// Whether the server asked us to use quality-of-protection.
    fn supports_qop_auth(&self) -> bool {
        self.qop.iter().any(|q| q == "auth")
    }
}

/// Parse a `WWW-Authenticate` header value into a [`DigestChallenge`].
///
/// Handles quoted and unquoted parameters, comma-separated lists, and escaped
/// quotes inside quoted strings. Returns `None` if the header is not a Digest
/// challenge.
#[must_use]
pub fn parse_digest_challenge(header: &str) -> Option<DigestChallenge> {
    let trimmed = header.trim();
    let (scheme, rest) = trimmed.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("digest") {
        return None;
    }

    let mut challenge = DigestChallenge::default();
    for (key, value) in parse_digest_params(rest) {
        match key.to_ascii_lowercase().as_str() {
            "realm" => challenge.realm = value,
            "nonce" => challenge.nonce = value,
            "opaque" => challenge.opaque = value,
            "algorithm" => challenge.algorithm = DigestAlgorithm::from_challenge(&value)?,
            "qop" => {
                challenge.qop = value
                    .split(',')
                    .map(|q| q.trim().trim_matches('"').to_ascii_lowercase())
                    .filter(|q| !q.is_empty())
                    .collect();
            }
            "domain" => challenge.domain = value,
            "stale" => challenge.stale = value.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }

    if challenge.nonce.is_empty() || (!challenge.qop.is_empty() && !challenge.supports_qop_auth()) {
        return None;
    }
    Some(challenge)
}

/// Split a comma-separated list of `key=value` / `key="value"` pairs.
fn parse_digest_params(input: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        // Skip separators and whitespace.
        while i < bytes.len() && (bytes[i] == b',' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        // Read the key up to '='.
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        let key = input[key_start..i].trim().to_string();
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        // Read the value, honouring quoted strings with backslash escapes.
        let mut value = String::new();
        if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    value.push(bytes[i + 1] as char);
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    value.push(bytes[i] as char);
                    i += 1;
                }
            }
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            value = input[start..i].trim().to_string();
        }

        if !key.is_empty() {
            out.push((key, value));
        }
    }

    out
}

/// Build an `Authorization: Digest ...` header value for a request.
///
/// The digest response is computed per RFC 7616 §3.5:
/// `response = H(HA1:nonce:nc:cnonce:qop:HA2)` when `qop=auth` is offered,
/// otherwise the legacy `H(HA1:nonce:HA2)` form.
#[must_use]
pub fn build_digest_authorization(
    method: &str,
    uri: &str,
    username: &str,
    password: &str,
    challenge: &DigestChallenge,
) -> String {
    build_digest_authorization_with_cnonce(method, uri, username, password, challenge, None, 1)
}

/// Same as [`build_digest_authorization`] but lets callers pin the client
/// nonce and nonce count, which is required for retry-after-401 flows.
pub fn build_digest_authorization_with_cnonce(
    method: &str,
    uri: &str,
    username: &str,
    password: &str,
    challenge: &DigestChallenge,
    cnonce: Option<&str>,
    nc: u32,
) -> String {
    let cnonce = cnonce.map_or_else(random_cnonce, str::to_string);
    let nc = format!("{nc:08x}");

    let ha1 = challenge.algorithm.ha1(
        username,
        &challenge.realm,
        password,
        &cnonce,
        &challenge.nonce,
    );
    let ha2 = challenge.algorithm.ha2(method, uri);

    let response = if challenge.supports_qop_auth() {
        challenge
            .algorithm
            .hash_hex(format!("{ha1}:{}:{nc}:{cnonce}:auth:{ha2}", challenge.nonce).as_bytes())
    } else {
        challenge
            .algorithm
            .hash_hex(format!("{ha1}:{}:{ha2}", challenge.nonce).as_bytes())
    };

    let mut parts = vec![
        format!(r#"username="{}""#, escape_quoted(username)),
        format!(r#"realm="{}""#, escape_quoted(&challenge.realm)),
        format!(r#"nonce="{}""#, escape_quoted(&challenge.nonce)),
        format!(r#"uri="{}""#, escape_quoted(uri)),
        format!("response=\"{response}\""),
    ];

    if challenge.supports_qop_auth() {
        parts.push("qop=auth".to_string());
        parts.push(format!("nc={nc}"));
        parts.push(format!(r#"cnonce="{cnonce}""#));
    }

    parts.push(format!(
        "algorithm={}",
        match challenge.algorithm {
            DigestAlgorithm::Md5 => "MD5",
            DigestAlgorithm::Md5Sess => "MD5-sess",
            DigestAlgorithm::Sha256 => "SHA-256",
        }
    ));

    if !challenge.opaque.is_empty() {
        parts.push(format!(r#"opaque="{}""#, escape_quoted(&challenge.opaque)));
    }

    parts.join(", ")
}

/// Escape a value for inclusion inside a Digest quoted-string.
fn escape_quoted(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Generate a short random client nonce.
fn random_cnonce() -> String {
    Uuid::new_v4().simple().to_string()[..16].to_string()
}

// ============================================================================
// SOAP Envelope Construction
// ============================================================================

/// A WS-MAN request rendered as a SOAP 1.2 envelope.
#[derive(Debug, Clone)]
pub struct SoapRequest {
    /// WS-Man action, e.g. `Enumerate`, `Get`, `Pull`, or `RequestState`.
    pub action: String,
    /// Target resource URI.
    pub resource_uri: String,
    /// Optional selector set, e.g. `("SelectorName", "value")`.
    pub selectors: Vec<(String, String)>,
    /// Raw XML fragment placed inside the action element.
    pub body_xml: String,
    /// WS-Man operation timeout in seconds.
    pub operation_timeout: u32,
    /// Locale hint sent to the device.
    pub locale: String,
}

impl SoapRequest {
    /// Start building a request against `resource_uri` with `action`.
    #[must_use]
    pub fn new(action: impl Into<String>, resource_uri: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            resource_uri: resource_uri.into(),
            selectors: Vec::new(),
            body_xml: String::new(),
            // AMT firmware rejects short timeouts with `e:TimedOut`; the WS-MAN
            // spec default is one minute.
            operation_timeout: 60,
            locale: "en-US".to_string(),
        }
    }

    /// Add a selector to the request.
    #[must_use]
    pub fn with_selector(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.selectors.push((name.into(), value.into()));
        self
    }

    /// Replace the action element body with raw XML.
    #[must_use]
    pub fn with_body(mut self, xml: impl Into<String>) -> Self {
        self.body_xml = xml.into();
        self
    }

    /// Set the WS-Man operation timeout (seconds).
    #[must_use]
    pub fn with_timeout(mut self, seconds: u32) -> Self {
        self.operation_timeout = seconds;
        self
    }

    fn checked_envelope(&self) -> Result<String, AmtError> {
        let local = local_name(&self.action);
        let mut chars = local.chars();
        if !chars
            .next()
            .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
            || !chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
            || (!self.action.contains("://") && self.action != local)
        {
            return Err(AmtError::InvalidXml);
        }
        let envelope = self.to_envelope();
        let doc = xml::parse(&envelope)?;
        let root = doc.root_element();
        let mut bodies = root
            .children()
            .filter(|n| n.has_tag_name((SOAP_ENVELOPE_NS, "Body")));
        if bodies
            .next()
            .is_none_or(|body| body.children().filter(roxmltree::Node::is_element).count() != 1)
            || bodies.next().is_some()
        {
            return Err(AmtError::InvalidXml);
        }
        Ok(envelope)
    }

    /// Render the request as a SOAP 1.2 envelope string.
    ///
    /// The layout mirrors what AMT devices accept (verified against AMT
    /// 16.x): WS-Addressing headers in the 2004/08 namespace, `To` set to
    /// the relative `/wsman` path, and the selector set placed after
    /// `OperationTimeout`.
    #[must_use]
    pub fn to_envelope(&self) -> String {
        const LOG: &str = "http://intel.com/wbem/wscim/1/amt-schema/1/AMT_MessageLog";
        let message_id = Uuid::new_v4().to_string();

        // AMT 6+ uses a singleton event log with two keys. Both the native
        // bridge and the relay use this envelope. Preserve explicit selectors.
        let selectors_xml = if self.selectors.is_empty()
            && self.resource_uri == LOG
            && self.action == format!("{LOG}/GetRecords")
        {
            concat!(
                r#"<w:SelectorSet><w:Selector Name="CreationClassName">AMT_MessageLog</w:Selector>"#,
                r#"<w:Selector Name="Name">Intel(r) AMT:MessageLog 1</w:Selector></w:SelectorSet>"#
            ).to_owned()
        } else if self.selectors.is_empty() {
            String::new()
        } else {
            let mut s = String::from("<w:SelectorSet>");
            for (name, value) in &self.selectors {
                let _ = write!(
                    s,
                    "<w:Selector Name=\"{}\">{}</w:Selector>",
                    escape_xml(name),
                    escape_xml(value)
                );
            }
            s.push_str("</w:SelectorSet>");
            s
        };

        // Body element: Enumerate/Pull live in the enumeration namespace;
        // everything else uses the action's local name in no namespace.
        let body_inner = if self.body_xml.is_empty() {
            match self.action.as_str() {
                "Enumerate" | "Pull" => format!(
                    r#"<e:{action} xmlns:e="{ENUMERATION_NS}" />"#,
                    action = local_name(&self.action),
                ),
                _ => format!("<{} />", local_name(&self.action)),
            }
        } else {
            self.body_xml.clone()
        };

        let mut xml = String::with_capacity(640);
        xml.push_str(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
        let _ = write!(
            xml,
            r#"<s:Envelope xmlns:s="{SOAP_ENVELOPE_NS}" xmlns:w="{WSMAN_NS}" xmlns:a="{WSA_NS}" xmlns:e="{}">"#,
            escape_xml(&self.resource_uri)
        );
        xml.push_str("<s:Header>");
        // `mustUnderstand` on Action is required by the WS-Addressing spec and
        // expected by AMT firmware; without it some devices reject the request.
        let _ = write!(
            xml,
            r#"<a:Action a:mustUnderstand="true">{}</a:Action>"#,
            escape_xml(&action_uri(&self.action))
        );
        xml.push_str("<a:To>/wsman</a:To>");
        let _ = write!(
            xml,
            "<w:ResourceURI>{}</w:ResourceURI>",
            escape_xml(&self.resource_uri)
        );
        let _ = write!(xml, "<a:MessageID>uuid:{message_id}</a:MessageID>");
        xml.push_str(
            "<a:ReplyTo><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>",
        );
        let _ = write!(
            xml,
            "<w:OperationTimeout>PT{}S</w:OperationTimeout>",
            self.operation_timeout
        );
        xml.push_str(&selectors_xml);
        xml.push_str("</s:Header>");
        xml.push_str("<s:Body>");
        xml.push_str(&body_inner);
        xml.push_str("</s:Body>");
        xml.push_str("</s:Envelope>");
        xml
    }
}

/// Extract the local (prefix-free) name of an action such as
/// `http://dmtf.org/.../Enumerate` → `Enumerate`.
fn local_name(action: &str) -> String {
    action
        .rsplit(['/', ':'])
        .next()
        .unwrap_or(action)
        .to_string()
}

/// Escape a string for inclusion in XML text or an attribute value.
#[must_use]
pub fn escape_xml(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

// ============================================================================
// SOAP Response Parsing
// ============================================================================

/// A parsed WS-MAN response.
#[derive(Debug, Clone, Default)]
pub struct SoapResponse {
    /// Raw XML body of the response.
    pub xml: String,
    /// Fault string, if the device returned a SOAP fault.
    pub fault: Option<String>,
    /// HTTP status code the response arrived with.
    pub status: u16,
}

impl SoapResponse {
    /// Whether the response represents a successful WS-MAN operation.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.fault.is_none() && (200..300).contains(&self.status)
    }

    /// All `<w:Selector Name="...">value</w:Selector>` entries in the response.
    #[must_use]
    pub fn selectors(&self) -> HashMap<String, String> {
        let mut map = HashMap::new();
        if let Ok(doc) = xml::parse(&self.xml) {
            for node in doc
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "Selector")
            {
                if let (Some(name), Some(value)) = (
                    node.attribute("Name").or_else(|| node.attribute("name")),
                    node.text(),
                ) {
                    map.insert(name.to_string(), value.trim().to_string());
                }
            }
        }
        map
    }

    /// Find the first element whose local name matches `tag` and return its
    /// text content.
    #[must_use]
    pub fn find_text(&self, tag: &str) -> Option<String> {
        xml::texts(&self.xml, tag).into_iter().next()
    }

    /// Find every element whose local name matches `tag`.
    #[must_use]
    pub fn find_all_text(&self, tag: &str) -> Vec<String> {
        xml::texts(&self.xml, tag)
    }

    /// Look up a value by trying several candidate element names.
    #[must_use]
    pub fn find_any_text(&self, tags: &[&str]) -> Option<String> {
        tags.iter().find_map(|t| self.find_text(t))
    }
}

/// Pull `(Name, text)` pairs out of `<X Name="...">text</X>` elements.
/// Whether a SOAP fault string represents a transient device-side condition
/// worth retrying (as opposed to a permanent error like bad credentials).
fn is_transient_fault(fault: &str) -> bool {
    let f = fault.to_ascii_lowercase();
    f.contains("concurrency") || f.contains("timeout") || f.contains("locking")
}

#[must_use]
pub fn extract_fault(xml: &str) -> Option<String> {
    xml::fault(xml)
}

// ============================================================================
// Authenticated WS-MAN Client
// ============================================================================

/// Compute the SHA-256 fingerprint (lowercase hex) of a DER certificate.
#[must_use]
pub fn der_fingerprint(der: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(der);
    hex_lower(hasher.finalize())
}

/// Extract the leaf certificate's SHA-256 fingerprint from an HTTPS response.
///
/// Requires the client to be built with `.tls_info(true)`; returns `None` for
/// non-TLS responses or when the peer certificate is not available.
fn response_cert_fingerprint(response: &reqwest::Response) -> Option<String> {
    if response.url().scheme() != "https" {
        return None;
    }
    let tls_info = response.extensions().get::<reqwest::tls::TlsInfo>()?;
    let der = tls_info.peer_certificate()?;
    Some(der_fingerprint(der))
}

/// How strictly the TLS layer should validate the device certificate.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CertPolicy {
    /// Validate the certificate chain against the system trust store.
    ///
    #[default]
    SystemTrust,
    /// Accept any certificate chain, but require the leaf certificate's
    /// SHA-256 fingerprint to match the pinned value.
    ///
    /// This is the right policy for AMT devices with factory self-signed
    /// certificates that have been pinned out-of-band: the chain cannot be
    /// validated, but the pin still prevents man-in-the-middle attacks. The
    /// pin is enforced during each handshake and checked again on every response — a mismatch aborts the request
    /// with [`AmtError::CertPinMismatch`].
    PinOnly(String),
}

/// An authenticated WS-MAN session against a single AMT device.
#[derive(Clone)]
pub struct AmtWsmanClient {
    host: String,
    endpoint: reqwest::Url,
    port: u16,
    use_tls: bool,
    username: String,
    password: String,
    client: Client,
    challenge: Option<DigestChallenge>,
    /// Nonce count, incremented on each authenticated request.
    nonce_count: u32,
    /// Certificate validation policy applied to every request.
    cert_policy: CertPolicy,
    /// SHA-256 fingerprint (hex) captured from the most recent TLS response.
    captured_fingerprint: Arc<Mutex<Option<String>>>,
}

/// Keep raw FFI and proxy requests from bypassing power admission. IDER
/// also uses `RequestState`, with a different selector and resource.
#[must_use]
pub fn is_power_action(action: &str, resource: &str, body: &str) -> bool {
    let action = action.trim().to_ascii_lowercase();
    let resource = resource.to_ascii_lowercase();
    let body = body.to_ascii_lowercase();
    action.ends_with("requestpowerstatechange")
        || body.contains("requestpowerstatechange")
        || ((action.ends_with("requeststate") || body.contains("requeststate"))
            && (resource.contains("powerservice")
                || resource.contains("powermanagementservice")
                || body.contains("powerstate")))
}

/// Normalize the host for both saved-device comparisons and URL construction.
///
/// # Errors
/// Rejects invalid hostnames and ambiguous addresses.
pub fn device_host(host: &str) -> Result<String, AmtError> {
    crate::utils::sanitize_host(host).ok_or_else(|| AmtError::NotAmt("Invalid device host".into()))
}

#[must_use]
pub fn management_port(port: u16, use_tls: bool) -> u16 {
    if port != 0 {
        port
    } else if use_tls {
        16993
    } else {
        16992
    }
}

fn url_host(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// Observe the leaf certificate without completing TLS or sending HTTP.
///
/// # Errors
/// Rejects invalid hosts and missing peer certificates or a failed connection.
pub async fn observe_device_certificate(host: &str, port: u16) -> Result<String, AmtError> {
    let host = device_host(host)?;
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        crate::sol::observe_leaf(&host, management_port(port, true)),
    )
    .await
    .map_err(|_| AmtError::Auth("Device certificate probe timed out".into()))?
}

impl AmtWsmanClient {
    /// Use the system trust store for TLS. Application device paths use `approved`.
    ///
    /// # Errors
    /// Rejects invalid hosts and client initialization failures.
    pub fn new(
        host: &str,
        port: u16,
        username: &str,
        password: &str,
        use_tls: bool,
    ) -> Result<Self, AmtError> {
        Self::with_cert_policy(
            host,
            port,
            username,
            password,
            use_tls,
            CertPolicy::default(),
        )
    }

    /// The certificate observed during enrollment is not approval. Only the
    /// previously approved fingerprint can authorize authenticated TLS traffic.
    ///
    /// # Errors
    /// Rejects missing or inconsistent trust settings before device I/O.
    pub fn approved(
        host: &str,
        port: u16,
        username: &str,
        password: &str,
        use_tls: bool,
        pin: Option<&str>,
    ) -> Result<Self, AmtError> {
        let policy = match (use_tls, pin) {
            (true, Some(value)) => CertPolicy::PinOnly(value.to_owned()),
            (false, None) => CertPolicy::SystemTrust,
            _ => {
                return Err(AmtError::Auth(
                    "Verify the device transport and certificate first".into(),
                ))
            }
        };
        Self::with_cert_policy(host, port, username, password, use_tls, policy)
    }

    /// Create a client with an explicit certificate validation policy.
    ///
    /// See [`CertPolicy`] for the available strictness levels.
    ///
    /// # Errors
    /// Returns an error if the host, certificate policy or client builder is invalid.
    pub fn with_cert_policy(
        host: &str,
        port: u16,
        username: &str,
        password: &str,
        use_tls: bool,
        cert_policy: CertPolicy,
    ) -> Result<Self, AmtError> {
        let host = device_host(host)?;
        let port = management_port(port, use_tls);
        // Build the only permitted request URL before storing credentials.
        let scheme = if use_tls { "https" } else { "http" };
        let endpoint = reqwest::Url::parse(&format!(
            "{scheme}://{}:{port}{WSMAN_PATH}",
            url_host(&host)
        ))
        .map_err(|_| AmtError::NotAmt("Invalid management endpoint".into()))?;
        let mut builder = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(65))
            // AMT firmware intermittently rejects requests that reuse a pooled
            // connection with transient faults; fresh connections per request
            // are the most reliable mode observed against real devices.
            .pool_max_idle_per_host(0)
            // Attach the peer leaf certificate to responses so pinning can be
            // enforced from `TlsInfo` (reqwest does not expose rustls hooks).
            .tls_info(true);

        // On pinned self-signed devices enforce trust in the handshake,
        // before sending any SOAP body. Keep the response check as well.
        let cert_policy = match cert_policy {
            CertPolicy::PinOnly(pin) if use_tls => {
                let normalized: String = pin
                    .chars()
                    .filter(|c| *c != ':' && !c.is_whitespace())
                    .collect();
                let config = crate::sol::build_tls_config(Some(&normalized))?;
                builder = builder.use_preconfigured_tls((*config).clone());
                CertPolicy::PinOnly(normalized)
            }
            CertPolicy::PinOnly(_) => {
                return Err(AmtError::Auth("A pinned device requires TLS".into()))
            }
            CertPolicy::SystemTrust => CertPolicy::SystemTrust,
        };

        let client = builder.build()?;

        Ok(Self {
            host,
            endpoint,
            port,
            use_tls,
            username: username.to_string(),
            password: password.to_string(),
            client,
            challenge: None,
            nonce_count: 0,
            cert_policy,
            captured_fingerprint: Arc::new(Mutex::new(None)),
        })
    }

    /// Base URL of the device's WS-MAN endpoint.
    #[must_use]
    pub fn base_url(&self) -> String {
        let scheme = self.endpoint.scheme();
        format!("{scheme}://{}:{}", url_host(&self.host), self.port)
    }

    /// SHA-256 fingerprint (hex) captured from the most recent TLS response.
    #[must_use]
    pub fn captured_fingerprint(&self) -> Option<String> {
        self.captured_fingerprint
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// Username this client authenticates as.
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Verify the server certificate fingerprint against the pinned value.
    ///
    /// This is a no-op when the policy does not carry a pin or when TLS is
    /// not in use. Returns `Ok(())` if verification passes, or
    /// [`AmtError::CertPinMismatch`] describing the mismatch.
    fn verify_certificate_pin(&self) -> Result<(), AmtError> {
        let CertPolicy::PinOnly(expected) = &self.cert_policy else {
            return Ok(());
        };

        let captured = self
            .captured_fingerprint
            .lock()
            .ok()
            .and_then(|guard| guard.clone());

        match captured {
            Some(actual) if actual.eq_ignore_ascii_case(expected) => Ok(()),
            Some(actual) => Err(AmtError::CertPinMismatch {
                expected: expected.clone(),
                actual,
            }),
            // No fingerprint captured means the response did not come over a
            // verifiable TLS connection — refuse rather than silently pass.
            None => Err(AmtError::CertPinMismatch {
                expected: expected.clone(),
                actual: "<no certificate observed>".to_string(),
            }),
        }
    }

    /// Send a WS-MAN request and return the parsed response.
    ///
    /// Performs the 401 challenge/response handshake automatically, including
    /// one transparent retry when the server reports a stale nonce.
    ///
    /// # Errors
    ///
    /// Returns [`AmtError::Network`] on transport failure, [`AmtError::Auth`]
    /// when Digest authentication is rejected, [`AmtError::CertPinMismatch`]
    /// when certificate pinning is enabled and the fingerprint does not match,
    /// and [`AmtError::NotAmt`] when the endpoint does not present a Digest challenge.
    pub async fn request(&mut self, soap: &SoapRequest) -> Result<SoapResponse, AmtError> {
        if let CertPolicy::PinOnly(pin) = &self.cert_policy {
            if self.use_tls && (pin.len() != 64 || !pin.bytes().all(|c| c.is_ascii_hexdigit())) {
                return Err(AmtError::Auth(
                    "A verified SHA-256 certificate pin is required".into(),
                ));
            }
        }
        let mut last_fault = String::new();
        if is_power_action(&soap.action, &soap.resource_uri, &soap.body_xml) {
            return Err(AmtError::Auth("Use the journaled power API".into()));
        }

        // AMT firmware intermittently answers well-formed requests with
        // transient faults (e:Concurrency, e:TimedOut, SchemaValidationError).
        // Only repeat known reads. A transient fault after a write does
        // not establish that the device did nothing.
        let repeatable = matches!(soap.action.as_str(), "Get" | "Enumerate");
        for attempt in 0..3u8 {
            let response = self.request_once(soap).await?;

            if response.is_success() {
                return Ok(response);
            }

            let fault = response.fault.clone().unwrap_or_default();
            if !repeatable || !is_transient_fault(&fault) || attempt == 2 {
                return Ok(response);
            }

            log::debug!("Retrying transient WS-MAN fault (attempt {})", attempt + 1);
            last_fault = fault;
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }

        Err(AmtError::Soap(last_fault))
    }

    /// Single WS-MAN round trip including the digest challenge handshake.
    pub(crate) async fn request_once(
        &mut self,
        soap: &SoapRequest,
    ) -> Result<SoapResponse, AmtError> {
        let envelope = soap.checked_envelope()?;

        // Challenge with a read so a power write goes on the wire once.
        let power = is_power_action(&soap.action, &soap.resource_uri, &soap.body_xml);
        let mut response = if power {
            let probe = SoapRequest::new("Get", &soap.resource_uri).checked_envelope()?;
            let challenge = self.post_raw(&probe, None).await?;
            if challenge.status().as_u16() != 401 {
                return Err(AmtError::NotAmt("Expected a Digest challenge".into()));
            }
            challenge
        } else {
            self.post_raw(&envelope, None).await?
        };

        if response.status().as_u16() == 401 {
            let header = response
                .headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);

            let Some(header) = header else {
                return Err(AmtError::NotAmt(
                    "Device returned 401 without a WWW-Authenticate challenge".to_string(),
                ));
            };

            let challenge = parse_digest_challenge(&header)
                .ok_or_else(|| AmtError::Auth("Unsupported authentication challenge".into()))?;

            let auth = self.authorize("POST", WSMAN_PATH, &challenge);
            self.challenge = Some(challenge);

            response = self.post_raw(&envelope, Some(auth.as_str())).await?;

            // Retry once more if the nonce went stale between attempts.
            if !power && response.status().as_u16() == 401 {
                if let Some(header) = response
                    .headers()
                    .get(WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
                {
                    let challenge = parse_digest_challenge(&header).ok_or_else(|| {
                        AmtError::Auth("Unsupported authentication challenge".into())
                    })?;
                    if challenge.stale {
                        let auth = self.authorize("POST", WSMAN_PATH, &challenge);
                        self.challenge = Some(challenge);
                        response = self.post_raw(&envelope, Some(auth.as_str())).await?;
                    }
                }
            }
        }

        let status = response.status().as_u16();
        let body = xml::read(response).await?;

        if matches!(status, 401 | 403) {
            return Err(AmtError::Auth(
                "WS-MAN authentication failed — check username and password".to_string(),
            ));
        }

        let fault = extract_fault(&body);
        if !(200..300).contains(&status) && fault.is_none() {
            return Err(AmtError::NotAmt(format!("Unexpected HTTP status {status}")));
        }
        Ok(SoapResponse {
            xml: body,
            fault,
            status,
        })
    }

    /// Enumerate instances of a resource class.
    ///
    /// # Errors
    ///
    /// Propagates [`Self::request`] errors plus [`AmtError::Soap`] on fault.
    pub async fn enumerate(&mut self, resource_uri: &str) -> Result<SoapResponse, AmtError> {
        let soap = SoapRequest::new("Enumerate", resource_uri);
        let response = self.request(&soap).await?;
        if response.fault.is_some() {
            return Err(AmtError::Soap(response.fault.clone().unwrap_or_default()));
        }
        Ok(response)
    }

    /// Enumerate a resource and follow up with Pull requests until the full
    /// item set is returned.
    ///
    /// Follow the current context. Keep inline items and reject incomplete
    /// results if a sequence stalls or exceeds the page or byte budget.
    ///
    /// # Errors
    ///
    /// Returns transport, XML, budget and SOAP errors without partial results.
    pub async fn enumerate_all(&mut self, resource_uri: &str) -> Result<SoapResponse, AmtError> {
        let first = self.enumerate(resource_uri).await?;
        let mut pages = xml::Enumeration::default();
        let Some(mut token) = pages.push(&first)? else {
            return Ok(first);
        };
        loop {
            let body = format!(
                r#"<e:Pull xmlns:e="{ENUMERATION_NS}"><e:EnumerationContext>{}</e:EnumerationContext><e:MaxElements>32</e:MaxElements></e:Pull>"#,
                escape_xml(&token),
            );
            let soap = SoapRequest::new("Pull", resource_uri).with_body(body);
            let response = self.request(&soap).await?;
            let Some(next) = pages.push(&response)? else {
                return pages.finish();
            };
            token = next;
        }
    }

    /// Get a single resource instance identified by `selectors`.
    ///
    /// # Errors
    ///
    /// Propagates [`Self::request`] errors plus [`AmtError::Soap`] on fault.
    pub async fn get(
        &mut self,
        resource_uri: &str,
        selectors: &[(&str, &str)],
    ) -> Result<SoapResponse, AmtError> {
        let mut soap = SoapRequest::new("Get", resource_uri);
        for (name, value) in selectors {
            soap = soap.with_selector(*name, *value);
        }
        let response = self.request(&soap).await?;
        if let Some(fault) = response.fault.clone() {
            return Err(AmtError::Soap(fault));
        }
        Ok(response)
    }

    /// Invoke an action on a resource, sending `body_xml` as the payload.
    ///
    /// # Errors
    ///
    /// Propagates [`Self::request`] errors plus [`AmtError::Soap`] on fault.
    pub async fn invoke(
        &mut self,
        action: &str,
        resource_uri: &str,
        body_xml: &str,
    ) -> Result<SoapResponse, AmtError> {
        let soap = SoapRequest::new(action, resource_uri).with_body(body_xml);
        let response = self.request(&soap).await?;
        if let Some(fault) = response.fault.clone() {
            return Err(AmtError::Soap(fault));
        }
        Ok(response)
    }

    /// Sign a request using the currently cached challenge.
    fn authorize(&mut self, method: &str, uri: &str, challenge: &DigestChallenge) -> String {
        if self
            .challenge
            .as_ref()
            .is_none_or(|previous| previous.nonce != challenge.nonce)
        {
            self.nonce_count = 0;
        }
        self.nonce_count += 1;
        // The `Digest` scheme token is mandatory in the Authorization header.
        format!(
            "Digest {}",
            build_digest_authorization_with_cnonce(
                method,
                uri,
                &self.username,
                &self.password,
                challenge,
                None,
                self.nonce_count,
            )
        )
    }

    async fn post_raw(
        &self,
        envelope: &str,
        authorization: Option<&str>,
    ) -> Result<reqwest::Response, AmtError> {
        let mut builder = self
            .client
            .post(self.endpoint.clone())
            .header(CONTENT_TYPE, "application/soap+xml; charset=utf-8");

        if let Some(auth) = authorization {
            builder = builder.header(AUTHORIZATION, auth);
        }

        let response = builder.body(envelope.to_string()).send().await?;

        self.record_certificate(&response)?;
        Ok(response)
    }

    fn record_certificate(&self, response: &reqwest::Response) -> Result<(), AmtError> {
        // Capture the peer certificate fingerprint and enforce pinning on
        // every TLS response before any body bytes are consumed. The check is
        // driven by the policy, not by `use_tls`, so a pinned client can never
        // silently succeed over a transport without an observable certificate.
        match response_cert_fingerprint(response) {
            Some(fingerprint) => {
                if let Ok(mut captured) = self.captured_fingerprint.lock() {
                    *captured = Some(fingerprint.clone());
                }
                self.verify_certificate_pin()?;
            }
            // Pinned policy but no observable certificate — refuse rather
            // than silently pass.
            None if self.use_tls => {
                return Err(AmtError::Auth("Peer certificate unavailable".into()))
            }
            None => {}
        }

        Ok(())
    }
}

// ============================================================================
// Device Connection Testing
// ============================================================================

/// Probe an AMT device and build a [`DeviceInfo`] from its WS-MAN responses.
///
/// The probe issues three requests: an unauthenticated `GET` to confirm the
/// device speaks WS-MAN Digest, then authenticated `Enumerate` calls against
/// the setup and protection services to read identity and state.
///
/// # Errors
///
/// Returns [`AmtError::NotAmt`] when the endpoint is not an AMT device and
/// [`AmtError::Network`] / [`AmtError::Auth`] on transport or credential
/// failures.
pub async fn test_device_connection(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    use_tls: bool,
    certificate_pin: Option<&str>,
) -> Result<DeviceInfo, AmtError> {
    let mut client =
        AmtWsmanClient::approved(host, port, username, password, use_tls, certificate_pin)?;
    let resolved_port = client.port;

    // Step 1: confirm the endpoint presents a Digest challenge.
    let probe = client
        .client
        .get(client.endpoint.clone())
        .send()
        .await
        .map_err(AmtError::Network)?;

    client.record_certificate(&probe)?;

    if probe.status().as_u16() != 401 {
        return Err(AmtError::NotAmt(format!(
            "Expected a 401 Digest challenge from {host}, got {}",
            probe.status()
        )));
    }

    let challenge_header = probe
        .headers()
        .get(WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .ok_or_else(|| AmtError::NotAmt("No WWW-Authenticate header".to_string()))?;

    let _challenge = parse_digest_challenge(&challenge_header)
        .ok_or_else(|| AmtError::NotAmt("Expected a Digest challenge".into()))?;

    // Step 2: gather identity fields from the resources current AMT firmware
    // actually exposes (setup service, software identity, ethernet settings).
    let info = read_device_info(&mut client, host).await?;

    Ok(DeviceInfo {
        id: if info.uuid.is_empty() {
            Uuid::new_v4().to_string()
        } else {
            info.uuid.clone()
        },
        host: host.to_string(),
        port: resolved_port,
        version: info.version,
        mode: normalize_mode(&info.mode),
        status: normalize_status(&info.status),
        mac_address: info.mac_address,
        uuid: info.uuid,
        serial_number: info.serial_number,
        manufacturer: info.manufacturer,
        model: info.model,
        firmware_version: String::new(),
        cert_fingerprint: client
            .captured_fingerprint
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
            .unwrap_or_default(),
        has_credentials: !password.is_empty(),
    })
}

/// Identity and state fields gathered from a device during a probe.
struct ProbedInfo {
    version: String,
    mode: String,
    status: String,
    mac_address: String,
    serial_number: String,
    manufacturer: String,
    model: String,
    uuid: String,
}

// Prefer the short AMT id, then the descriptive firmware id used by
// amtsim. The first software component may be a placeholder or MEBx.
fn firmware_version<'a>(ids: &[String], versions: &'a [String]) -> Option<&'a String> {
    for target in ["AMT", "Intel(r) AMT: Firmware Version"] {
        if let Some((_, version)) = ids
            .iter()
            .zip(versions)
            .find(|(id, version)| id.as_str() == target && !version.is_empty())
        {
            return Some(version);
        }
    }
    versions.first()
}

/// Read identity fields from the resources current AMT firmware exposes.
///
/// Older firmware answered `Get`/`Enumerate` on `AMT_SetupAndConfigurationService`
/// with `VersionCurrent` and friends; modern firmware (16.x) returns only
/// provisioning fields there and serves the version from
/// `CIM_SoftwareIdentity` and the MAC from `AMT_EthernetPortSettings`. Each
/// resource is probed independently so a single unsupported one degrades to
/// defaults instead of failing the whole probe. All reads use the full
/// Enumerate + Pull flow because `Enumerate` alone yields only an
/// `EnumerationContext` and plain `Get` is rejected with a schema fault.
async fn read_device_info(client: &mut AmtWsmanClient, host: &str) -> Result<ProbedInfo, AmtError> {
    let mut info = ProbedInfo {
        version: "Unknown".to_string(),
        mode: "Out-of-band".to_string(),
        status: "Unknown".to_string(),
        mac_address: String::new(),
        serial_number: String::new(),
        manufacturer: "Intel".to_string(),
        model: "AMT Device".to_string(),
        uuid: String::new(),
    };

    // Setup service: provisioning state and system name.
    match client.enumerate_all(SETUP_SERVICE_URI).await {
        Ok(resp) => {
            if let Some(name) = resp.find_text("SystemName") {
                if !name.is_empty() {
                    info.model = name;
                }
            }
            if let Some(mode) = resp.find_text("OperatingMode") {
                info.mode = mode;
            }
        }
        Err(AmtError::Soap(_)) => log::debug!("Optional device resource unavailable on {host}"),
        Err(err) => return Err(err),
    }

    // Software identity: firmware version (InstanceID "AMT").
    match client.enumerate_all(SOFTWARE_IDENTITY_URI).await {
        Ok(resp) => {
            let ids = resp.find_all_text("InstanceID");
            let versions = resp.find_all_text("VersionString");
            if let Some(version) = firmware_version(&ids, &versions) {
                info.version.clone_from(version);
            }
        }
        Err(AmtError::Soap(_)) => log::debug!("Optional device resource unavailable on {host}"),
        Err(err) => return Err(err),
    }

    // Ethernet port settings: MAC address.
    match client.enumerate_all(ETHERNET_PORT_URI).await {
        Ok(resp) => {
            if let Some(mac) = resp.find_text("MACAddress") {
                info.mac_address = mac;
            }
        }
        Err(AmtError::Soap(_)) => log::debug!("Optional device resource unavailable on {host}"),
        Err(err) => return Err(err),
    }

    // Computer system: host GUID via OtherIdentifyingInfo (hex-encoded),
    // falling back to the AMT subsystem instance name.
    match client.enumerate_all(COMPUTER_SYSTEM_URI).await {
        Ok(resp) => {
            if let Some(guid) = resp.find_text("OtherIdentifyingInfo") {
                info.uuid = guid;
            }
        }
        Err(AmtError::Soap(_)) => log::debug!("Optional device resource unavailable on {host}"),
        Err(err) => return Err(err),
    }

    Ok(info)
}

/// Normalize an AMT operating mode string to `in-band` / `out-of-band`.
fn normalize_mode(raw: &str) -> String {
    if raw.contains("in-band") || raw.contains("In-band") || raw.contains("InBand") {
        "in-band".to_string()
    } else {
        "out-of-band".to_string()
    }
}

/// Normalize an AMT status string to a small vocabulary used by the UI.
fn normalize_status(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("lock") && !lower.contains("unlocked") {
        "Locked".to_string()
    } else if lower.contains("unlock") {
        "Unlocked".to_string()
    } else if lower.contains("not configured") || lower.contains("notconfigured") {
        "Not configured".to_string()
    } else {
        raw.to_string()
    }
}

// ============================================================================
// Serial-over-LAN Session
// ============================================================================

/// Start a Serial-over-LAN (SOL) session on COM2 via the `RedirectionService`.
///
/// The returned [`crate::api::SerialSession`] carries the session identifier that
/// the relay server uses to attach a WebSocket to the CIRA channel.
///
/// # Errors
///
/// Returns [`AmtError::InvalidBaud`] for unsupported rates and propagates
/// WS-MAN errors from the `RequestState` invocation.
pub async fn start_serial(
    device_id: &str,
    client: &mut AmtWsmanClient,
    baud_rate: u32,
) -> Result<crate::api::SerialSession, AmtError> {
    validate_baud_rate(baud_rate)?;

    // RequestState with MuxInstanceType=CIRA (SOL) and MuxTypeEnum=COM2.
    let body = serial_start_body(baud_rate);

    let response = client
        .invoke("RequestState", REDIRECTION_SERVICE_URI, &body)
        .await?;

    let session_id = response
        .find_any_text(&["SessionIdentification", "SessionID"])
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    Ok(crate::api::SerialSession {
        session_id,
        device_id: device_id.to_string(),
        baud_rate,
        status: "Connected".to_string(),
    })
}

/// End a Serial-over-LAN session via `EndSession` on the `RedirectionService`.
///
/// # Errors
///
/// Propagates WS-MAN errors from the `EndSession` invocation.
pub async fn end_serial(client: &mut AmtWsmanClient, session_id: &str) -> Result<(), AmtError> {
    let body = format!(
        concat!("<e:EndSession>", "{}", "</e:EndSession>"),
        serial_selector(session_id),
    );

    client
        .invoke("EndSession", REDIRECTION_SERVICE_URI, &body)
        .await?;
    Ok(())
}

fn serial_start_body(baud_rate: u32) -> String {
    format!(
        concat!(
            "<e:RequestState>",
            "<w:SelectorSet>",
            "<w:Selector Name=\"MuxInstanceType\">CIRA</w:Selector>",
            "<w:Selector Name=\"MuxTypeEnum\">COM2</w:Selector>",
            "</w:SelectorSet>",
            "<InputData><RS232Config>",
            "<BaudRate>{baud_rate}</BaudRate>",
            "<DataBits>8</DataBits>",
            "<Parity>None</Parity>",
            "<StopBits>1</StopBits>",
            "<FifoEnabled>true</FifoEnabled>",
            "</RS232Config></InputData>",
            "</e:RequestState>"
        ),
        baud_rate = baud_rate,
    )
}

fn serial_selector(session_id: &str) -> String {
    format!(
        r#"<w:SelectorSet><w:Selector Name="SessionIdentification">{}</w:Selector></w:SelectorSet>"#,
        escape_xml(session_id)
    )
}

/// Reject baud rates outside the range RS-232 supports.
fn validate_baud_rate(baud: u32) -> Result<(), AmtError> {
    const VALID: &[u32] = &[
        110, 300, 600, 1_200, 2_400, 4_800, 9_600, 19_200, 38_400, 57_600, 115_200, 230_400,
        460_800, 921_600,
    ];
    if VALID.contains(&baud) {
        Ok(())
    } else {
        Err(AmtError::InvalidBaud(baud))
    }
}

// ============================================================================
// Error Types
// ============================================================================

/// Errors produced by the WS-MAN layer.
#[derive(Debug, thiserror::Error)]
pub enum AmtError {
    /// Malformed or incomplete XML, or a response outside the supported limits.
    #[error("Invalid or incomplete WS-MAN XML, or response limit exceeded")]
    InvalidXml,
    /// Transport-level failure talking to the device.
    #[error("Network error: {0}")]
    Network(#[from] reqwest::Error),

    /// Authentication was rejected or the challenge could not be parsed.
    #[error("Auth error: {0}")]
    Auth(String),

    /// The endpoint did not behave like an Intel AMT device.
    #[error("Not an AMT device: {0}")]
    NotAmt(String),

    /// Certificate pinning verification failed.
    #[error("Certificate pin mismatch: expected {expected}, got {actual}")]
    CertPinMismatch { expected: String, actual: String },

    /// The device returned a SOAP fault.
    #[error("SOAP error: {0}")]
    Soap(String),

    /// The requested baud rate is not supported by AMT SOL.
    #[error("Invalid baud rate: {0}")]
    InvalidBaud(u32),
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_log_keys_only_apply_to_the_matching_read() {
        let uri = "http://intel.com/wbem/wscim/1/amt-schema/1/AMT_MessageLog";
        let action = format!("{uri}/GetRecords");
        let request = SoapRequest::new(&action, uri);
        let xml = request.to_envelope();
        assert!(xml.contains("Intel(r) AMT:MessageLog 1"));
        assert!(xml.contains(r#"Name="CreationClassName">AMT_MessageLog"#));
        assert!(!request
            .with_selector("Name", "fixture")
            .to_envelope()
            .contains("MessageLog 1"));
        assert!(!SoapRequest::new(&action, "urn:other")
            .to_envelope()
            .contains("SelectorSet"));
        assert!(!SoapRequest::new("Enumerate", uri)
            .to_envelope()
            .contains("SelectorSet"));
    }

    #[test]
    fn prefers_amt_firmware_over_other_software_components() {
        let ids = [
            "MEBx".into(),
            "Intel(r) AMT: Firmware Version".into(),
            "AMT".into(),
        ];
        let versions = ["0.0.0".into(), "14.0.45".into(), "16.1".into()];
        assert_eq!(firmware_version(&ids, &versions), Some(&versions[2]));
        assert_eq!(firmware_version(&ids[..2], &versions), Some(&versions[1]));
        assert_eq!(firmware_version(&[], &versions), Some(&versions[0]));
        assert_eq!(firmware_version(&ids, &[]), None);
    }

    #[test]
    fn parses_md5_challenge_without_qop() {
        let header = r#"Digest realm="AMT", nonce="abc123", stale=false"#;
        let challenge = parse_digest_challenge(header).expect("should parse");
        assert_eq!(challenge.realm, "AMT");
        assert_eq!(challenge.nonce, "abc123");
        assert!(!challenge.stale);
        assert!(matches!(challenge.algorithm, DigestAlgorithm::Md5));
        assert_eq!(challenge.qop, Vec::<String>::new());
    }

    #[test]
    fn parses_sha256_challenge_with_qop_and_opaque() {
        let header = r#"Digest realm="Intel AMT", nonce="XYZ", algorithm=SHA-256, qop="auth", opaque="op1", stale=TRUE"#;
        let challenge = parse_digest_challenge(header).expect("should parse");
        assert!(matches!(challenge.algorithm, DigestAlgorithm::Sha256));
        assert_eq!(challenge.qop, vec!["auth".to_string()]);
        assert_eq!(challenge.opaque, "op1");
        assert!(challenge.stale);
    }

    #[test]
    fn rejects_non_digest_and_missing_nonce() {
        assert!(parse_digest_challenge("Basic realm=\"x\"").is_none());
        assert!(parse_digest_challenge(r#"Digest realm="x""#).is_none());
    }

    #[test]
    fn handles_escaped_quotes_in_realm() {
        let header = r#"Digest realm="say \"hi\"", nonce="n1""#;
        let challenge = parse_digest_challenge(header).expect("should parse");
        assert_eq!(challenge.realm, r#"say "hi""#);
    }

    #[test]
    fn md5_response_matches_rfc_reference_vector() {
        // RFC 2617 §3.5 worked example: MeeGo / secret, GET /dir/index.html,
        // nonce cd44addbd49ef578, nc=00000001, cnonce=0a4f113b.
        let mut challenge = DigestChallenge {
            realm: "testrealm@host.com".to_string(),
            nonce: "cd44addbd49ef578".to_string(),
            ..DigestChallenge::default()
        };
        challenge.qop.push("auth".to_string());

        let auth = build_digest_authorization_with_cnonce(
            "GET",
            "/dir/index.html",
            "MeeGo",
            "secret",
            &challenge,
            Some("0a4f113b"),
            1,
        );

        assert!(
            auth.contains(r#"response="9a4972e824bdda0f7fbfa8316f6db15d""#),
            "{auth}"
        );
        assert!(auth.contains("qop=auth"));
        assert!(auth.contains("nc=00000001"));
        assert!(auth.contains(r#"cnonce="0a4f113b""#));
        assert!(auth.contains("algorithm=MD5"));
    }

    #[test]
    fn omits_qop_when_not_offered() {
        let challenge = DigestChallenge {
            realm: "r".to_string(),
            nonce: "n".to_string(),
            ..DigestChallenge::default()
        };
        let auth = build_digest_authorization("POST", "/wsman", "u", "p", &challenge);
        assert!(!auth.contains("qop="));
        assert!(!auth.contains("nc="));
    }

    #[test]
    fn builds_envelope_with_selectors_and_action() {
        let soap = SoapRequest::new("Enumerate", SETUP_SERVICE_URI)
            .with_selector("SelectorName", "value&co");

        let xml = soap.to_envelope();
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        // Full WS-Addressing action URI in the 2004/08 namespace, with
        // mustUnderstand as required by the addressing spec.
        assert!(xml.contains(
            r#"<a:Action a:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</a:Action>"#
        ));
        assert!(xml.contains(&format!(
            "<w:ResourceURI>{SETUP_SERVICE_URI}</w:ResourceURI>"
        )));
        // Selectors live in the header, after OperationTimeout.
        assert!(xml.contains(r#"Name="SelectorName">value&amp;co</w:Selector>"#));
        assert!(xml.contains("<w:OperationTimeout>PT60S</w:OperationTimeout>"));
        let timeout_pos = xml.find("<w:OperationTimeout>").unwrap();
        let selector_pos = xml.find("<w:SelectorSet>").unwrap();
        assert!(
            timeout_pos < selector_pos,
            "SelectorSet must follow OperationTimeout"
        );
        // To is the relative /wsman path and ReplyTo uses the anonymous role.
        assert!(xml.contains("<a:To>/wsman</a:To>"));
        assert!(xml.contains(
            "<a:ReplyTo><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>"
        ));
        // Enumerate body element carries the enumeration namespace.
        assert!(xml.contains(
            r#"<e:Enumerate xmlns:e="http://schemas.xmlsoap.org/ws/2004/09/enumeration" />"#
        ));
    }

    #[test]
    fn maps_bare_actions_to_full_uris() {
        assert_eq!(
            action_uri("Get"),
            "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get"
        );
        assert_eq!(
            action_uri("Pull"),
            "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull"
        );
        assert_eq!(
            action_uri(
                "http://intel.com/wbem/wscim/1/amt-schema/1/AMT_RedirectionService/RequestState"
            ),
            "http://intel.com/wbem/wscim/1/amt-schema/1/AMT_RedirectionService/RequestState"
        );
    }

    #[test]
    fn extracts_text_and_selectors_from_response() {
        let xml = r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:n="urn:device" xmlns:e="urn:enum"><s:Body>
            <e:EnumerateResponse>
              <e:EnumerationContext>ctx-1</e:EnumerationContext>
              <Items>
                <n:AMT_SetupAndConfigurationService>
                  <n:SelectorSet>
                    <n:Selector Name="Manufacturer">Intel Corp</n:Selector>
                    <n:Selector Name="ProductSKU">Q45</n:Selector>
                  </n:SelectorSet>
                  <n:VersionCurrent>11.8.50</n:VersionCurrent>
                </n:AMT_SetupAndConfigurationService>
              </Items>
            </e:EnumerateResponse>
          </s:Body></s:Envelope>"#;

        let response = SoapResponse {
            xml: xml.to_string(),
            fault: None,
            status: 200,
        };

        assert!(response.is_success());
        assert_eq!(
            response.find_text("VersionCurrent").as_deref(),
            Some("11.8.50")
        );
        let selectors = response.selectors();
        assert_eq!(
            selectors.get("Manufacturer").map(String::as_str),
            Some("Intel Corp")
        );
        assert_eq!(selectors.get("ProductSKU").map(String::as_str), Some("Q45"));
    }

    #[test]
    fn serial_envelopes_bind_namespaces_and_escape_identifiers() {
        let id = "<&'quoted>";
        for (action, body) in [
            ("RequestState", serial_start_body(9600)),
            (
                "EndSession",
                format!("<e:EndSession>{}</e:EndSession>", serial_selector(id)),
            ),
        ] {
            let request = SoapRequest::new(action, REDIRECTION_SERVICE_URI).with_body(body);
            let envelope = request.checked_envelope().unwrap();
            let doc = xml::parse(&envelope).unwrap();
            assert!(doc
                .descendants()
                .any(|n| n.has_tag_name((REDIRECTION_SERVICE_URI, action))));
            assert!(doc.descendants().any(|n| n.has_tag_name((WSA_NS, "Action"))
                && n.text() == Some(action_uri(action).as_str())));
            if action == "EndSession" {
                assert!(doc
                    .descendants()
                    .any(|n| n.has_tag_name((WSMAN_NS, "Selector")) && n.text() == Some(id)));
            }
        }
        for action in ["", "not valid", "1bad", "x:y", "bad/thing", "<tag>"] {
            assert!(SoapRequest::new(action, "urn:test")
                .checked_envelope()
                .is_err());
        }
        assert!(SoapRequest::new("Get", "urn:test")
            .with_body("<unknown:Tag/>")
            .checked_envelope()
            .is_err());
    }

    #[test]
    fn detects_soap_fault() {
        let xml = "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'><s:Body><s:Fault><s:Reason><s:Text>Access Denied</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>";
        let response = SoapResponse {
            xml: xml.to_string(),
            fault: extract_fault(xml),
            status: 500,
        };
        assert!(!response.is_success());
        assert_eq!(response.fault.as_deref(), Some("Access Denied"));
    }

    #[test]
    fn normalizes_mode_and_status() {
        assert_eq!(normalize_mode("in-band"), "in-band");
        assert_eq!(normalize_mode("Out-of-band"), "out-of-band");
        assert_eq!(normalize_status("Locked"), "Locked");
        assert_eq!(normalize_status("Unlocked"), "Unlocked");
        assert_eq!(normalize_status("Not Configured"), "Not configured");
    }

    #[test]
    fn rejects_unsupported_baud_rate() {
        assert!(validate_baud_rate(115_200).is_ok());
        assert!(matches!(
            validate_baud_rate(12345),
            Err(AmtError::InvalidBaud(12345))
        ));
    }

    #[test]
    fn decodes_xml_entities() {
        assert_eq!(
            xml::texts("<T>a &amp; b &lt;c&gt; &#65;&#x42;</T>", "T"),
            ["a & b <c> AB"]
        );
    }

    fn fixture_password() -> String {
        Uuid::new_v4().to_string()
    }

    #[test]
    fn digest_requires_supported_parameters_and_counts_per_nonce() {
        assert!(parse_digest_challenge(r#"Digest nonce="a", algorithm=other"#).is_none());
        assert!(parse_digest_challenge(r#"Digest nonce="a", qop="auth-int""#).is_none());
        let initial = parse_digest_challenge(
            r#"Digest realm = "a,b", nonce= "a", qop="auth", algorithm="SHA-256""#,
        )
        .unwrap();
        assert_eq!(initial.realm, "a,b");
        let mut client =
            AmtWsmanClient::new("localhost", 0, "admin", &fixture_password(), false).unwrap();
        assert!(client
            .authorize("POST", "/wsman", &initial)
            .contains("nc=00000001"));
        client.challenge = Some(initial.clone());
        assert!(client
            .authorize("POST", "/wsman", &initial)
            .contains("nc=00000002"));
        let changed = DigestChallenge {
            nonce: Uuid::new_v4().to_string(),
            ..initial
        };
        assert!(client
            .authorize("POST", "/wsman", &changed)
            .contains("nc=00000001"));
    }

    #[test]
    fn base_url_respects_tls_flag() {
        let plain =
            AmtWsmanClient::new("10.0.0.5", 16992, "admin", &fixture_password(), false).unwrap();
        assert_eq!(plain.base_url(), "http://10.0.0.5:16992");

        let tls =
            AmtWsmanClient::new("10.0.0.5", 16993, "admin", &fixture_password(), true).unwrap();
        assert_eq!(tls.base_url(), "https://10.0.0.5:16993");
    }

    #[test]
    fn endpoint_is_independent_of_credentials() {
        let password = fixture_password();
        let client =
            AmtWsmanClient::new("[::1]", 443, "user@example.com", &password, true).unwrap();
        assert_eq!(client.endpoint.as_str(), "https://[::1]/wsman");
        assert_eq!(client.base_url(), "https://[::1]:443");
        assert_eq!(client.endpoint.username(), "");
        assert!(client.endpoint.password().is_none());
    }

    #[test]
    fn default_cert_policy_uses_system_trust() {
        assert_eq!(CertPolicy::default(), CertPolicy::SystemTrust);
        let client =
            AmtWsmanClient::new("10.0.0.5", 16993, "admin", &fixture_password(), true).unwrap();
        assert_eq!(client.cert_policy, CertPolicy::SystemTrust);
        assert!(client.captured_fingerprint().is_none());
    }

    #[test]
    fn approved_client_requires_consistent_identity_before_io() {
        let password = fixture_password();
        let pin = "AB:".repeat(31) + "AB";
        for (tls, value) in [
            (true, None),
            (true, Some("bad")),
            (false, Some(pin.as_str())),
        ] {
            assert!(AmtWsmanClient::approved("localhost", 0, "a", &password, tls, value).is_err());
        }
        let tls = AmtWsmanClient::approved("[::1]", 0, "a", &password, true, Some(&pin)).unwrap();
        assert_eq!(tls.base_url(), "https://[::1]:16993");
        assert_eq!(tls.cert_policy, CertPolicy::PinOnly("AB".repeat(32)));
        assert_eq!(
            AmtWsmanClient::approved("::1", 0, "a", &password, false, None)
                .unwrap()
                .base_url(),
            "http://[::1]:16992"
        );
        assert!(
            AmtWsmanClient::approved("user@host", 0, "a", &password, true, Some(&pin)).is_err()
        );
    }

    #[tokio::test]
    async fn plain_http_completes_digest_handshake() {
        // Sanity check that the digest handshake path still works end-to-end
        // against a local mock that challenges once and then accepts. The
        // mock reads requests until it has answered two, so connection
        // reuse by the client pool cannot deadlock the test.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                if request.to_ascii_lowercase().contains("authorization:") {
                    let body = r#"<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body><p:EnumerateResponse xmlns:p="http://intel.com/wbem/wscim/1/amt-schema/1/AMT_RedirectionService">
    <p:AMT_RedirectionService><w:SelectorSet xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"/></p:AMT_RedirectionService>
  </p:EnumerateResponse></s:Body>
</s:Envelope>"#;
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                    let _ = stream.flush();
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"AMT\", nonce=\"abc123\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    let _ = stream.flush();
                }
            }
        });

        let mut client = AmtWsmanClient::new(
            &addr.ip().to_string(),
            addr.port(),
            "admin",
            &fixture_password(),
            false,
        )
        .unwrap();
        let soap = SoapRequest::new("Enumerate", REDIRECTION_SERVICE_URI);
        let response = client.request(&soap).await.expect("request should succeed");
        assert!(response.is_success(), "status {}", response.status);
        assert!(response.fault.is_none());
    }

    #[tokio::test]
    async fn probe_keeps_uuid_and_mac_separate() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../test/fixtures/device_identity.json")).unwrap();
        let uuid = fixture["uuid"].as_str().unwrap().to_string();
        let mac = fixture["macAddress"].as_str().unwrap().to_string();
        assert_ne!(uuid, mac);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_uuid = uuid.clone();
        let server_mac = mac.clone();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            // GET challenge plus an unauthenticated and authenticated Enumerate
            // for each of the four resources read_device_info probes.
            for _ in 0..9 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                if request.to_ascii_lowercase().contains("authorization:") {
                    let body = if request.contains(SETUP_SERVICE_URI) {
                        r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:n="urn:fixture"><s:Body><n:AMT_SetupAndConfigurationService><n:SystemName>Lab Node</n:SystemName><n:OperatingMode>2</n:OperatingMode></n:AMT_SetupAndConfigurationService></s:Body></s:Envelope>"#.to_string()
                    } else if request.contains(SOFTWARE_IDENTITY_URI) {
                        r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:n="urn:fixture"><s:Body><n:CIM_SoftwareIdentity><n:InstanceID>AMT</n:InstanceID><n:VersionString>16.1.5</n:VersionString></n:CIM_SoftwareIdentity></s:Body></s:Envelope>"#.to_string()
                    } else if request.contains(ETHERNET_PORT_URI) {
                        format!(
                            r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:n="urn:fixture"><s:Body><n:AMT_EthernetPortSettings><n:MACAddress>{server_mac}</n:MACAddress></n:AMT_EthernetPortSettings></s:Body></s:Envelope>"#
                        )
                    } else {
                        format!(
                            r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:n="urn:fixture"><s:Body><n:CIM_ComputerSystem><n:OtherIdentifyingInfo>{server_uuid}</n:OtherIdentifyingInfo></n:CIM_ComputerSystem></s:Body></s:Envelope>"#
                        )
                    };
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                    let _ = stream.flush();
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"AMT\", nonce=\"abc123\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    let _ = stream.flush();
                }
            }
        });

        let device = test_device_connection(
            &addr.ip().to_string(),
            addr.port(),
            "admin",
            &fixture_password(),
            false,
            None,
        )
        .await
        .expect("probe should succeed");
        assert_eq!(device.uuid, uuid);
        assert_eq!(device.mac_address, mac);
        assert_ne!(device.uuid, device.mac_address);
        assert_eq!(device.version, "16.1.5");
        assert_eq!(device.model, "Lab Node");
    }
}
