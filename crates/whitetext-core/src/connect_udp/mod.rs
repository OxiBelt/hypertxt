//! Proxying UDP in HTTP (RFC 9298), without I/O.
//!
//! A client opens a UDP tunnel through a proxy with a request for the
//! `connect-udp` upgrade token, whose URI is the proxy's URI
//! [`Template`] expanded with the target's host and port (§2, §3). The
//! tunnel uses the Capsule Protocol ([`crate::capsule`]); UDP payloads
//! travel in HTTP Datagrams with Context ID 0 (§4, §5).
//!
//! ```
//! use whitetext_core::connect_udp::{self, Datagram, Target, Template};
//!
//! let template = Template::parse(
//!     "https://example.org/.well-known/masque/udp/{target_host}/{target_port}/",
//! )?;
//! let target: Target = "[2001:db8::42]:443".parse()?;
//! let uri = template.expand(&target)?;
//! assert_eq!(
//!     uri.to_string(),
//!     "https://example.org/.well-known/masque/udp/2001%3Adb8%3A%3A42/443/"
//! );
//!
//! // The proxy finds the target in the request's path.
//! let found = template.match_target(uri.path_and_query().as_str())?;
//! assert_eq!(found, target);
//!
//! // UDP payloads in HTTP Datagrams.
//! let mut datagram = Vec::new();
//! connect_udp::encode_udp_payload(b"payload", &mut datagram)?;
//! assert_eq!(connect_udp::decode_datagram(&datagram)?, Datagram::Udp(b"payload"));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! [`check_request`] checks the HTTP/1.1 and HTTP/2 forms of the request
//! (§3.2, §3.4) and finds its target; [`check_response`] tells a client
//! whether the response is a success (§3.3, §3.5). As RFC 9484 and RFC
//! 9931 update RFC 9298, a client over HTTP/1.1 must not send datagrams
//! before the 101 response; the Tokio client never sends any before the
//! response.

mod template;
#[cfg(test)]
mod tests;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use core::str::FromStr;

use crate::capsule::{self, varint};
use crate::field;
use crate::header::{HeaderMap, HeaderName};
use crate::message::{RequestHead, ResponseHead};
use crate::method::Method;
use crate::status::StatusCode;
use crate::uri::percent;
use crate::version::Version;

pub use template::{DEFAULT_PATH, InvalidTemplate, Template};

/// The upgrade token of UDP proxying (§3, §11.1).
pub const UPGRADE_TOKEN: &str = "connect-udp";

/// The Context ID of UDP payloads (§4).
pub const UDP_CONTEXT_ID: u64 = 0;

/// The longest UDP payload, which the UDP header bounds (§5).
pub const MAX_UDP_PAYLOAD: usize = 65_527;

/// The host of a target (§3): a DNS name, or an IPv4 or IPv6 address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TargetHost {
    /// A registered name, such as a DNS name: unreserved characters and
    /// sub-delimiters of RFC 3986, not empty.
    Name(String),
    /// An IPv4 address.
    Ipv4(Ipv4Addr),
    /// An IPv6 address; zone identifiers are not supported (§3).
    Ipv6(Ipv6Addr),
}

impl TargetHost {
    /// The value of `target_host`: the name or address, an IPv6 address
    /// without brackets.
    fn to_variable(&self) -> String {
        match self {
            Self::Name(name) => name.clone(),
            Self::Ipv4(addr) => addr.to_string(),
            Self::Ipv6(addr) => addr.to_string(),
        }
    }

    /// Reads a decoded `target_host`.
    fn parse(host: &str) -> Result<Self, TargetError> {
        if host.contains(':') {
            return host
                .parse()
                .map(Self::Ipv6)
                .map_err(|_| TargetError::InvalidHost);
        }
        if let Ok(addr) = host.parse() {
            return Ok(Self::Ipv4(addr));
        }
        if host.is_empty() || !host.bytes().all(is_reg_name) {
            return Err(TargetError::InvalidHost);
        }
        Ok(Self::Name(String::from(host)))
    }
}

impl fmt::Display for TargetHost {
    /// The host as in an authority: IPv6 addresses in brackets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.write_str(name),
            Self::Ipv4(addr) => write!(f, "{addr}"),
            Self::Ipv6(addr) => write!(f, "[{addr}]"),
        }
    }
}

/// Where a UDP tunnel goes (§3): a host and a port from 1 to 65535.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    /// The host.
    pub host: TargetHost,
    /// The port, never 0.
    pub port: u16,
}

impl Target {
    /// A target; fails for port 0 or a name that is empty or holds other
    /// than unreserved characters and sub-delimiters.
    pub fn new(host: TargetHost, port: u16) -> Result<Self, TargetError> {
        if port == 0 {
            return Err(TargetError::InvalidPort);
        }
        if let TargetHost::Name(name) = &host {
            TargetHost::parse(name)?;
        }
        Ok(Self { host, port })
    }

    /// The target of the values of `target_host` and `target_port` in a
    /// request, still percent-encoded (§3): neither may be empty, an
    /// IPv6 address has no brackets, and the port is a decimal number
    /// from 1 to 65535.
    pub fn from_variables(host: &str, port: &str) -> Result<Self, TargetError> {
        let host = percent::decode(host.as_bytes()).map_err(|_| TargetError::InvalidHost)?;
        let host = core::str::from_utf8(&host).map_err(|_| TargetError::InvalidHost)?;
        let port = percent::decode(port.as_bytes()).map_err(|_| TargetError::InvalidPort)?;
        if port.is_empty() || port.len() > 5 || !port.iter().all(u8::is_ascii_digit) {
            return Err(TargetError::InvalidPort);
        }
        let port = core::str::from_utf8(&port)
            .ok()
            .and_then(|p| p.parse().ok())
            .ok_or(TargetError::InvalidPort)?;
        Self::new(TargetHost::parse(host)?, port)
    }

    /// The socket address, when the host is an IP address.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match self.host {
            TargetHost::Ipv4(addr) => Some(SocketAddr::from((addr, self.port))),
            TargetHost::Ipv6(addr) => Some(SocketAddr::from((addr, self.port))),
            TargetHost::Name(_) => None,
        }
    }
}

impl fmt::Display for Target {
    /// `host:port`, IPv6 addresses in brackets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

impl FromStr for Target {
    type Err = TargetError;

    /// Parses `host:port`, IPv6 addresses in brackets.
    fn from_str(s: &str) -> Result<Self, TargetError> {
        let (host, port) = s.rsplit_once(':').ok_or(TargetError::InvalidPort)?;
        let host = match host.strip_prefix('[') {
            Some(inner) => inner.strip_suffix(']').ok_or(TargetError::InvalidHost)?,
            None if host.contains(':') => return Err(TargetError::InvalidHost),
            None => host,
        };
        let port = port.parse().map_err(|_| TargetError::InvalidPort)?;
        Self::new(TargetHost::parse(host)?, port)
    }
}

/// Why a request names no valid target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetError {
    /// The request's path and query do not match the template.
    NoMatch,
    /// `target_host` is empty or not a name, IPv4 or IPv6 address.
    InvalidHost,
    /// `target_port` is empty or not a number from 1 to 65535.
    InvalidPort,
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoMatch => "request does not match the URI template",
            Self::InvalidHost => "invalid target_host",
            Self::InvalidPort => "invalid target_port",
        })
    }
}

impl core::error::Error for TargetError {}

/// Why a request is not a valid UDP proxying request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestError {
    /// Not a `connect-udp` request: neither an HTTP/1.1 `Upgrade` nor an
    /// extended `CONNECT` for it.
    NotConnectUdp,
    /// A `connect-udp` request that breaks §3.2, §3.4 or the Capsule
    /// Protocol (content fields, RFC 9297 §3.2): it is malformed.
    Malformed,
    /// Its target: see [`TargetError`].
    Target(TargetError),
}

impl RequestError {
    /// The status to refuse the request with: 404 (Not Found) when it
    /// does not match the template, 400 (Bad Request) otherwise (§3.2).
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Target(TargetError::NoMatch) => StatusCode::NOT_FOUND,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConnectUdp => f.write_str("not a connect-udp request"),
            Self::Malformed => f.write_str("malformed connect-udp request"),
            Self::Target(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for RequestError {}

impl From<TargetError> for RequestError {
    fn from(error: TargetError) -> Self {
        Self::Target(error)
    }
}

/// Whether `head` is a `connect-udp` request, valid or not: an extended
/// `CONNECT` with `connect-udp` as `:protocol`, or an HTTP/1.1 request
/// with `connect-udp` in `Upgrade`.
pub fn is_connect_udp(head: &RequestHead) -> bool {
    head.protocol
        .as_ref()
        .is_some_and(|p| p.as_str().eq_ignore_ascii_case(UPGRADE_TOKEN))
        || head.version == Version::Http11 && lists(&head.headers, &HeaderName::UPGRADE)
}

/// Checks a UDP proxying request (§3.2, §3.4) and finds its target in its
/// path and query with `template`.
///
/// Over HTTP/1.1: `GET`, a single `Host` field, `Connection: upgrade` and
/// `Upgrade: connect-udp`. Over HTTP/2: an extended `CONNECT` with
/// `connect-udp`, an authority, and a scheme and path. Neither may carry
/// content fields (RFC 9297 §3.2). The scheme and authority of the
/// template are not compared: they name the proxy.
pub fn check_request(head: &RequestHead, template: &Template) -> Result<Target, RequestError> {
    if !is_connect_udp(head) {
        return Err(RequestError::NotConnectUdp);
    }
    let valid = match head.version {
        Version::Http11 => {
            head.method == Method::GET
                && head.protocol.is_none()
                && head.headers.get_all(HeaderName::HOST).count() == 1
                && only_token(&head.headers)
                && head.headers.get_all(HeaderName::CONNECTION).any(|value| {
                    field::list(value.as_bytes()).any(|o| o.eq_ignore_ascii_case(b"upgrade"))
                })
        }
        Version::Http2 => {
            head.method == Method::CONNECT
                && head.authority.is_some()
                && head.scheme.is_some()
                && head.path.as_ref().is_some_and(|p| !p.as_str().is_empty())
        }
        _ => false,
    };
    if !valid || capsule::check_request(head).is_err() {
        return Err(RequestError::Malformed);
    }
    let path = head.path.as_ref().ok_or(RequestError::Malformed)?;
    Ok(template.match_target(path.as_str())?)
}

/// Whether a response to a UDP proxying request is a success (§3.3,
/// §3.5): 101 with `Connection: upgrade` and a single `Upgrade:
/// connect-udp` over HTTP/1.1, a 2xx status over HTTP/2, and no content
/// fields (RFC 9297 §3.2). Any other response means the request failed,
/// and the client must abort it.
pub fn check_response(head: &ResponseHead, version: Version) -> bool {
    let status = match version {
        Version::Http11 => {
            head.status == StatusCode::SWITCHING_PROTOCOLS
                && only_token(&head.headers)
                && head.headers.get_all(HeaderName::CONNECTION).any(|value| {
                    field::list(value.as_bytes()).any(|o| o.eq_ignore_ascii_case(b"upgrade"))
                })
        }
        _ => head.status.is_success(),
    };
    status && capsule::check_response(head).is_ok()
}

/// Whether some `Upgrade` field lists `connect-udp`.
fn lists(headers: &HeaderMap, name: &HeaderName) -> bool {
    headers.get_all(name).any(|value| {
        field::list(value.as_bytes()).any(|t| t.eq_ignore_ascii_case(UPGRADE_TOKEN.as_bytes()))
    })
}

/// Whether there is a single `Upgrade` field holding only `connect-udp`.
fn only_token(headers: &HeaderMap) -> bool {
    let mut fields = headers.get_all(HeaderName::UPGRADE);
    let (Some(value), None) = (fields.next(), fields.next()) else {
        return false;
    };
    let mut tokens = field::list(value.as_bytes());
    tokens
        .next()
        .is_some_and(|t| t.eq_ignore_ascii_case(UPGRADE_TOKEN.as_bytes()))
        && tokens.next().is_none()
}

/// The payload of an HTTP Datagram of a UDP tunnel (§5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Datagram<'a> {
    /// A UDP payload (Context ID 0), at most [`MAX_UDP_PAYLOAD`] bytes.
    Udp(&'a [u8]),
    /// A payload of another context, which an extension defines. A
    /// receiver drops one whose context it does not know (§5).
    Other {
        /// The Context ID: even ones are allocated by the client, odd ones
        /// by the proxy (§4).
        context_id: u64,
        /// The payload.
        payload: &'a [u8],
    },
}

/// Why an HTTP Datagram cannot be read or written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DatagramError {
    /// The datagram has no Context ID.
    Truncated,
    /// A UDP payload is longer than [`MAX_UDP_PAYLOAD`]: a receiver must
    /// abort the stream (§5).
    TooLong,
}

impl fmt::Display for DatagramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "HTTP Datagram without a Context ID",
            Self::TooLong => "UDP payload longer than 65527 bytes",
        })
    }
}

impl core::error::Error for DatagramError {}

/// Reads the payload of an HTTP Datagram (§5). A UDP payload longer than
/// [`MAX_UDP_PAYLOAD`] fails with [`DatagramError::TooLong`], after which
/// the stream must be aborted.
pub fn decode_datagram(datagram: &[u8]) -> Result<Datagram<'_>, DatagramError> {
    let (context_id, len) = varint::decode(datagram).ok_or(DatagramError::Truncated)?;
    let payload = &datagram[len..];
    if context_id != UDP_CONTEXT_ID {
        return Ok(Datagram::Other {
            context_id,
            payload,
        });
    }
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(DatagramError::TooLong);
    }
    Ok(Datagram::Udp(payload))
}

/// Appends the HTTP Datagram payload of a UDP payload (§5): Context ID 0
/// and the payload, which may be empty but not longer than
/// [`MAX_UDP_PAYLOAD`].
pub fn encode_udp_payload(payload: &[u8], out: &mut Vec<u8>) -> Result<(), DatagramError> {
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(DatagramError::TooLong);
    }
    out.push(0);
    out.extend_from_slice(payload);
    Ok(())
}

/// A byte of a registered name: unreserved characters and
/// sub-delimiters (RFC 3986 §3.2.2), without percent-encodings since the
/// value is decoded.
fn is_reg_name(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
        )
}
