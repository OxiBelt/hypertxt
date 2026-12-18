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

use alloc::vec::Vec;
use core::fmt;

use crate::capsule::varint;
use crate::masque;
use crate::message::{RequestHead, ResponseHead};
use crate::status::StatusCode;
use crate::version::Version;

pub use crate::masque::{Target, TargetError, TargetHost};
pub use template::{DEFAULT_PATH, InvalidTemplate, Template};

/// The upgrade token of UDP proxying (§3, §11.1).
pub const UPGRADE_TOKEN: &str = "connect-udp";

/// The Context ID of UDP payloads (§4).
pub const UDP_CONTEXT_ID: u64 = 0;

/// The longest UDP payload, which the UDP header bounds (§5).
pub const MAX_UDP_PAYLOAD: usize = 65_527;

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
    masque::is_upgrade(head, UPGRADE_TOKEN)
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
    if !masque::is_valid_request(head, UPGRADE_TOKEN) {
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
    masque::is_success(head, version, UPGRADE_TOKEN)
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
