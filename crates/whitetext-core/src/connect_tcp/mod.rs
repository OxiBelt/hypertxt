//! Template-driven TCP proxying (CONNECT-TCP,
//! draft-ietf-httpbis-connect-tcp-18), without I/O.
//!
//! A client opens a TCP connection through a proxy with a request for the
//! `connect-tcp` upgrade token, whose URI is the proxy's URI [`Template`]
//! expanded with the target's host and port (§3), as for UDP proxying
//! (RFC 9298). Unlike the classic `CONNECT` method, the proxy then has an
//! origin and a path of its own. The tunnel uses the Capsule Protocol
//! ([`crate::capsule`]): TCP payload travels in [`DATA`] capsules, and
//! [`FINAL_DATA`] carries the last of it and stands for the TCP FIN
//! (§3.1, §3.5).
//!
//! ```
//! use whitetext_core::connect_tcp::{self, Target, Template};
//!
//! let template = Template::parse(
//!     "https://example.org/.well-known/masque/tcp/{target_host}/{target_port}/",
//! )?;
//! let target: Target = "[2001:db8::1]:443".parse()?;
//! let uri = template.expand(&target)?;
//! assert_eq!(
//!     uri.to_string(),
//!     "https://example.org/.well-known/masque/tcp/2001%3Adb8%3A%3A1/443/"
//! );
//!
//! // The proxy finds the target in the request's path.
//! let found = template.match_target(uri.path_and_query().as_str())?;
//! assert_eq!(found, target);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! [`check_request`] checks the HTTP/1.1 and HTTP/2 forms of the request
//! (§3.2, §3.3) and finds its target; [`check_response`] tells a client
//! whether the response is a success. The [`Decoder`] and [`Encoder`]
//! carry TCP payload in capsules and tell a clean end (`FINAL_DATA`) from
//! an abrupt or invalid one (§3.5, §3.5.1), which an endpoint passes on as
//! a TCP RST. [`prepare_response`] keeps HTTP/1.1 refusals out of caches
//! (§3.4.3); [`classic_connect_refusal`] and [`suggests_connect_tcp`] are
//! the two sides of moving from classic `CONNECT` to CONNECT-TCP (§5.2).
//!
//! The draft asks implementations of this version to use the upgrade
//! token `connect-tcp-12` for interoperability tests, until the RFC
//! registers `connect-tcp` (§8.1.1): requests may carry either
//! ([`Token`]), and a proxy answers with the one it was asked for.
//!
//! Over HTTP/1.1 a client must not send TCP payload before the 101
//! response (§4.1); over HTTP/2 it may, and the proxy holds it until the
//! TCP connection is open, or drops it if that fails. Neither side sends
//! trailer fields (§4.3).

mod stream;
mod template;
#[cfg(test)]
mod tests;

use core::fmt;

use crate::field;
use crate::header::{HeaderName, HeaderValue};
use crate::masque;
use crate::message::{RequestHead, ResponseHead};
use crate::status::StatusCode;
use crate::version::Version;

pub use crate::masque::{Target, TargetError, TargetHost};
pub use stream::{DATA, Decoder, Encoder, Event, FINAL_DATA, StreamError};
pub use template::{DEFAULT_PATH, InvalidTemplate, Template};

/// The upgrade token of CONNECT-TCP (§3, §8.1).
pub const UPGRADE_TOKEN: &str = "connect-tcp";

/// The upgrade token that implementations of this draft use in
/// interoperability tests (§8.1.1).
pub const INTEROP_UPGRADE_TOKEN: &str = "connect-tcp-12";

/// The status codes that are heuristically cacheable (RFC 9110 §15.1).
const HEURISTICALLY_CACHEABLE: [u16; 12] =
    [200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501];

/// Which upgrade token a CONNECT-TCP request uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Token {
    /// `connect-tcp`, the token the draft registers (§8.1).
    #[default]
    ConnectTcp,
    /// `connect-tcp-12`, the token of interoperability tests (§8.1.1).
    Interop,
}

impl Token {
    /// Both tokens.
    pub const ALL: [Self; 2] = [Self::ConnectTcp, Self::Interop];

    /// The token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConnectTcp => UPGRADE_TOKEN,
            Self::Interop => INTEROP_UPGRADE_TOKEN,
        }
    }

    /// The token named `token`, case-insensitively.
    pub fn from_name(token: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|t| t.as_str().eq_ignore_ascii_case(token))
    }

    /// The token that `head` asks for, valid or not: the `:protocol` of an
    /// extended `CONNECT`, or for an HTTP/1.1 request `connect-tcp` when
    /// `Upgrade` lists it and otherwise `connect-tcp-12` when it lists
    /// that. A request that lists both is malformed either way.
    pub fn of_request(head: &RequestHead) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|t| masque::is_upgrade(head, t.as_str()))
    }
}

impl fmt::Display for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A valid CONNECT-TCP request: where it goes, and with which token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The target.
    pub target: Target,
    /// The upgrade token, which a success response repeats.
    pub token: Token,
}

/// Why a request is not a valid CONNECT-TCP request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestError {
    /// Not a CONNECT-TCP request: neither an HTTP/1.1 `Upgrade` nor an
    /// extended `CONNECT` for either [`Token`].
    NotConnectTcp,
    /// A CONNECT-TCP request that breaks §3.2, §3.3 or the Capsule
    /// Protocol (content fields, RFC 9297 §3.2): a client error (§3.3).
    Malformed,
    /// Its target: see [`TargetError`].
    Target(TargetError),
}

impl RequestError {
    /// The status to refuse the request with (§4.2): 404 (Not Found) when
    /// it does not match the template, 400 (Bad Request) otherwise.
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
            Self::NotConnectTcp => f.write_str("not a connect-tcp request"),
            Self::Malformed => f.write_str("malformed connect-tcp request"),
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

/// Whether `head` is a CONNECT-TCP request, valid or not: an extended
/// `CONNECT` with `connect-tcp` (or `connect-tcp-12`) as `:protocol`, or
/// an HTTP/1.1 request with it in `Upgrade`.
pub fn is_connect_tcp(head: &RequestHead) -> bool {
    Token::of_request(head).is_some()
}

/// Checks a CONNECT-TCP request (§3.2, §3.3) and finds its target in its
/// path and query with `template`.
///
/// Over HTTP/1.1: `GET`, a single `Host` field, `Connection: upgrade` and
/// a single `Upgrade` field with only the token. Over HTTP/2: an extended
/// `CONNECT` with the token, an authority, and a scheme and path. Neither
/// may carry content fields (RFC 9297 §3.2). The template's variables and
/// their values must meet the rules of UDP proxying (§3, RFC 9298 §2,
/// §3). The scheme and authority of the template are not compared: they
/// name the proxy.
pub fn check_request(head: &RequestHead, template: &Template) -> Result<Request, RequestError> {
    let token = Token::of_request(head).ok_or(RequestError::NotConnectTcp)?;
    if !masque::is_valid_request(head, token.as_str()) {
        return Err(RequestError::Malformed);
    }
    let path = head.path.as_ref().ok_or(RequestError::Malformed)?;
    let target = template.match_target(path.as_str())?;
    Ok(Request { target, token })
}

/// Whether a response to a CONNECT-TCP request for `token` is a success:
/// 101 with `Connection: upgrade` and a single `Upgrade` field with only
/// the token over HTTP/1.1 (§3.2), a 2xx status over HTTP/2, and no
/// content fields (RFC 9297 §3.2). Any other final response means that the
/// proxy opened no TCP connection (§4.2); over HTTP/1.1 the client may
/// reuse the connection for other requests (§3.2).
pub fn check_response(head: &ResponseHead, version: Version, token: Token) -> bool {
    masque::is_success(head, version, token.as_str())
}

/// Prepares a proxy's response to a CONNECT-TCP request over HTTP/1.x,
/// where its method is the cacheable `GET` (§3.4.3): it removes the
/// caching fields (`Cache-Control`, `Expires`, `Pragma`, `Age`, `ETag`
/// and `Last-Modified`), and a heuristically cacheable status, such as
/// 404 (Not Found) or 501 (Not Implemented), gets `Cache-Control:
/// no-store`. Leaves HTTP/2 responses, which answer `CONNECT`, alone.
pub fn prepare_response(head: &mut ResponseHead, version: Version) {
    if !matches!(version, Version::Http10 | Version::Http11) {
        return;
    }
    for name in CACHING_FIELDS {
        head.headers.remove(name);
    }
    if HEURISTICALLY_CACHEABLE.contains(&head.status.as_u16()) {
        head.headers.append(
            HeaderName::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
}

/// The fields that a CONNECT-TCP response over HTTP/1.x does without
/// (§3.4.3): those of caching (RFC 9111 §5) and of validation (RFC 9110
/// §8.8).
const CACHING_FIELDS: [HeaderName; 6] = [
    HeaderName::CACHE_CONTROL,
    HeaderName::EXPIRES,
    HeaderName::PRAGMA,
    HeaderName::AGE,
    HeaderName::ETAG,
    HeaderName::LAST_MODIFIED,
];

/// The response with which a server that offers only CONNECT-TCP refuses
/// a classic `CONNECT` request, so that the client retries with the
/// default template (§5.2): 426 (Upgrade Required) with `Upgrade:
/// connect-tcp` and `Connection: upgrade` over HTTP/1.1, which RFC 9110
/// §15.5.22 requires of a 426, and 501 (Not Implemented) over HTTP/2 and
/// later. Both have `Content-Length: 0`.
pub fn classic_connect_refusal(version: Version) -> ResponseHead {
    let mut head;
    if matches!(version, Version::Http10 | Version::Http11) {
        head = ResponseHead::new(StatusCode::UPGRADE_REQUIRED);
        head.headers
            .append(HeaderName::UPGRADE, HeaderValue::from_static(UPGRADE_TOKEN));
        head.headers
            .append(HeaderName::CONNECTION, HeaderValue::from_static("upgrade"));
    } else {
        head = ResponseHead::new(StatusCode::NOT_IMPLEMENTED);
    }
    head.headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_static("0"));
    head
}

/// Whether a refusal of a classic `CONNECT` request hints that the proxy
/// offers only CONNECT-TCP, so that a client should retry at the
/// registered default template ([`Template::default_for`], §5.2): 426
/// (Upgrade Required) listing `connect-tcp` in `Upgrade` over HTTP/1.1, or
/// 501 (Not Implemented) in any version, over HTTP/2 only on a connection
/// where the server enabled extended `CONNECT` (`extended_connect`, RFC
/// 8441 §3).
pub fn suggests_connect_tcp(head: &ResponseHead, version: Version, extended_connect: bool) -> bool {
    match head.status.as_u16() {
        426 => {
            matches!(version, Version::Http10 | Version::Http11)
                && head.headers.get_all(HeaderName::UPGRADE).any(|value| {
                    field::list(value.as_bytes()).any(|t| {
                        Token::ALL
                            .iter()
                            .any(|token| t.eq_ignore_ascii_case(token.as_str().as_bytes()))
                    })
                })
        }
        501 => matches!(version, Version::Http10 | Version::Http11) || extended_connect,
        _ => false,
    }
}
