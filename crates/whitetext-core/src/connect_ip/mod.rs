//! Proxying IP in HTTP (RFC 9484), without I/O.
//!
//! A client opens an IP tunnel through a proxy with a request for the
//! `connect-ip` upgrade token, whose URI is the proxy's URI [`Template`]
//! expanded with the request's [`Scope`]: the hosts (`target`) and the IP
//! protocol (`ipproto`) it wants to reach, `*` for any (§3, §4.6). The
//! tunnel uses the Capsule Protocol ([`crate::capsule`]): the endpoints
//! assign addresses and advertise routes in [`IpCapsule`]s (§4.7), and
//! IP packets travel in HTTP Datagrams with Context ID 0 (§5, §6).
//!
//! ```
//! use whitetext_core::connect_ip::{
//!     self, IpCapsule, IpPrefix, RequestedAddress, Scope, ScopeTarget, Template,
//! };
//!
//! let template = Template::parse("https://example.org/.well-known/masque/ip/{target}/{ipproto}/")?;
//! let scope = Scope {
//!     target: ScopeTarget::Prefix(IpPrefix::new("2001:db8::".parse()?, 32)?),
//!     ipproto: Some(17),
//! };
//! let uri = template.expand(&scope)?;
//! assert_eq!(uri.path_and_query().as_str(), "/.well-known/masque/ip/2001%3Adb8%3A%3A%2F32/17/");
//! assert_eq!(template.match_scope(uri.path_and_query().as_str())?, scope);
//!
//! // Ask for any IPv4 address.
//! let request = IpCapsule::AddressRequest(vec![RequestedAddress {
//!     request_id: 1,
//!     prefix: IpPrefix::new("0.0.0.0".parse()?, 32)?,
//! }]);
//! let capsule = request.to_capsule()?;
//! assert_eq!(IpCapsule::decode(&capsule)?, Some(request));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! [`check_request`] checks the HTTP/1.1 and HTTP/2 forms of the request
//! (§4.2, §4.4) and finds its scope; [`check_response`] tells a client
//! whether the response is a success (§4.3, §4.5). [`parse_packet`] reads
//! what a router checks of a packet (§4.8, §7.2) and
//! [`decrement_hop_limit`] prepares one for sending.
//!
//! IP proxying must run over TLS or QUIC (§4), so the Tokio client and
//! server wait for the TLS integration; this module serves endpoints that
//! bring their own. Over HTTP/1.1 a client must not send packets before
//! the 101 response (RFC 9931 §6.4).

mod capsules;
mod packet;
mod scope;
#[cfg(test)]
mod tests;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::capsule::varint;
use crate::masque::{self, ProxyTemplate};
use crate::message::{RequestHead, ResponseHead};
use crate::status::StatusCode;
use crate::uri::{Authority, Scheme, Uri};
use crate::uri_template::Variables;
use crate::version::Version;

pub use crate::masque::InvalidTemplate;
pub use capsules::{
    ADDRESS_ASSIGN, ADDRESS_REQUEST, AssignedAddress, InvalidIpCapsule, IpAddressRange, IpCapsule,
    ROUTE_ADVERTISEMENT, RequestedAddress,
};
pub use packet::{InvalidPacket, PacketInfo, decrement_hop_limit, parse_packet};
pub use scope::{InvalidPrefix, IpPrefix, Scope, ScopeError, ScopeTarget};

/// The upgrade token of IP proxying (§4, §12.1).
pub const UPGRADE_TOKEN: &str = "connect-ip";

/// The Context ID of IP packets (§5).
pub const IP_CONTEXT_ID: u64 = 0;

/// The path of the default template (§3), for clients that know only the
/// proxy's host and port.
pub const DEFAULT_PATH: &str = "/.well-known/masque/ip/{target}/{ipproto}/";

/// An IP proxy's URI Template (§3), checked against every requirement of
/// §3: level 3 or lower, absolute with a scheme, an authority and a path
/// that starts with `/`, variables only in the path and the query, only
/// ASCII from 0x21 to 0x7E, and none of the `+`, `#`, `.`, `/` and `;`
/// operators. The `target` and `ipproto` variables are optional.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template(ProxyTemplate);

impl Template {
    /// Parses and checks a template (§3).
    pub fn parse(template: &str) -> Result<Self, InvalidTemplate> {
        ProxyTemplate::parse(template).map(Self)
    }

    /// The default template of a proxy (§3): [`DEFAULT_PATH`] at `scheme`
    /// and `authority`.
    pub fn default_for(scheme: &Scheme, authority: &Authority) -> Result<Self, InvalidTemplate> {
        Self::parse(&alloc::format!(
            "{}://{}{DEFAULT_PATH}",
            scheme.as_str(),
            authority.as_str()
        ))
    }

    /// The template as given.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The scheme of the proxy.
    pub fn scheme(&self) -> &Scheme {
        self.0.scheme()
    }

    /// The authority of the proxy.
    pub fn authority(&self) -> &Authority {
        self.0.authority()
    }

    /// The URI of a request for `scope` (§4.6): the template expanded with
    /// `target` (`*`, a name, an address, or an address and its length
    /// after `/`, percent-encoded with IPv6 colons) and `ipproto` (`*` or
    /// the number), where the template has them. A template without a
    /// variable cannot narrow the request to it: the scope must be the
    /// wildcard there, or this fails.
    pub fn expand(&self, scope: &Scope) -> Result<Uri, InvalidTemplate> {
        self.expand_with(scope, &Variables::new())
    }

    /// Like [`expand`](Self::expand), with values for the template's other
    /// variables in `extra`; its `target` and `ipproto` are ignored.
    pub fn expand_with(&self, scope: &Scope, extra: &Variables) -> Result<Uri, InvalidTemplate> {
        let mut vars = extra.clone();
        vars.remove("target");
        vars.remove("ipproto");
        if self.0.has_variable("target") {
            vars.set("target", scope.target_variable());
        } else if scope.target != ScopeTarget::Any {
            return Err(InvalidTemplate("no target variable"));
        }
        if self.0.has_variable("ipproto") {
            vars.set("ipproto", scope.ipproto_variable());
        } else if scope.ipproto.is_some() {
            return Err(InvalidTemplate("no ipproto variable"));
        }
        self.0.expand(&vars)
    }

    /// The scope of a request whose path and query are `path_and_query`
    /// (§4.1): the values of `target` and `ipproto` where the request
    /// matches the template, a missing one being the wildcard,
    /// percent-decoded and checked. Fails with [`ScopeError::NoMatch`]
    /// when the request does not match.
    pub fn match_scope(&self, path_and_query: &str) -> Result<Scope, ScopeError> {
        let vars = self
            .0
            .match_variables(path_and_query, true)
            .ok_or(ScopeError::NoMatch)?;
        Scope::from_variables(
            vars.get("target").map(String::as_str),
            vars.get("ipproto").map(String::as_str),
        )
    }
}

impl fmt::Display for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for Template {
    type Err = InvalidTemplate;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Why a request is not a valid IP proxying request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestError {
    /// Not a `connect-ip` request: neither an HTTP/1.1 `Upgrade` nor an
    /// extended `CONNECT` for it.
    NotConnectIp,
    /// A `connect-ip` request that breaks §4.2, §4.4 or the Capsule
    /// Protocol (content fields, RFC 9297 §3.2): it is malformed.
    Malformed,
    /// Its scope: see [`ScopeError`]. An invalid `target` or `ipproto`
    /// makes the request malformed (§4.1).
    Scope(ScopeError),
}

impl RequestError {
    /// The status to refuse the request with: 404 (Not Found) when it
    /// does not match the template, 400 (Bad Request) otherwise (§4.2).
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Scope(ScopeError::NoMatch) => StatusCode::NOT_FOUND,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConnectIp => f.write_str("not a connect-ip request"),
            Self::Malformed => f.write_str("malformed connect-ip request"),
            Self::Scope(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for RequestError {}

impl From<ScopeError> for RequestError {
    fn from(error: ScopeError) -> Self {
        Self::Scope(error)
    }
}

/// Whether `head` is a `connect-ip` request, valid or not: an extended
/// `CONNECT` with `connect-ip` as `:protocol`, or an HTTP/1.1 request with
/// `connect-ip` in `Upgrade`.
pub fn is_connect_ip(head: &RequestHead) -> bool {
    masque::is_upgrade(head, UPGRADE_TOKEN)
}

/// Checks an IP proxying request (§4.2, §4.4) and finds its scope in its
/// path and query with `template`.
///
/// Over HTTP/1.1: `GET`, a single `Host` field, `Connection: upgrade` and
/// `Upgrade: connect-ip`. Over HTTP/2: an extended `CONNECT` with
/// `connect-ip`, an authority, and a scheme and path. Neither may carry
/// content fields (RFC 9297 §3.2). The scheme and authority of the
/// template are not compared: they name the proxy.
pub fn check_request(head: &RequestHead, template: &Template) -> Result<Scope, RequestError> {
    if !is_connect_ip(head) {
        return Err(RequestError::NotConnectIp);
    }
    if !masque::is_valid_request(head, UPGRADE_TOKEN) {
        return Err(RequestError::Malformed);
    }
    let path = head.path.as_ref().ok_or(RequestError::Malformed)?;
    Ok(template.match_scope(path.as_str())?)
}

/// Whether a response to an IP proxying request is a success (§4.3,
/// §4.5): 101 with `Connection: upgrade` and a single `Upgrade:
/// connect-ip` over HTTP/1.1, a 2xx status over HTTP/2, and no content
/// fields (RFC 9297 §3.2). Any other response means the request failed,
/// and the client must abort it.
pub fn check_response(head: &ResponseHead, version: Version) -> bool {
    masque::is_success(head, version, UPGRADE_TOKEN)
}

/// The payload of an HTTP Datagram of an IP tunnel (§6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Datagram<'a> {
    /// A full IP packet (Context ID 0).
    Ip(&'a [u8]),
    /// A payload of another context, which an extension defines. A
    /// receiver drops one whose context it does not know (§6).
    Other {
        /// The Context ID: even ones are allocated by the client, odd ones
        /// by the proxy (§5).
        context_id: u64,
        /// The payload.
        payload: &'a [u8],
    },
}

/// Reads the payload of an HTTP Datagram (§6); `None` when it has no
/// Context ID.
pub fn decode_datagram(datagram: &[u8]) -> Option<Datagram<'_>> {
    let (context_id, len) = varint::decode(datagram)?;
    let payload = &datagram[len..];
    Some(match context_id {
        IP_CONTEXT_ID => Datagram::Ip(payload),
        _ => Datagram::Other {
            context_id,
            payload,
        },
    })
}

/// Appends the HTTP Datagram payload of an IP packet (§6): Context ID 0
/// and the packet.
pub fn encode_ip_packet(packet: &[u8], out: &mut Vec<u8>) {
    out.push(0);
    out.extend_from_slice(packet);
}
