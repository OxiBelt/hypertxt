//! Disclosing the client of a forwarded request in `Forwarded` (RFC 7239).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use whitetext_core::forwarded::{self, Element, Forwarded, Node};
use whitetext_core::uri::Scheme;
use whitetext_core::{HeaderName, Request, RequestHead, Response};

use super::Service;
use crate::body::Body;

/// What a node parameter (`for` or `by`) discloses (RFC 7239 §5.1, §5.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Disclose {
    /// Nothing: the parameter is left out.
    Nothing,
    /// `unknown` (§6.2).
    Unknown,
    /// A new obfuscated identifier for each request (§6.3), such as
    /// `_9f86d081884c7d65`, which hides the address but lets a request be
    /// traced. The default of RFC 7239 for both parameters.
    #[default]
    Obfuscated,
    /// The IP address, without the port.
    Ip,
    /// The IP address and the port.
    Address,
}

/// What to do with the `Forwarded` fields a request arrives with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Incoming {
    /// Keep them and append the new element (§7.2): for a server that
    /// trusts the proxies in front of it. A field that does not parse is
    /// removed instead, so that a malformed incoming line (an unterminated
    /// quoted string, say) cannot make the whole field unreadable or
    /// swallow the element this server adds (§8.1).
    #[default]
    Keep,
    /// Remove them before adding the new element (§4): for a server that
    /// faces clients directly, which could send anything (§8.1).
    Remove,
}

/// How a server that forwards requests, such as a reverse proxy, adds an
/// element to their `Forwarded` field (RFC 7239), for
/// [`Builder::forwarded`](super::Builder::forwarded).
///
/// RFC 7239 asks for each parameter to be configured on its own (§4).
/// The default adds `for` with an obfuscated identifier (§5.2) and
/// `proto`, and keeps the incoming field; `by` (§5.1) and `host` (§5.3)
/// are off until enabled.
///
/// ```
/// use std::net::SocketAddr;
/// use whitetext::server::{Disclose, Forwarding};
/// use whitetext::{Method, PathAndQuery, RequestHead};
///
/// let forwarding = Forwarding::new().forwarded_for(Disclose::Address).host(true);
/// let mut head = RequestHead::new(Method::GET, PathAndQuery::from_bytes(b"/")?);
/// let peer: SocketAddr = "192.0.2.60:4711".parse()?;
/// forwarding.apply(&mut head, Some(peer), None);
/// assert_eq!(head.headers.get("forwarded").unwrap(), r#"for="192.0.2.60:4711";proto=http"#);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Forwarding {
    for_node: Disclose,
    by: Disclose,
    host: bool,
    proto: bool,
    incoming: Incoming,
}

impl Default for Forwarding {
    fn default() -> Self {
        Self {
            for_node: Disclose::Obfuscated,
            by: Disclose::Nothing,
            host: false,
            proto: true,
            incoming: Incoming::Keep,
        }
    }
}

impl Forwarding {
    /// The default: `for` obfuscated, `proto`, the incoming field kept.
    pub fn new() -> Self {
        Self::default()
    }

    /// What `for` discloses of the peer that sent the request.
    pub fn forwarded_for(mut self, disclose: Disclose) -> Self {
        self.for_node = disclose;
        self
    }

    /// What `by` discloses of the server's own address on the connection.
    pub fn by(mut self, disclose: Disclose) -> Self {
        self.by = disclose;
        self
    }

    /// Whether to add `host`, the authority the request was sent to: the
    /// authority of its target (absolute or authority form, or `:authority`)
    /// if it has one, its `Host` field otherwise (RFC 9112 §3.2.2).
    pub fn host(mut self, enabled: bool) -> Self {
        self.host = enabled;
        self
    }

    /// Whether to add `proto`: `http`, since the server speaks HTTP over
    /// cleartext TCP (`h2c` too).
    pub fn proto(mut self, enabled: bool) -> Self {
        self.proto = enabled;
        self
    }

    /// What to do with the incoming field.
    pub fn incoming(mut self, incoming: Incoming) -> Self {
        self.incoming = incoming;
        self
    }

    /// The element for a request received from `peer` on the server's
    /// address `local`; an address that is not known gives `unknown`
    /// unless the parameter is off.
    pub fn element(
        &self,
        head: &RequestHead,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
    ) -> Element {
        let mut element = Element::new();
        if let Some(node) = node(self.for_node, peer) {
            element = element.with_for(node);
        }
        if let Some(node) = node(self.by, local) {
            element = element.with_by(node);
        }
        if self.host
            && let Some(authority) = &head.authority
        {
            element = element.with_host(authority.clone());
        }
        if self.proto {
            element = element.with_proto(Scheme::HTTP);
        }
        element
    }

    /// Applies the configuration to `head`, a request received from `peer`
    /// on the server's address `local`: removes the incoming field if so
    /// configured, or if it does not parse, and appends the new element as
    /// a new field line. With every parameter off, only the removal
    /// happens.
    pub fn apply(
        &self,
        head: &mut RequestHead,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
    ) {
        if self.incoming == Incoming::Remove || Forwarded::from_headers(&head.headers).is_err() {
            head.headers.remove(HeaderName::FORWARDED);
        }
        let element = self.element(head, peer, local);
        // Fails only for an element without parameters, which adds nothing.
        let _ = forwarded::append(&mut head.headers, &element);
    }
}

/// The node of `disclose` for `addr`.
fn node(disclose: Disclose, addr: Option<SocketAddr>) -> Option<Node> {
    Some(match (disclose, addr) {
        (Disclose::Nothing, _) => return None,
        (Disclose::Unknown, _) | (Disclose::Ip | Disclose::Address, None) => Node::unknown(),
        (Disclose::Obfuscated, _) => obfuscated(),
        (Disclose::Ip, Some(addr)) => Node::from(addr.ip()),
        (Disclose::Address, Some(addr)) => Node::from(addr),
    })
}

/// A new obfuscated identifier: `_` and 16 hexadecimal digits from
/// [`crate::random::bytes`].
fn obfuscated() -> Node {
    let id = crate::random::bytes()[..8]
        .iter()
        .fold(String::from("_"), |mut id, b| {
            id.push_str(&format!("{b:02x}"));
            id
        });
    // `_` and hexadecimal digits make an obfuscated identifier.
    Node::obfuscated(&id).unwrap_or_else(|_| Node::unknown())
}

/// A service whose requests get a `Forwarded` element with the addresses
/// of their connection before they reach `inner`.
pub(crate) struct Forwarder<S: ?Sized> {
    pub(crate) forwarding: Forwarding,
    pub(crate) peer: Option<SocketAddr>,
    pub(crate) local: Option<SocketAddr>,
    pub(crate) inner: Arc<S>,
}

impl<S: Service + ?Sized> Service for Forwarder<S> {
    fn call(&self, mut request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        self.forwarding
            .apply(&mut request.head, self.peer, self.local);
        self.inner.call(request)
    }
}

#[cfg(test)]
mod tests {
    use whitetext_core::forwarded::{Forwarded, NodeName};
    use whitetext_core::{HeaderValue, Method, PathAndQuery};

    use super::*;

    fn head() -> RequestHead {
        let mut head = RequestHead::new(Method::GET, PathAndQuery::from_bytes(b"/").unwrap());
        head.authority = Some(whitetext_core::Authority::from_bytes(b"example.com").unwrap());
        head.headers.append(
            HeaderName::FORWARDED,
            HeaderValue::from_static("for=192.0.2.1"),
        );
        head
    }

    #[test]
    fn defaults() {
        let mut head = head();
        let peer: SocketAddr = "[2001:db8::1]:4711".parse().unwrap();
        Forwarding::new().apply(&mut head, Some(peer), None);
        let field = Forwarded::from_headers(&head.headers).unwrap();
        assert_eq!(field.elements().len(), 2);
        let added = &field.elements()[1];
        let NodeName::Obfuscated(id) = added.forwarded_for().unwrap().name() else {
            panic!("not obfuscated: {added:?}");
        };
        assert_eq!(id.len(), 17);
        assert_eq!(added.by(), None);
        assert_eq!(added.host(), None);
        assert_eq!(added.proto(), Some(&Scheme::HTTP));
        // A new identifier each time.
        let other = Forwarding::new().element(&head, Some(peer), None);
        assert_ne!(other.forwarded_for(), added.forwarded_for());
    }

    #[test]
    fn every_parameter() {
        let mut head = head();
        let peer: SocketAddr = "[2001:db8::1]:4711".parse().unwrap();
        let local: SocketAddr = "192.0.2.10:80".parse().unwrap();
        Forwarding::new()
            .forwarded_for(Disclose::Address)
            .by(Disclose::Ip)
            .host(true)
            .incoming(Incoming::Remove)
            .apply(&mut head, Some(peer), Some(local));
        let values: Vec<_> = head.headers.get_all(HeaderName::FORWARDED).collect();
        assert_eq!(
            values,
            [r#"for="[2001:db8::1]:4711";by=192.0.2.10;host=example.com;proto=http"#]
        );
        // Unknown addresses.
        let element = Forwarding::new()
            .forwarded_for(Disclose::Ip)
            .by(Disclose::Unknown)
            .proto(false)
            .element(&head, None, Some(local));
        assert_eq!(element.forwarded_for(), Some(&Node::unknown()));
        assert_eq!(element.by(), Some(&Node::unknown()));
        assert_eq!(element.proto(), None);
        // Nothing to add: only the removal.
        let mut head = self::head();
        Forwarding::new()
            .forwarded_for(Disclose::Nothing)
            .proto(false)
            .incoming(Incoming::Remove)
            .apply(&mut head, Some(peer), None);
        assert!(!head.headers.contains(HeaderName::FORWARDED));
    }
}
