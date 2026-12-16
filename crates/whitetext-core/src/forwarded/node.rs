//! Node identifiers of the `by` and `for` parameters (RFC 7239 §6).

use alloc::string::String;
use core::fmt;
use core::net::{IpAddr, Ipv6Addr, SocketAddr};

use super::InvalidForwarded;
use crate::uri::Host;

/// A node identifier (RFC 7239 §6): the address, or a stand-in for it, of
/// a client or of a proxy interface, with an optional port.
///
/// ```
/// use core::net::{Ipv4Addr, SocketAddr};
/// use whitetext_core::forwarded::{Node, NodeName, NodePort};
///
/// let node = Node::parse(b"[2001:db8:cafe::17]:4711")?;
/// assert_eq!(node.port(), Some(&NodePort::Port(4711)));
/// assert_eq!(node.to_string(), "[2001:db8:cafe::17]:4711");
///
/// let peer = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 43), 47011));
/// assert_eq!(Node::from(peer).to_string(), "192.0.2.43:47011");
/// assert_eq!(Node::parse(b"_hidden")?.name(), &NodeName::Obfuscated("_hidden".into()));
/// # Ok::<(), whitetext_core::forwarded::InvalidForwarded>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Node {
    name: NodeName,
    port: Option<NodePort>,
}

/// The name part of a [`Node`] (RFC 7239 §6, `nodename`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum NodeName {
    /// An IPv4 or IPv6 address (§6.1).
    Ip(IpAddr),
    /// `unknown`: the proxy does not know the address but signals that it
    /// forwarded the request (§6.2).
    Unknown,
    /// An obfuscated identifier (§6.3): `_` and then letters, digits, `.`,
    /// `_` or `-`.
    Obfuscated(String),
}

/// The port part of a [`Node`] (RFC 7239 §6, `node-port`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum NodePort {
    /// A port number.
    Port(u16),
    /// An obfuscated port (`obfport`): `_` and then letters, digits, `.`,
    /// `_` or `-`.
    Obfuscated(String),
}

impl Node {
    /// A node without a port.
    pub fn new(name: NodeName) -> Self {
        Self { name, port: None }
    }

    /// The `unknown` node (§6.2).
    pub fn unknown() -> Self {
        Self::new(NodeName::Unknown)
    }

    /// An obfuscated node (§6.3) named `id`, which must be `_` followed by
    /// at least one letter, digit, `.`, `_` or `-`.
    pub fn obfuscated(id: &str) -> Result<Self, InvalidForwarded> {
        if !is_obfuscated(id.as_bytes()) {
            return Err(InvalidForwarded);
        }
        Ok(Self::new(NodeName::Obfuscated(String::from(id))))
    }

    /// The node with `port`.
    pub fn with_port(mut self, port: NodePort) -> Self {
        self.port = Some(port);
        self
    }

    /// Parses a node identifier: the value of a `by` or `for` parameter
    /// after unquoting. An IPv6 address must be in brackets; names and
    /// obfuscated identifiers are case-sensitive except `unknown`.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidForwarded> {
        let (name, rest) = if let Some(inner) = bytes.strip_prefix(b"[") {
            let close = inner
                .iter()
                .position(|&b| b == b']')
                .ok_or(InvalidForwarded)?;
            let text = core::str::from_utf8(&inner[..close]).map_err(|_| InvalidForwarded)?;
            // RFC 3986 `IPv6address`: no zone identifier, no IPvFuture.
            let addr: Ipv6Addr = text.parse().map_err(|_| InvalidForwarded)?;
            (NodeName::Ip(IpAddr::V6(addr)), &inner[close + 1..])
        } else {
            let end = bytes.iter().position(|&b| b == b':').unwrap_or(bytes.len());
            let name = &bytes[..end];
            let name = if name.eq_ignore_ascii_case(b"unknown") {
                NodeName::Unknown
            } else if is_obfuscated(name) {
                // Every accepted byte is ASCII.
                let text = core::str::from_utf8(name).map_err(|_| InvalidForwarded)?;
                NodeName::Obfuscated(String::from(text))
            } else {
                match Host::parse(name) {
                    Ok(Host::Ipv4(addr)) => NodeName::Ip(IpAddr::V4(addr)),
                    _ => return Err(InvalidForwarded),
                }
            };
            (name, &bytes[end..])
        };
        let port = match rest {
            [] => None,
            [b':', port @ ..] => Some(NodePort::parse(port)?),
            _ => return Err(InvalidForwarded),
        };
        Ok(Self { name, port })
    }

    /// The name: an address, `unknown` or an obfuscated identifier.
    pub fn name(&self) -> &NodeName {
        &self.name
    }

    /// The port, if any.
    pub fn port(&self) -> Option<&NodePort> {
        self.port.as_ref()
    }

    /// The IP address, if the node names one.
    pub fn ip(&self) -> Option<IpAddr> {
        match self.name {
            NodeName::Ip(ip) => Some(ip),
            _ => None,
        }
    }

    /// The socket address, if the node names an IP address and a port
    /// number.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match (&self.name, &self.port) {
            (NodeName::Ip(ip), Some(NodePort::Port(port))) => Some(SocketAddr::new(*ip, *port)),
            _ => None,
        }
    }

    /// Whether the identifier is a token, which needs no quotes in a
    /// field value: an IPv4 address, `unknown` or an obfuscated
    /// identifier, without a port (§6: an IPv6 address and any node with
    /// a port must be quoted).
    pub(crate) fn is_token(&self) -> bool {
        self.port.is_none() && !matches!(self.name, NodeName::Ip(IpAddr::V6(_)))
    }
}

impl From<IpAddr> for Node {
    fn from(ip: IpAddr) -> Self {
        Self::new(NodeName::Ip(ip))
    }
}

impl From<SocketAddr> for Node {
    fn from(addr: SocketAddr) -> Self {
        Self::from(addr.ip()).with_port(NodePort::Port(addr.port()))
    }
}

impl NodePort {
    /// An obfuscated port, which must be `_` followed by at least one
    /// letter, digit, `.`, `_` or `-`.
    pub fn obfuscated(id: &str) -> Result<Self, InvalidForwarded> {
        if !is_obfuscated(id.as_bytes()) {
            return Err(InvalidForwarded);
        }
        Ok(Self::Obfuscated(String::from(id)))
    }

    /// Parses `port / obfport`: one to five digits (at most 65535) or an
    /// obfuscated port.
    fn parse(bytes: &[u8]) -> Result<Self, InvalidForwarded> {
        if is_obfuscated(bytes) {
            let text = core::str::from_utf8(bytes).map_err(|_| InvalidForwarded)?;
            return Ok(Self::Obfuscated(String::from(text)));
        }
        if bytes.is_empty() || bytes.len() > 5 || !bytes.iter().all(u8::is_ascii_digit) {
            return Err(InvalidForwarded);
        }
        let port = bytes
            .iter()
            .fold(0u32, |n, &b| n * 10 + u32::from(b - b'0'));
        u16::try_from(port)
            .map(Self::Port)
            .map_err(|_| InvalidForwarded)
    }
}

impl fmt::Display for Node {
    /// The identifier without quotes: IPv6 addresses in brackets, in
    /// their RFC 5952 form (§6.1).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.name {
            NodeName::Ip(IpAddr::V4(addr)) => write!(f, "{addr}")?,
            NodeName::Ip(IpAddr::V6(addr)) => write!(f, "[{addr}]")?,
            NodeName::Unknown => f.write_str("unknown")?,
            NodeName::Obfuscated(id) => f.write_str(id)?,
        }
        match &self.port {
            None => Ok(()),
            Some(NodePort::Port(port)) => write!(f, ":{port}"),
            Some(NodePort::Obfuscated(id)) => write!(f, ":{id}"),
        }
    }
}

/// `"_" 1*( ALPHA / DIGIT / "." / "_" / "-" )` (§6, §6.3).
fn is_obfuscated(bytes: &[u8]) -> bool {
    match bytes {
        [b'_', rest @ ..] => {
            !rest.is_empty()
                && rest
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        }
        _ => false,
    }
}
