//! IP prefixes and the scope of an IP proxying request (§4.6).

use alloc::string::{String, ToString};
use core::fmt;
use core::net::IpAddr;

use crate::masque;
use crate::uri::percent;

/// An IP address prefix: an address and a prefix length, with the bits
/// past the length all zero (§4.6, §4.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpPrefix {
    addr: IpAddr,
    len: u8,
}

impl IpPrefix {
    /// The prefix of `addr` with `len` bits: at most the address length,
    /// and the bits past it must be zero.
    pub fn new(addr: IpAddr, len: u8) -> Result<Self, InvalidPrefix> {
        let bits = bits(addr);
        if u32::from(len) > bits || to_u128(addr) & !mask(len, bits) != 0 {
            return Err(InvalidPrefix);
        }
        Ok(Self { addr, len })
    }

    /// The prefix of the single address `addr` (/32 or /128).
    pub fn host(addr: IpAddr) -> Self {
        let len = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Self { addr, len }
    }

    /// The address, with the bits past the length zero.
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The prefix length in bits.
    pub fn prefix_len(&self) -> u8 {
        self.len
    }

    /// Whether the prefix is a single address.
    pub fn is_host(&self) -> bool {
        u32::from(self.len) == bits(self.addr)
    }

    /// Whether `addr` is in the prefix: of the same IP version, with the
    /// same leading bits.
    pub fn contains(&self, addr: IpAddr) -> bool {
        let bits = bits(self.addr);
        bits == self::bits(addr) && to_u128(addr) & mask(self.len, bits) == to_u128(self.addr)
    }
}

impl fmt::Display for IpPrefix {
    /// `address/length`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// The number of bits of an address of the version of `addr`.
fn bits(addr: IpAddr) -> u32 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// The address as an integer, right-aligned.
fn to_u128(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(v4) => u128::from(v4.to_bits()),
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

/// The mask of the first `len` of `bits` bits, right-aligned.
fn mask(len: u8, bits: u32) -> u128 {
    let len = u32::from(len).min(bits);
    let all = if bits == 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    };
    match bits - len {
        128 => 0,
        rest => all & !((1u128 << rest) - 1),
    }
}

/// A prefix whose length is too long, or whose bits past the length are
/// not zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidPrefix;

impl fmt::Display for InvalidPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid IP prefix")
    }
}

impl core::error::Error for InvalidPrefix {}

/// The `target` of an IP proxying request (§4.6).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ScopeTarget {
    /// `*`, or no `target` variable: any allowable host.
    Any,
    /// A host name, which the proxy resolves.
    Name(String),
    /// An IP address or prefix: the request uses that IP version only.
    Prefix(IpPrefix),
}

/// The scope of an IP proxying request (§4.6): the hosts and the IP
/// protocol that the client wants to reach.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Scope {
    /// The target hosts.
    pub target: ScopeTarget,
    /// The IP protocol number of the outermost IP headers, or `None` for
    /// any (`*`). ICMP is always allowed.
    pub ipproto: Option<u8>,
}

impl Scope {
    /// Any host and any protocol: a full tunnel.
    pub fn any() -> Self {
        Self {
            target: ScopeTarget::Any,
            ipproto: None,
        }
    }

    /// The scope of the values of `target` and `ipproto` in a request,
    /// still percent-encoded, where `None` is a variable the request does
    /// not carry (a wildcard). An empty value, an IPv6 zone identifier, a
    /// prefix length out of range or with bits set past it, and a protocol
    /// number above 255 are refused (§4.6).
    pub fn from_variables(target: Option<&str>, ipproto: Option<&str>) -> Result<Self, ScopeError> {
        let target = match target {
            None => ScopeTarget::Any,
            Some(raw) => parse_target(raw)?,
        };
        let ipproto = match ipproto {
            None => None,
            Some(raw) => parse_ipproto(raw)?,
        };
        Ok(Self { target, ipproto })
    }

    /// The value of `target` for a URI Template.
    pub(crate) fn target_variable(&self) -> String {
        match &self.target {
            ScopeTarget::Any => String::from("*"),
            ScopeTarget::Name(name) => name.clone(),
            ScopeTarget::Prefix(prefix) if prefix.is_host() => prefix.addr().to_string(),
            ScopeTarget::Prefix(prefix) => prefix.to_string(),
        }
    }

    /// The value of `ipproto` for a URI Template.
    pub(crate) fn ipproto_variable(&self) -> String {
        match self.ipproto {
            None => String::from("*"),
            Some(proto) => proto.to_string(),
        }
    }

    /// Whether a packet to or from `peer` (the remote end: the
    /// destination of a packet the client sends, the source of one it
    /// receives) with outermost protocol `protocol` is in the scope. A
    /// name target allows every address, since only the proxy knows what
    /// it resolved to; ICMP and ICMPv6 always pass the protocol check.
    pub fn allows(&self, peer: IpAddr, protocol: u8) -> bool {
        let host = match &self.target {
            ScopeTarget::Prefix(prefix) => prefix.contains(peer),
            ScopeTarget::Any | ScopeTarget::Name(_) => true,
        };
        let icmp = matches!((peer, protocol), (IpAddr::V4(_), 1) | (IpAddr::V6(_), 58));
        host && (icmp || self.ipproto.is_none_or(|p| p == protocol))
    }
}

/// Reads a `target` value (§4.6).
fn parse_target(raw: &str) -> Result<ScopeTarget, ScopeError> {
    let decoded = percent::decode(raw.as_bytes()).map_err(|_| ScopeError::InvalidTarget)?;
    let text = core::str::from_utf8(&decoded).map_err(|_| ScopeError::InvalidTarget)?;
    if text == "*" {
        return Ok(ScopeTarget::Any);
    }
    if let Some((addr, len)) = text.split_once('/') {
        let addr: IpAddr = addr.parse().map_err(|_| ScopeError::InvalidTarget)?;
        let digits = match addr {
            IpAddr::V4(_) => 2,
            IpAddr::V6(_) => 3,
        };
        if len.is_empty() || len.len() > digits || !len.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ScopeError::InvalidTarget);
        }
        let len = len.parse().map_err(|_| ScopeError::InvalidTarget)?;
        let prefix = IpPrefix::new(addr, len).map_err(|_| ScopeError::InvalidTarget)?;
        return Ok(ScopeTarget::Prefix(prefix));
    }
    if let Ok(addr) = text.parse::<IpAddr>() {
        return Ok(ScopeTarget::Prefix(IpPrefix::host(addr)));
    }
    if text.is_empty() || text.contains(':') || !text.bytes().all(masque::is_reg_name) {
        return Err(ScopeError::InvalidTarget);
    }
    Ok(ScopeTarget::Name(String::from(text)))
}

/// Reads an `ipproto` value (§4.6): 1 to 3 digits up to 255, or `*`.
fn parse_ipproto(raw: &str) -> Result<Option<u8>, ScopeError> {
    let decoded = percent::decode(raw.as_bytes()).map_err(|_| ScopeError::InvalidIpproto)?;
    match decoded.as_slice() {
        b"*" => Ok(None),
        digits if (1..=3).contains(&digits.len()) && digits.iter().all(u8::is_ascii_digit) => {
            core::str::from_utf8(digits)
                .ok()
                .and_then(|d| d.parse().ok())
                .map(Some)
                .ok_or(ScopeError::InvalidIpproto)
        }
        _ => Err(ScopeError::InvalidIpproto),
    }
}

/// Why a request names no valid scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScopeError {
    /// The request's path and query do not match the template.
    NoMatch,
    /// `target` is empty or not `*`, a name, an IP address or prefix.
    InvalidTarget,
    /// `ipproto` is empty or not `*` or a number up to 255.
    InvalidIpproto,
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoMatch => "request does not match the URI template",
            Self::InvalidTarget => "invalid target",
            Self::InvalidIpproto => "invalid ipproto",
        })
    }
}

impl core::error::Error for ScopeError {}
