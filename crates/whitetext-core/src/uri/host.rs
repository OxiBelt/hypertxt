//! The host of an authority (RFC 3986 §3.2.2).

use alloc::string::String;
use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};

use super::{InvalidUri, UriError, is_ip_literal, is_ipv4, is_sub_delim, is_unreserved, percent};

/// The host of an authority, by kind (RFC 3986 §3.2.2): an IP literal in
/// brackets, an IPv4 address, or a registered name.
///
/// ```
/// use core::net::Ipv4Addr;
/// use whitetext_core::uri::Host;
///
/// assert_eq!(Host::parse(b"192.0.2.1"), Ok(Host::Ipv4(Ipv4Addr::new(192, 0, 2, 1))));
/// assert_eq!(Host::parse(b"[::1]").unwrap().to_string(), "[::1]");
/// assert!(matches!(Host::parse(b"Example.COM"), Ok(Host::Name(_))));
/// ```
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[non_exhaustive]
pub enum Host {
    /// A registered name (`reg-name`), as written: percent-encodings are
    /// kept and the case is not changed. It may be empty (as in
    /// `file:///path`).
    Name(String),
    /// An `IPv4address`: four decimal octets without leading zeros. Text
    /// that looks like one but is not (`1.2.3.256`) is a registered name,
    /// as the grammar says.
    Ipv4(Ipv4Addr),
    /// An `IPv6address` in brackets.
    Ipv6(Ipv6Addr),
    /// An `IPvFuture` in brackets, without them: `v` (or `V`), a version in
    /// hexadecimal, `.` and the address.
    Future(String),
}

impl Host {
    /// Parses a host: `[` IP literal `]`, an IPv4 address, or a registered
    /// name (which may hold percent-encodings).
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidUri> {
        let err = InvalidUri(UriError::Authority);
        if let [b'[', inner @ .., b']'] = bytes {
            if !is_ip_literal(inner) {
                return Err(err);
            }
            let text = core::str::from_utf8(inner).map_err(|_| err)?;
            if let [b'v' | b'V', ..] = inner {
                return Ok(Self::Future(String::from(text)));
            }
            return text.parse().map(Self::Ipv6).map_err(|_| err);
        }
        if is_ipv4(bytes) {
            let text = core::str::from_utf8(bytes).map_err(|_| err)?;
            return text.parse().map(Self::Ipv4).map_err(|_| err);
        }
        if !percent::is_valid(bytes, |b| is_unreserved(b) || is_sub_delim(b)) {
            return Err(err);
        }
        let text = core::str::from_utf8(bytes).map_err(|_| err)?;
        Ok(Self::Name(String::from(text)))
    }
}

impl fmt::Display for Host {
    /// The host as it appears in a URI: IPv6 addresses in their RFC 5952
    /// text form and in brackets, like IPvFuture addresses.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.write_str(name),
            Self::Ipv4(addr) => write!(f, "{addr}"),
            Self::Ipv6(addr) => write!(f, "[{addr}]"),
            Self::Future(text) => write!(f, "[{text}]"),
        }
    }
}
