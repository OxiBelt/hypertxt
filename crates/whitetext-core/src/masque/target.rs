//! The targets of TCP (draft-ietf-httpbis-connect-tcp) and UDP (RFC
//! 9298) proxies: a host and a port, which a client puts in the
//! `target_host` and `target_port` variables of the proxy's URI Template
//! (RFC 9298 §2, §3).

use alloc::string::{String, ToString};
use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use core::str::FromStr;

use crate::uri::percent;

use super::is_reg_name;

/// The host of a target (RFC 9298 §3): a DNS name, or an IPv4 or IPv6 address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TargetHost {
    /// A registered name, such as a DNS name: unreserved characters and
    /// sub-delimiters of RFC 3986, not empty.
    Name(String),
    /// An IPv4 address.
    Ipv4(Ipv4Addr),
    /// An IPv6 address; zone identifiers are not supported (RFC 9298 §3).
    Ipv6(Ipv6Addr),
}

impl TargetHost {
    /// The value of `target_host`: the name or address, an IPv6 address
    /// without brackets.
    pub(crate) fn to_variable(&self) -> String {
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

/// Where a tunnel goes (RFC 9298 §3): a host and a port from 1 to
/// 65535.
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
    /// request, still percent-encoded (RFC 9298 §3): neither may be empty, an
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
