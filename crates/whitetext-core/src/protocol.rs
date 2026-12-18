//! The protocol of an extended `CONNECT` request (RFC 8441 §4).

use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use crate::token::is_token;

/// The protocol that an extended `CONNECT` request asks to speak on its
/// tunnel: the `:protocol` pseudo-header field of HTTP/2 (RFC 8441 §4)
/// and HTTP/3 (RFC 9220), such as `websocket`.
///
/// The value is an HTTP Upgrade Token (RFC 9110 §16.7): a token, kept as
/// received. Tokens are compared case-sensitively here; the registered
/// ones are lowercase.
#[derive(Clone)]
pub struct Protocol(ProtocolRepr);

#[derive(Clone)]
enum ProtocolRepr {
    Static(&'static str),
    Owned(String),
}

/// A value that is not a valid `:protocol` token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidProtocol;

impl fmt::Display for InvalidProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid :protocol token")
    }
}

impl core::error::Error for InvalidProtocol {}

impl Protocol {
    /// `websocket`: the WebSocket Protocol (RFC 8441 §5).
    pub const WEBSOCKET: Self = Self(ProtocolRepr::Static("websocket"));

    /// `connect-udp`: proxying UDP in HTTP (RFC 9298 §3.4).
    pub const CONNECT_UDP: Self = Self(ProtocolRepr::Static("connect-udp"));

    /// `connect-ip`: proxying IP in HTTP (RFC 9484 §4.4).
    pub const CONNECT_IP: Self = Self(ProtocolRepr::Static("connect-ip"));

    /// `connect-tcp`: template-driven TCP proxying
    /// (draft-ietf-httpbis-connect-tcp-18 §3.3).
    pub const CONNECT_TCP: Self = Self(ProtocolRepr::Static("connect-tcp"));

    /// The protocol `bytes`, which must be a token (RFC 9110 §5.6.2).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidProtocol> {
        if !is_token(bytes) {
            return Err(InvalidProtocol);
        }
        // Tokens are ASCII.
        let s = core::str::from_utf8(bytes).map_err(|_| InvalidProtocol)?;
        if s == "websocket" {
            return Ok(Self::WEBSOCKET);
        }
        Ok(Self(ProtocolRepr::Owned(String::from(s))))
    }

    /// The token.
    pub fn as_str(&self) -> &str {
        match &self.0 {
            ProtocolRepr::Static(s) => s,
            ProtocolRepr::Owned(s) => s,
        }
    }
}

impl PartialEq for Protocol {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for Protocol {}

impl PartialOrd for Protocol {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Protocol {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl core::hash::Hash for Protocol {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl FromStr for Protocol {
    type Err = InvalidProtocol;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_bytes(s.as_bytes())
    }
}

impl fmt::Debug for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_only() {
        assert_eq!(Protocol::from_bytes(b"websocket"), Ok(Protocol::WEBSOCKET));
        let p: Protocol = "connect-udp".parse().unwrap();
        assert_eq!(p.as_str(), "connect-udp");
        assert_eq!(alloc::format!("{p}"), "connect-udp");
        for bad in [&b""[..], b"web socket", b"a/b", b"\xff", b"a\r"] {
            assert_eq!(Protocol::from_bytes(bad), Err(InvalidProtocol), "{bad:?}");
        }
    }

    #[test]
    fn static_and_owned_compare_equal() {
        let owned = Protocol(ProtocolRepr::Owned(String::from("websocket")));
        assert_eq!(owned, Protocol::WEBSOCKET);
    }
}
