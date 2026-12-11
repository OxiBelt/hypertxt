//! Request methods (RFC 9110 §9).

use alloc::boxed::Box;
use core::fmt;
use core::str::FromStr;

use crate::token::is_token;

/// A request method (RFC 9110 §9).
///
/// The methods of RFC 9110, `PATCH` (RFC 5789) and `QUERY` (RFC 10008)
/// have constants; any other method is an extension method, a
/// case-sensitive token.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Method(Repr);

#[derive(Clone, PartialEq, Eq, Hash)]
enum Repr {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Connect,
    Options,
    Trace,
    Patch,
    Query,
    Extension(Box<str>),
}

impl Method {
    /// `GET` (RFC 9110 §9.3.1).
    pub const GET: Self = Self(Repr::Get);
    /// `HEAD` (RFC 9110 §9.3.2).
    pub const HEAD: Self = Self(Repr::Head);
    /// `POST` (RFC 9110 §9.3.3).
    pub const POST: Self = Self(Repr::Post);
    /// `PUT` (RFC 9110 §9.3.4).
    pub const PUT: Self = Self(Repr::Put);
    /// `DELETE` (RFC 9110 §9.3.5).
    pub const DELETE: Self = Self(Repr::Delete);
    /// `CONNECT` (RFC 9110 §9.3.6).
    pub const CONNECT: Self = Self(Repr::Connect);
    /// `OPTIONS` (RFC 9110 §9.3.7).
    pub const OPTIONS: Self = Self(Repr::Options);
    /// `TRACE` (RFC 9110 §9.3.8).
    pub const TRACE: Self = Self(Repr::Trace);
    /// `PATCH` (RFC 5789).
    pub const PATCH: Self = Self(Repr::Patch);
    /// `QUERY` (RFC 10008): safe and idempotent, with content that
    /// describes the query.
    pub const QUERY: Self = Self(Repr::Query);

    /// Parses a method from its bytes, which must be a token (RFC 9110
    /// §5.6.2). Method names are case-sensitive: `get` is an extension
    /// method, not `GET`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidMethod> {
        let repr = match bytes {
            b"GET" => Repr::Get,
            b"HEAD" => Repr::Head,
            b"POST" => Repr::Post,
            b"PUT" => Repr::Put,
            b"DELETE" => Repr::Delete,
            b"CONNECT" => Repr::Connect,
            b"OPTIONS" => Repr::Options,
            b"TRACE" => Repr::Trace,
            b"PATCH" => Repr::Patch,
            b"QUERY" => Repr::Query,
            _ if is_token(bytes) => {
                // A token is ASCII, so it is valid UTF-8.
                let name = core::str::from_utf8(bytes).map_err(|_| InvalidMethod)?;
                Repr::Extension(name.into())
            }
            _ => return Err(InvalidMethod),
        };
        Ok(Self(repr))
    }

    /// The method name.
    pub fn as_str(&self) -> &str {
        match &self.0 {
            Repr::Get => "GET",
            Repr::Head => "HEAD",
            Repr::Post => "POST",
            Repr::Put => "PUT",
            Repr::Delete => "DELETE",
            Repr::Connect => "CONNECT",
            Repr::Options => "OPTIONS",
            Repr::Trace => "TRACE",
            Repr::Patch => "PATCH",
            Repr::Query => "QUERY",
            Repr::Extension(name) => name,
        }
    }

    /// Whether the method is safe (RFC 9110 §9.2.1). Extension methods are
    /// not known to be safe.
    pub fn is_safe(&self) -> bool {
        matches!(
            self.0,
            Repr::Get | Repr::Head | Repr::Options | Repr::Trace | Repr::Query
        )
    }

    /// Whether the method is idempotent (RFC 9110 §9.2.2). Extension
    /// methods are not known to be idempotent.
    pub fn is_idempotent(&self) -> bool {
        self.is_safe() || matches!(self.0, Repr::Put | Repr::Delete)
    }
}

impl Default for Method {
    fn default() -> Self {
        Self::GET
    }
}

impl FromStr for Method {
    type Err = InvalidMethod;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_bytes(s.as_bytes())
    }
}

impl AsRef<str> for Method {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<str> for Method {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for Method {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl fmt::Debug for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The bytes are not a valid method token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidMethod;

impl fmt::Display for InvalidMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid HTTP method")
    }
}

impl core::error::Error for InvalidMethod {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_methods_round_trip() {
        for method in [
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::CONNECT,
            Method::OPTIONS,
            Method::TRACE,
            Method::PATCH,
            Method::QUERY,
        ] {
            assert_eq!(Method::from_bytes(method.as_str().as_bytes()), Ok(method));
        }
    }

    #[test]
    fn extension_methods_are_case_sensitive_tokens() {
        let get = Method::from_bytes(b"get").unwrap();
        assert_ne!(get, Method::GET);
        assert_eq!(get, "get");
        assert!(!get.is_safe());
        assert_eq!(
            Method::from_bytes(b"PROPFIND").unwrap().as_str(),
            "PROPFIND"
        );
    }

    #[test]
    fn rejects_non_tokens() {
        for bad in [&b""[..], b"GE T", b"GET\r", b"G(T", b"\xc3\xa9"] {
            assert_eq!(Method::from_bytes(bad), Err(InvalidMethod));
        }
    }

    #[test]
    fn safety_and_idempotence() {
        assert!(Method::GET.is_safe() && Method::GET.is_idempotent());
        assert!(!Method::PUT.is_safe() && Method::PUT.is_idempotent());
        assert!(!Method::POST.is_safe() && !Method::POST.is_idempotent());
        // RFC 10008 §5.1.
        assert!(Method::QUERY.is_safe() && Method::QUERY.is_idempotent());
        assert!(!Method::from_bytes(b"query").unwrap().is_safe());
    }
}
