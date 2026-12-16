//! WebSocket URIs (RFC 6455 §3) and their well-known URIs (RFC 8307).
//!
//! A [`WebSocketUri`] is a `ws://` or `wss://` URI as a client receives
//! it before the opening handshake (§4.1 step 1): a host, an optional
//! port, a path and an optional query, without a fragment. It gives the
//! components the handshake needs (/host/, /port/, /resource name/ and
//! the /secure/ flag) and the request head that carries them, with the
//! `http` or `https` scheme that the handshake's HTTP request uses
//! (§4.1, RFC 8441 §5).
//!
//! RFC 8307 extends the well-known URIs of RFC 8615 (which obsoletes RFC
//! 5785, the one RFC 8307 cites) to `ws` and `wss`:
//! [`WebSocketUri::well_known_name`] and [`WebSocketUri::well_known`]
//! read and build them. The names share the registry of `http` and
//! `https` (RFC 8307 §1), so a name registered for WebSocket use also
//! names the equivalent `http` or `https` resource (RFC 8307 §3).

use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use whitetext_core::{Authority, Method, PathAndQuery, RequestHead, Scheme, Uri};

/// The path prefix of well-known URIs (RFC 8615 §3).
pub const WELL_KNOWN_PREFIX: &str = "/.well-known/";

/// A `ws` or `wss` URI (RFC 6455 §3).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct WebSocketUri {
    secure: bool,
    authority: Authority,
    resource: PathAndQuery,
}

impl WebSocketUri {
    /// Parses a WebSocket URI: `ws://` or `wss://` (in any case), a host
    /// with an optional port, then a path and a query. Fails on any other
    /// scheme, on user information, on a missing host and on a fragment,
    /// which WebSocket URIs MUST NOT have (§3); a `#` in the resource
    /// must be written `%23`.
    ///
    /// The path and query are checked as `whitetext-core` checks request
    /// targets ([`PathAndQuery`]): any byte from `!` to `~` but `#`, kept
    /// as given, so percent-encodings are neither decoded nor checked and
    /// a few characters that RFC 3986 would have percent-encoded (such as
    /// `"` or `{`) pass. Nothing is normalized: comparisons are of the
    /// text as written.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidWebSocketUri> {
        if bytes.contains(&b'#') {
            return Err(InvalidWebSocketUri(Reason::Fragment));
        }
        let colon = bytes.iter().position(|&b| b == b':');
        let secure = match colon.map(|colon| &bytes[..colon]) {
            Some(scheme) if scheme.eq_ignore_ascii_case(b"ws") => false,
            Some(scheme) if scheme.eq_ignore_ascii_case(b"wss") => true,
            _ => return Err(InvalidWebSocketUri(Reason::Scheme)),
        };
        // Parsed as the equivalent `http` or `https` URI, the one the
        // handshake requests (RFC 8441 §5, RFC 8307 §3); the grammars are
        // the same.
        let scheme = if secure { "https" } else { "http" };
        let mut equivalent = String::with_capacity(bytes.len() + 2);
        equivalent.push_str(scheme);
        let rest = colon.map_or(&[][..], |colon| &bytes[colon..]);
        let rest = core::str::from_utf8(rest).map_err(|_| InvalidWebSocketUri(Reason::Syntax))?;
        equivalent.push_str(rest);
        let (_, authority, resource) = Uri::from_bytes(equivalent.as_bytes())
            .map_err(|_| InvalidWebSocketUri(Reason::Syntax))?
            .into_parts();
        let authority = authority.ok_or(InvalidWebSocketUri(Reason::Syntax))?;
        Ok(Self::new(secure, authority, resource))
    }

    /// The WebSocket URI of `resource` on `authority`, `wss` if `secure`,
    /// `ws` otherwise. Fails if `resource` is `*`, which is not a path.
    pub fn from_parts(
        secure: bool,
        authority: Authority,
        resource: PathAndQuery,
    ) -> Result<Self, InvalidWebSocketUri> {
        if resource.is_asterisk() {
            return Err(InvalidWebSocketUri(Reason::Syntax));
        }
        Ok(Self::new(secure, authority, resource))
    }

    /// The well-known URI `/.well-known/{name}` on `authority` (RFC 8307,
    /// RFC 8615 §3), `wss` if `secure`. Fails unless `name` is a
    /// non-empty path segment (`segment-nz` of RFC 3986 §3.3): no `/`,
    /// `?` or `#`, and only characters a path may hold; `.` and `..`,
    /// which name no resource below `/.well-known/` (RFC 3986 §5.2.4), are
    /// refused too, as are their percent-encoded forms. Whether the name
    /// is registered is the caller's concern.
    pub fn well_known(
        secure: bool,
        authority: Authority,
        name: &str,
    ) -> Result<Self, InvalidWebSocketUri> {
        if !is_segment_nz(name) || is_dot_segment(name) {
            return Err(InvalidWebSocketUri(Reason::WellKnownName));
        }
        let mut path = String::with_capacity(WELL_KNOWN_PREFIX.len() + name.len());
        path.push_str(WELL_KNOWN_PREFIX);
        path.push_str(name);
        let resource = PathAndQuery::from_bytes(path.as_bytes())
            .map_err(|_| InvalidWebSocketUri(Reason::WellKnownName))?;
        Ok(Self::new(secure, authority, resource))
    }

    fn new(secure: bool, authority: Authority, resource: PathAndQuery) -> Self {
        // "?" only precedes a non-empty query (§3).
        let resource = match resource.as_str().strip_suffix('?') {
            Some(path) if resource.query() == Some("") => {
                PathAndQuery::from_bytes(path.as_bytes()).unwrap_or(resource)
            }
            _ => resource,
        };
        Self {
            secure,
            authority,
            resource,
        }
    }

    /// Whether the scheme is `wss` (the /secure/ flag of §3).
    pub fn is_secure(&self) -> bool {
        self.secure
    }

    /// The scheme, `ws` or `wss`.
    pub fn scheme(&self) -> &'static str {
        if self.secure { "wss" } else { "ws" }
    }

    /// The authority: the host and the port as written.
    pub fn authority(&self) -> &Authority {
        &self.authority
    }

    /// The host (/host/), with the brackets of an IP literal.
    pub fn host(&self) -> &str {
        self.authority.host()
    }

    /// The port (/port/): the URI's, or 80 for `ws` and 443 for `wss`.
    pub fn port(&self) -> u16 {
        let default = if self.secure { 443 } else { 80 };
        self.authority.port().unwrap_or(default)
    }

    /// The resource name (/resource name/): the path, `/` if it is empty,
    /// then `?` and the query if the query is not empty.
    pub fn resource_name(&self) -> &PathAndQuery {
        &self.resource
    }

    /// The registered name of a well-known URI (RFC 8615 §3, RFC 8307):
    /// the first path segment after `/.well-known/`, if the path starts
    /// with that prefix and the segment is a name that
    /// [`well_known`](Self::well_known) accepts. Paths below the
    /// name (`/.well-known/name/more`) and queries are the application's.
    ///
    /// The name is read from the path as written, so a path with a dot
    /// segment (`.` or `..`, also percent-encoded) anywhere has none: once
    /// resolved (RFC 3986 §5.2.4), `/.well-known/a/../../admin` is
    /// `/admin`. Percent-encodings are not decoded, so `%61` and `a` make
    /// different names.
    pub fn well_known_name(&self) -> Option<&str> {
        let path = self.resource.path();
        let rest = path.strip_prefix(WELL_KNOWN_PREFIX)?;
        let name = rest.split('/').next().unwrap_or(rest);
        let dots = path.split('/').any(is_dot_segment);
        (is_segment_nz(name) && !dots).then_some(name)
    }

    /// The scheme of the HTTP request that opens the connection: `http`
    /// for `ws`, `https` for `wss` (§4.1, RFC 8441 §5).
    pub fn http_scheme(&self) -> Scheme {
        if self.secure {
            Scheme::HTTPS
        } else {
            Scheme::HTTP
        }
    }

    /// A `GET` request head for the URI, with the [`http_scheme`], the
    /// authority and the resource name, ready for
    /// [`ClientHandshake::apply`](crate::handshake::ClientHandshake::apply).
    ///
    /// [`http_scheme`]: Self::http_scheme
    pub fn request_head(&self) -> RequestHead {
        let uri = Uri::from_parts(
            Some(self.http_scheme()),
            Some(self.authority.clone()),
            self.resource.clone(),
        );
        RequestHead::from_uri(Method::GET, uri)
    }
}

impl FromStr for WebSocketUri {
    type Err = InvalidWebSocketUri;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s.as_bytes())
    }
}

impl TryFrom<&str> for WebSocketUri {
    type Error = InvalidWebSocketUri;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::parse(s.as_bytes())
    }
}

impl fmt::Display for WebSocketUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}://{}{}",
            self.scheme(),
            self.authority.as_str(),
            self.resource.as_str()
        )
    }
}

impl fmt::Debug for WebSocketUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WebSocketUri({self})")
    }
}

/// The bytes are not a valid WebSocket URI, or the name is not a valid
/// well-known name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidWebSocketUri(Reason);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    Scheme,
    Fragment,
    Syntax,
    WellKnownName,
}

impl fmt::Display for InvalidWebSocketUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            Reason::Scheme => "the URI scheme is not ws or wss",
            Reason::Fragment => "a WebSocket URI has a fragment",
            Reason::Syntax => "invalid WebSocket URI",
            Reason::WellKnownName => "invalid well-known URI name",
        })
    }
}

impl core::error::Error for InvalidWebSocketUri {}

/// Whether `segment` is `.` or `..`, with each dot possibly written
/// `%2E` (RFC 3986 §2.3, §6.2.2.2).
fn is_dot_segment(segment: &str) -> bool {
    let mut rest = segment.as_bytes();
    let mut dots = 0;
    while !rest.is_empty() {
        rest = match rest {
            [b'.', tail @ ..] => tail,
            [b'%', b'2', b'e' | b'E', tail @ ..] => tail,
            _ => return false,
        };
        dots += 1;
    }
    matches!(dots, 1 | 2)
}

/// `segment-nz` (RFC 3986 §3.3): one or more `pchar`, which are
/// unreserved characters, percent-encodings, sub-delimiters, `:` and `@`.
fn is_segment_nz(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = bytes.get(i + 1..i + 3);
                if !hex.is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) {
                    return false;
                }
                i += 3;
                continue;
            }
            b if b.is_ascii_alphanumeric() => {}
            b'-' | b'.' | b'_' | b'~' => {}
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' => {}
            b':' | b'@' => {}
            _ => return false,
        }
        i += 1;
    }
    true
}

#[cfg(test)]
#[path = "uri_tests.rs"]
mod tests;
