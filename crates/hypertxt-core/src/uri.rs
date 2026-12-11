//! Target URI components (RFC 9110 §4, RFC 3986).
//!
//! A request carries its target as three components, which HTTP/2 and
//! HTTP/3 send as the `:scheme`, `:authority` and `:path` pseudo-header
//! fields and HTTP/1.1 as the request target and the `Host` field. A
//! [`Uri`] holds the three together, for callers that start from a URI
//! string.

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::string::String;
use core::fmt;
use core::str::FromStr;

/// A URI scheme (RFC 3986 §3.1), stored in lowercase.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Scheme(Cow<'static, str>);

impl Scheme {
    /// `http` (RFC 9110 §4.2.1).
    pub const HTTP: Self = Self(Cow::Borrowed("http"));
    /// `https` (RFC 9110 §4.2.2).
    pub const HTTPS: Self = Self(Cow::Borrowed("https"));

    /// Parses a scheme: a letter followed by letters, digits, `+`, `-` or
    /// `.`. Uppercase letters are folded to lowercase.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidUri> {
        let valid = bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if !valid {
            return Err(InvalidUri(UriError::Scheme));
        }
        if bytes.eq_ignore_ascii_case(b"http") {
            return Ok(Self::HTTP);
        }
        if bytes.eq_ignore_ascii_case(b"https") {
            return Ok(Self::HTTPS);
        }
        let lower: String = bytes
            .iter()
            .map(|&b| char::from(b.to_ascii_lowercase()))
            .collect();
        Ok(Self(Cow::Owned(lower)))
    }

    /// The scheme, in lowercase.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The default port of `http` (80) and `https` (443).
    pub fn default_port(&self) -> Option<u16> {
        match self.as_str() {
            "http" => Some(80),
            "https" => Some(443),
            _ => None,
        }
    }
}

/// An authority without user information (RFC 3986 §3.2): a host and an
/// optional port.
///
/// User information (`user@host`) is refused: RFC 9110 §4.2.4 deprecates
/// it in `http` and `https` URIs, and HTTP/2 forbids it in `:authority`
/// (RFC 9113 §8.3.1).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Authority {
    text: Box<str>,
    host_len: usize,
    port: Option<u16>,
}

impl Authority {
    /// Parses `host[:port]`, where the host is a registered name, an IPv4
    /// address or a bracketed IP literal, and must not be empty.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidUri> {
        let err = InvalidUri(UriError::Authority);
        let host_len = if bytes.first() == Some(&b'[') {
            let close = bytes.iter().position(|&b| b == b']').ok_or(err)?;
            if !is_ip_literal(&bytes[1..close]) {
                return Err(err);
            }
            close + 1
        } else {
            let end = bytes.iter().position(|&b| b == b':').unwrap_or(bytes.len());
            if end == 0 || !is_reg_name(&bytes[..end]) {
                return Err(err);
            }
            end
        };
        let port = match &bytes[host_len..] {
            [] | [b':'] => None,
            [b':', digits @ ..] => Some(parse_port(digits).ok_or(err)?),
            _ => return Err(err),
        };
        // Every accepted byte is ASCII.
        let text = core::str::from_utf8(bytes).map_err(|_| err)?;
        Ok(Self {
            text: text.into(),
            host_len,
            port,
        })
    }

    /// The host, with the brackets of an IP literal.
    pub fn host(&self) -> &str {
        &self.text[..self.host_len]
    }

    /// The port, if the authority has one.
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// The authority as given.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

fn parse_port(digits: &[u8]) -> Option<u16> {
    if digits.is_empty() || digits.len() > 5 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut port: u32 = 0;
    for &d in digits {
        port = port * 10 + u32::from(d - b'0');
    }
    u16::try_from(port).ok()
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn is_sub_delim(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

/// The inside of an `IP-literal` (RFC 3986 §3.2.2): an `IPv6address` or
/// an `IPvFuture`.
fn is_ip_literal(bytes: &[u8]) -> bool {
    if let [b'v' | b'V', rest @ ..] = bytes {
        let digits = rest.iter().take_while(|b| b.is_ascii_hexdigit()).count();
        return match rest[digits..] {
            [b'.', ref tail @ ..] => {
                digits > 0
                    && !tail.is_empty()
                    && tail
                        .iter()
                        .all(|&b| is_unreserved(b) || is_sub_delim(b) || b == b':')
            }
            _ => false,
        };
    }
    is_ipv6(bytes)
}

/// `IPv6address` (RFC 3986 §3.2.2): eight groups of one to four hex
/// digits, the last two possibly written as an IPv4 address, with at most
/// one `::` standing for one or more zero groups.
fn is_ipv6(bytes: &[u8]) -> bool {
    fn groups(part: &[u8], last: bool) -> Option<usize> {
        if part.is_empty() {
            return Some(0);
        }
        let pieces: alloc::vec::Vec<&[u8]> = part.split(|&b| b == b':').collect();
        let mut count = 0;
        for (i, piece) in pieces.iter().enumerate() {
            if last && i == pieces.len() - 1 && piece.contains(&b'.') {
                if !is_ipv4(piece) {
                    return None;
                }
                count += 2;
            } else if (1..=4).contains(&piece.len()) && piece.iter().all(u8::is_ascii_hexdigit) {
                count += 1;
            } else {
                return None;
            }
        }
        Some(count)
    }
    match bytes.windows(2).position(|w| w == b"::") {
        Some(at) => {
            let (head, tail) = (&bytes[..at], &bytes[at + 2..]);
            if tail.windows(2).any(|w| w == b"::") {
                return false;
            }
            // The IPv4 form ends the address, so only the part after `::`
            // may hold it.
            match (groups(head, false), groups(tail, true)) {
                (Some(h), Some(t)) => h + t <= 7,
                _ => false,
            }
        }
        None => groups(bytes, true) == Some(8),
    }
}

fn is_ipv4(bytes: &[u8]) -> bool {
    let mut octets = 0;
    for octet in bytes.split(|&b| b == b'.') {
        octets += 1;
        let valid = (1..=3).contains(&octet.len())
            && octet.iter().all(u8::is_ascii_digit)
            && (octet.len() == 1 || octet[0] != b'0')
            && octet
                .iter()
                .fold(0u32, |n, &d| n * 10 + u32::from(d - b'0'))
                <= 255;
        if !valid {
            return false;
        }
    }
    octets == 4
}

/// `reg-name` and `IPv4address` (RFC 3986 §3.2.2), with valid
/// percent-encodings that do not encode control characters.
fn is_reg_name(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let Some(&[hi, lo]) = bytes.get(i + 1..i + 3) else {
                return false;
            };
            let (Some(hi), Some(lo)) = (hex_value(hi), hex_value(lo)) else {
                return false;
            };
            if (hi << 4 | lo).is_ascii_control() {
                return false;
            }
            i += 3;
            continue;
        }
        if !is_unreserved(b) && !is_sub_delim(b) {
            return false;
        }
        i += 1;
    }
    true
}

/// A path and optional query (RFC 9112 §3.2.1 origin form), or `*` (the
/// asterisk form of RFC 9112 §3.2.4).
///
/// The path starts with `/`. Bytes from `!` to `~` other than `#` are
/// accepted as they are: percent-encodings are not decoded nor checked, so
/// the target reaches the application exactly as the peer sent it. Spaces,
/// control characters, non-ASCII bytes and fragments are refused.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathAndQuery(Cow<'static, str>);

impl PathAndQuery {
    /// `/`.
    pub const ROOT: Self = Self(Cow::Borrowed("/"));
    /// `*`, the target of a server-wide `OPTIONS` request.
    pub const ASTERISK: Self = Self(Cow::Borrowed("*"));

    /// Parses an origin-form target or `*`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidUri> {
        match bytes {
            b"/" => return Ok(Self::ROOT),
            b"*" => return Ok(Self::ASTERISK),
            [b'/', ..] => {}
            _ => return Err(InvalidUri(UriError::Path)),
        }
        if !bytes
            .iter()
            .all(|&b| (b'!'..=b'~').contains(&b) && b != b'#')
        {
            return Err(InvalidUri(UriError::Path));
        }
        let text = core::str::from_utf8(bytes).map_err(|_| InvalidUri(UriError::Path))?;
        Ok(Self(Cow::Owned(text.into())))
    }

    /// The path, without the query.
    pub fn path(&self) -> &str {
        match self.0.find('?') {
            Some(q) => &self.0[..q],
            None => &self.0,
        }
    }

    /// The query, after `?`, if there is one.
    pub fn query(&self) -> Option<&str> {
        self.0.find('?').map(|q| &self.0[q + 1..])
    }

    /// The path and query as given.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is `*`.
    pub fn is_asterisk(&self) -> bool {
        &*self.0 == "*"
    }
}

/// A URI split into the components a request carries: an absolute
/// `http://host/path?query` URI, or an origin-form `/path?query` or `*`
/// without scheme and authority.
///
/// A fragment (`#...`) is dropped, since it is never sent (RFC 9110
/// §7.1). An absolute URI with an empty path gets `/` (RFC 9112 §3.2.1).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Uri {
    scheme: Option<Scheme>,
    authority: Option<Authority>,
    path: PathAndQuery,
}

impl Uri {
    /// Parses an absolute URI, an origin-form target or `*`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvalidUri> {
        let bytes = match bytes.iter().position(|&b| b == b'#') {
            Some(fragment) => &bytes[..fragment],
            None => bytes,
        };
        if matches!(bytes.first(), Some(b'/' | b'*')) {
            return Ok(Self {
                scheme: None,
                authority: None,
                path: PathAndQuery::from_bytes(bytes)?,
            });
        }
        let colon = bytes
            .iter()
            .position(|&b| b == b':')
            .ok_or(InvalidUri(UriError::Scheme))?;
        let scheme = Scheme::from_bytes(&bytes[..colon])?;
        let rest = bytes[colon + 1..]
            .strip_prefix(b"//")
            .ok_or(InvalidUri(UriError::Authority))?;
        let end = rest
            .iter()
            .position(|&b| b == b'/' || b == b'?')
            .unwrap_or(rest.len());
        let authority = Authority::from_bytes(&rest[..end])?;
        let path = match &rest[end..] {
            [] => PathAndQuery::ROOT,
            [b'?', ..] => {
                let mut with_root = alloc::vec::Vec::with_capacity(rest.len() - end + 1);
                with_root.push(b'/');
                with_root.extend_from_slice(&rest[end..]);
                PathAndQuery::from_bytes(&with_root)?
            }
            path => PathAndQuery::from_bytes(path)?,
        };
        if path.is_asterisk() {
            return Err(InvalidUri(UriError::Path));
        }
        Ok(Self {
            scheme: Some(scheme),
            authority: Some(authority),
            path,
        })
    }

    /// The URI's components.
    pub fn from_parts(
        scheme: Option<Scheme>,
        authority: Option<Authority>,
        path: PathAndQuery,
    ) -> Self {
        Self {
            scheme,
            authority,
            path,
        }
    }

    /// The scheme of an absolute URI.
    pub fn scheme(&self) -> Option<&Scheme> {
        self.scheme.as_ref()
    }

    /// The authority of an absolute URI.
    pub fn authority(&self) -> Option<&Authority> {
        self.authority.as_ref()
    }

    /// The path and query.
    pub fn path_and_query(&self) -> &PathAndQuery {
        &self.path
    }

    /// The components.
    pub fn into_parts(self) -> (Option<Scheme>, Option<Authority>, PathAndQuery) {
        (self.scheme, self.authority, self.path)
    }
}

macro_rules! text_impls {
    ($($ty:ident),+) => {$(
        impl FromStr for $ty {
            type Err = InvalidUri;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::from_bytes(s.as_bytes())
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = InvalidUri;

            fn try_from(s: &str) -> Result<Self, Self::Error> {
                Self::from_bytes(s.as_bytes())
            }
        }
    )+};
}

text_impls!(Scheme, Authority, PathAndQuery, Uri);

macro_rules! display_impls {
    ($($ty:ident),+) => {$(
        impl AsRef<str> for $ty {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Debug::fmt(self.as_str(), f)
            }
        }

        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    )+};
}

display_impls!(Scheme, Authority, PathAndQuery);

impl fmt::Display for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(scheme) = &self.scheme {
            write!(f, "{scheme}://")?;
        }
        if let Some(authority) = &self.authority {
            f.write_str(authority.as_str())?;
        }
        f.write_str(self.path.as_str())
    }
}

impl fmt::Debug for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
}

/// The bytes are not a valid URI component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidUri(UriError);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UriError {
    Scheme,
    Authority,
    Path,
}

impl fmt::Display for InvalidUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            UriError::Scheme => "invalid URI scheme",
            UriError::Authority => "invalid URI authority",
            UriError::Path => "invalid URI path or query",
        })
    }
}

impl core::error::Error for InvalidUri {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn schemes() {
        assert_eq!(Scheme::from_bytes(b"HTTP"), Ok(Scheme::HTTP));
        assert_eq!(Scheme::from_bytes(b"Web+Dav").unwrap().as_str(), "web+dav");
        assert_eq!(Scheme::HTTPS.default_port(), Some(443));
        for bad in [&b""[..], b"1http", b"ht tp", b"h:"] {
            assert!(Scheme::from_bytes(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn authorities() {
        let a = Authority::from_bytes(b"example.com:8080").unwrap();
        assert_eq!((a.host(), a.port()), ("example.com", Some(8080)));
        let a = Authority::from_bytes(b"[::1]:443").unwrap();
        assert_eq!((a.host(), a.port()), ("[::1]", Some(443)));
        let a = Authority::from_bytes(b"x%41y").unwrap();
        assert_eq!((a.host(), a.port()), ("x%41y", None));
        assert_eq!(Authority::from_bytes(b"h:").unwrap().port(), None);
        for good in [
            &b"[::]"[..],
            b"[1:2:3:4:5:6:7:8]",
            b"[1::8]",
            b"[fe80::1:2]:80",
            b"[::ffff:192.0.2.1]",
            b"[1:2:3:4:5:6:1.2.3.4]",
            b"[v1.x:y]",
            b"a%41",
        ] {
            assert!(Authority::from_bytes(good).is_ok(), "{good:?}");
        }
        for bad in [
            &b""[..],
            b":80",
            b"user@host",
            b"host:65536",
            b"host:8a",
            b"a:1:2",
            b"[::1",
            b"[]",
            b"[::1]x",
            b"[!$]",
            b"[1:2:3:4:5:6:7:8:9]",
            b"[1::2::3]",
            b"[12345::]",
            b"[::256.0.0.1]",
            b"[v.x]",
            b"[1.2.3.4::]",
            b"[1:1.2.3.4::]",
            b"%00",
            b"a%7f",
            b"ho st",
            b"x%4",
            b"host/",
        ] {
            assert!(Authority::from_bytes(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn paths() {
        let p = PathAndQuery::from_bytes(b"/a/b?c=d&e").unwrap();
        assert_eq!((p.path(), p.query()), ("/a/b", Some("c=d&e")));
        assert_eq!(PathAndQuery::from_bytes(b"/").unwrap().query(), None);
        assert!(PathAndQuery::from_bytes(b"*").unwrap().is_asterisk());
        for bad in [
            &b""[..],
            b"a",
            b"/a b",
            b"/a#b",
            b"/\x7f",
            b"/\xc3\xa9",
            b"**",
        ] {
            assert!(PathAndQuery::from_bytes(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn uris() {
        let uri = Uri::from_bytes(b"HTTP://Example.com:81/x?y#frag").unwrap();
        assert_eq!(uri.scheme(), Some(&Scheme::HTTP));
        assert_eq!(uri.authority().unwrap().as_str(), "Example.com:81");
        assert_eq!(uri.path_and_query().as_str(), "/x?y");
        assert_eq!(uri.to_string(), "http://Example.com:81/x?y");
        let uri = Uri::from_bytes(b"http://h").unwrap();
        assert_eq!(uri.path_and_query(), &PathAndQuery::ROOT);
        let uri = Uri::from_bytes(b"http://h?q").unwrap();
        assert_eq!(uri.path_and_query().as_str(), "/?q");
        let uri = Uri::from_bytes(b"/only?path").unwrap();
        assert_eq!((uri.scheme(), uri.authority()), (None, None));
        for bad in [
            &b"http:/h"[..],
            b"http://",
            b"h",
            b"http://u@h/",
            b"http://h h",
        ] {
            assert!(Uri::from_bytes(bad).is_err(), "{bad:?}");
        }
    }
}
