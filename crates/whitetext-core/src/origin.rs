//! The Web origin concept (RFC 6454): origins of URIs, their comparison
//! and serialization, and the `Origin` header field.
//!
//! An origin is either a tuple of scheme, host and port, which two URIs
//! share when they are of the same origin, or an opaque origin, which is
//! the same as no other (§4). [`Origin::of`] computes the origin of a URI
//! reference; [`OriginList`] is the value of the `Origin` field (§7).
//!
//! ```
//! use whitetext_core::origin::Origin;
//! use whitetext_core::uri::Reference;
//!
//! let a = Origin::of(&Reference::parse(b"HTTP://Example.COM/a?x").unwrap());
//! let b = Origin::of(&Reference::parse(b"http://example.com:80/b").unwrap());
//! assert!(a.same_origin(&b));
//! assert_eq!(a.to_string(), "http://example.com");
//!
//! let other = Origin::of(&Reference::parse(b"https://example.com/").unwrap());
//! assert!(!a.same_origin(&other));
//! ```
//!
//! Host names are compared as ASCII after the normalizations of RFC 3986
//! (lowercase, percent-encodings normalized): the IDNA `ToASCII` mapping
//! of §4 step 5 is not applied, so a non-ASCII host keeps its
//! percent-encoded UTF-8. The Unicode serialization of §6.1 is not
//! provided either.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::header::HeaderValue;
use crate::uri::{Host, Reference, Scheme};

#[cfg(test)]
#[path = "origin_tests.rs"]
mod tests;

/// An origin (§3.2, §4): a scheme, a host and a port, or opaque.
///
/// An opaque origin stands for the fresh globally unique identifier of
/// §4, given to URIs that name no host and port. This type does not keep
/// such identifiers apart, so [`same_origin`](Self::same_origin) is
/// `false` whenever an opaque origin is involved, and `Origin` has no
/// `PartialEq`: compare origins with `same_origin`.
#[derive(Clone, Debug)]
pub struct Origin(Option<Tuple>);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Tuple {
    scheme: Scheme,
    host: Host,
    port: u16,
}

/// The default port of the schemes whose origins this module knows how to
/// compute without an explicit port: `http` and `https` (RFC 9110 §4.2),
/// `ws` and `wss` (RFC 6455 §3).
pub fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    }
}

/// A host in the form origins compare (§4 step 5, RFC 3986 §6.2.2): a
/// registered name in lowercase, with percent-encodings of unreserved
/// characters decoded and the others in uppercase, and then classified
/// again (`%31.2.3.4` is the IPv4 address `1.2.3.4`); an IPvFuture
/// address in lowercase. `None` if the host is not valid: [`Host`] can be
/// built with any text.
fn normalize_host(host: &Host) -> Option<Host> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let text = host.to_string();
    let host = Host::parse(text.as_bytes()).ok()?;
    let name = match host {
        Host::Name(name) => name,
        Host::Future(text) => return Some(Host::Future(text.to_ascii_lowercase())),
        other => return Some(other),
    };
    let bytes = name.as_bytes();
    let mut out = String::with_capacity(name.len());
    let mut i = 0;
    while i < bytes.len() {
        let encoded = match bytes.get(i..i + 3) {
            Some([b'%', hi, lo]) => hex(*hi).zip(hex(*lo)).map(|(h, l)| h << 4 | l),
            _ => None,
        };
        match encoded {
            Some(b) => {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                    out.push(char::from(b.to_ascii_lowercase()));
                } else {
                    out.push('%');
                    out.push(char::from(HEX[usize::from(b >> 4)]));
                    out.push(char::from(HEX[usize::from(b & 0xf)]));
                }
                i += 3;
            }
            None => {
                out.push(char::from(bytes[i].to_ascii_lowercase()));
                i += 1;
            }
        }
    }
    Host::parse(out.as_bytes()).ok()
}

fn hex(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

impl Origin {
    /// The tuple origin of `scheme`, `host` and `port`. The host is
    /// normalized: lowercase, percent-encodings as in RFC 3986 §6.2.2, and
    /// a registered name that decodes to an IPv4 address becomes one. A
    /// host that [`Host::parse`] would refuse (such as one built with
    /// non-ASCII text) and an empty registered name, which names no host,
    /// are refused.
    pub fn new(scheme: Scheme, host: Host, port: u16) -> Result<Self, InvalidOrigin> {
        let host = normalize_host(&host).ok_or(InvalidOrigin)?;
        if matches!(&host, Host::Name(name) if name.is_empty()) {
            return Err(InvalidOrigin);
        }
        Ok(Self(Some(Tuple { scheme, host, port })))
    }

    /// An opaque origin.
    pub fn opaque() -> Self {
        Self(None)
    }

    /// The origin of a URI reference (§4). It is a tuple origin for an
    /// absolute reference with an authority, a non-empty host and a port:
    /// written in the reference, or the [`default_port`] of its scheme
    /// (an empty port counts as none). Every other reference (relative,
    /// without a host such as `file:///x` or `urn:x`, with an unknown
    /// scheme and no port, or with a port above 65535) has an opaque
    /// origin. User information, path, query and fragment do not matter.
    pub fn of(uri: &Reference) -> Self {
        let tuple = || {
            let scheme = Scheme::from_bytes(uri.scheme()?.as_bytes()).ok()?;
            let host = Host::parse(uri.host()?.as_bytes()).ok()?;
            let port = match uri.port().filter(|p| !p.is_empty()) {
                Some(port) => port.parse().ok()?,
                None => default_port(scheme.as_str())?,
            };
            Self::new(scheme, host, port).ok()
        };
        tuple().unwrap_or_else(Self::opaque)
    }

    /// Parses a serialized origin (§6.2, §7.1): `scheme "://" host [ ":"
    /// port ]`, where the port may be left out only for a scheme with a
    /// [`default_port`], or `null` for an opaque origin. The scheme and a
    /// registered name may be in any case.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidOrigin> {
        if bytes == b"null" {
            return Ok(Self::opaque());
        }
        let sep = bytes
            .windows(3)
            .position(|w| w == b"://")
            .ok_or(InvalidOrigin)?;
        let scheme = Scheme::from_bytes(&bytes[..sep]).map_err(|_| InvalidOrigin)?;
        let rest = &bytes[sep + 3..];
        // The host ends at the `:` of the port, after the `]` of an IP
        // literal.
        let host_end = match rest.iter().rposition(|&b| b == b':') {
            Some(colon) if !rest[colon..].contains(&b']') => colon,
            _ => rest.len(),
        };
        let host = Host::parse(&rest[..host_end]).map_err(|_| InvalidOrigin)?;
        let port = match rest.get(host_end + 1..) {
            Some(digits) => {
                if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                    return Err(InvalidOrigin);
                }
                core::str::from_utf8(digits)
                    .ok()
                    .and_then(|d| d.parse().ok())
                    .ok_or(InvalidOrigin)?
            }
            None => default_port(scheme.as_str()).ok_or(InvalidOrigin)?,
        };
        Self::new(scheme, host, port)
    }

    /// Whether the origin is opaque.
    pub fn is_opaque(&self) -> bool {
        self.0.is_none()
    }

    /// The scheme of a tuple origin, in lowercase.
    pub fn scheme(&self) -> Option<&Scheme> {
        self.0.as_ref().map(|t| &t.scheme)
    }

    /// The host of a tuple origin; a registered name is normalized.
    pub fn host(&self) -> Option<&Host> {
        self.0.as_ref().map(|t| &t.host)
    }

    /// The port of a tuple origin, explicit or the default of its scheme.
    pub fn port(&self) -> Option<u16> {
        self.0.as_ref().map(|t| t.port)
    }

    /// Whether the two origins are the same (§5): both are tuple origins
    /// with the same scheme, host and port. An opaque origin is never the
    /// same as another here (see [`Origin`]).
    pub fn same_origin(&self, other: &Self) -> bool {
        matches!((&self.0, &other.0), (Some(a), Some(b)) if a == b)
    }

    /// Whether `uri` is of this origin: shorthand for
    /// `self.same_origin(&Origin::of(uri))`.
    pub fn contains(&self, uri: &Reference) -> bool {
        self.same_origin(&Self::of(uri))
    }

    /// The serialization of the origin as a field value (§6.2).
    pub fn to_header_value(&self) -> HeaderValue {
        let text = alloc::format!("{self}");
        // A scheme, `://`, a host (ASCII without controls or spaces) and
        // digits, or `null`: always a valid field value.
        HeaderValue::from_vec(text.into_bytes()).unwrap_or_else(|_| {
            debug_assert!(false, "a serialized origin is a valid field value");
            HeaderValue::from_static("null")
        })
    }
}

impl fmt::Display for Origin {
    /// The ASCII serialization of the origin (§6.2): `null` for an opaque
    /// origin, else the scheme, `://`, the host and, unless it is the
    /// default port of the scheme, `:` and the port.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(tuple) = &self.0 else {
            return f.write_str("null");
        };
        write!(f, "{}://{}", tuple.scheme.as_str(), tuple.host)?;
        if default_port(tuple.scheme.as_str()) != Some(tuple.port) {
            write!(f, ":{}", tuple.port)?;
        }
        Ok(())
    }
}

/// The text is not a serialized origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidOrigin;

impl fmt::Display for InvalidOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid serialized origin")
    }
}

impl core::error::Error for InvalidOrigin {}

/// The value of the `Origin` field (§7): `null`, or the origins that
/// caused the request, separated by single spaces.
///
/// ```
/// use whitetext_core::origin::OriginList;
///
/// let list = OriginList::parse_lines([&b"https://example.com"[..]]).unwrap().unwrap();
/// assert_eq!(list.origins()[0].to_string(), "https://example.com");
/// assert!(OriginList::parse_lines([&b"null"[..]]).unwrap().unwrap().is_null());
/// ```
#[derive(Clone, Debug)]
pub struct OriginList(Vec<Origin>);

impl OriginList {
    /// The list of `origins`. A list that is empty or holds an opaque
    /// origin is sent as `null`.
    pub fn new(origins: impl IntoIterator<Item = Origin>) -> Self {
        Self(origins.into_iter().collect())
    }

    /// The `null` value, sent from a privacy-sensitive context or by an
    /// opaque origin (§7.2).
    pub fn null() -> Self {
        Self(Vec::new())
    }

    /// Parses the field lines of an `Origin` field: `None` without a
    /// line. A user agent sends at most one line (§7.3), so a repeated
    /// field is an error.
    pub fn parse_lines<I>(lines: I) -> Result<Option<Self>, ParseError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let mut lines = lines.into_iter();
        let Some(line) = lines.next() else {
            return Ok(None);
        };
        if lines.next().is_some() {
            return Err(ParseError::Repeated);
        }
        Self::parse(line.as_ref()).map(Some)
    }

    /// Parses one field value (§7.1): `null`, or serialized origins
    /// separated by single spaces. Spaces and tabs around the value are
    /// ignored.
    pub fn parse(value: &[u8]) -> Result<Self, ParseError> {
        let is_ows = |b: &u8| matches!(b, b' ' | b'\t');
        let start = value.iter().position(|b| !is_ows(b)).unwrap_or(value.len());
        let end = value
            .iter()
            .rposition(|b| !is_ows(b))
            .map_or(start, |i| i + 1);
        let value = &value[start..end];
        if value == b"null" {
            return Ok(Self::null());
        }
        value
            .split(|&b| b == b' ')
            .map(|item| match item {
                b"null" => Err(ParseError::Syntax),
                _ => Origin::parse(item).map_err(|_| ParseError::Syntax),
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// Whether the value is `null`: the list is empty or holds an opaque
    /// origin.
    pub fn is_null(&self) -> bool {
        self.0.is_empty() || self.0.iter().any(Origin::is_opaque)
    }

    /// The origins of the list, empty for `null`.
    pub fn origins(&self) -> &[Origin] {
        if self.is_null() { &[] } else { &self.0 }
    }

    /// The field value: `null`, or the serialized origins separated by
    /// spaces.
    pub fn to_header_value(&self) -> HeaderValue {
        if self.is_null() {
            return HeaderValue::from_static("null");
        }
        let mut text = String::new();
        for (i, origin) in self.0.iter().enumerate() {
            if i > 0 {
                text.push(' ');
            }
            text.push_str(&alloc::format!("{origin}"));
        }
        HeaderValue::from_vec(text.into_bytes()).unwrap_or_else(|_| {
            debug_assert!(false, "serialized origins are a valid field value");
            HeaderValue::from_static("null")
        })
    }
}

/// An `Origin` field value that is not valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// The value is neither `null` nor a list of serialized origins.
    Syntax,
    /// The field has more than one line.
    Repeated,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => "invalid Origin field value",
            Self::Repeated => "repeated Origin field",
        })
    }
}

impl core::error::Error for ParseError {}
