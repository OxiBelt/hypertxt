//! The WebDAV header fields that carry URIs: `DAV` (RFC 4918 §10.1),
//! `Destination` (§10.3) and `Lock-Token` (§10.5), with the URI forms
//! they share, `Simple-ref` (§8.3) and `Coded-URL` (§10.1).
//!
//! URIs are checked character by character against RFC 3986: each byte
//! is a URI character and each `%` starts a percent-encoding. They are
//! kept as written, without decoding or normalization.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::value::InvalidValue;
use crate::uri::{InvalidUri, Uri};

/// Whether `byte` is an `unreserved` or `sub-delims` character, or `:` or
/// `@`: a `pchar` other than a percent-encoding (RFC 3986 §3.3).
const fn is_pchar(byte: u8) -> bool {
    matches!(
        byte,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
            | b':'
            | b'@'
    )
}

/// Whether every byte of `bytes` is a `pchar`, `/`, `?` or, when
/// `brackets` is set, `[` or `]`, and every `%` starts a percent-encoding.
fn is_uri_text(bytes: &[u8], brackets: bool) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = |j: usize| bytes.get(j).is_some_and(u8::is_ascii_hexdigit);
                if !hex(i + 1) || !hex(i + 2) {
                    return false;
                }
                i += 3;
                continue;
            }
            b'/' | b'?' => {}
            b'[' | b']' if brackets => {}
            b if is_pchar(b) => {}
            _ => return false,
        }
        i += 1;
    }
    true
}

/// Splits an `absolute-URI` (RFC 3986 §4.3) into its authority, if it
/// has one, and the path and query after it; `None` if `bytes` is not one.
///
/// The scheme is checked, every other byte is a URI character, there is
/// no fragment, and `[` and `]` appear only in the authority, where an
/// IP literal needs them.
fn split_absolute_uri(bytes: &[u8]) -> Option<(Option<&[u8]>, &[u8])> {
    let colon = bytes.iter().position(|&b| b == b':')?;
    let (scheme, rest) = (&bytes[..colon], &bytes[colon + 1..]);
    let scheme_ok = scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !scheme_ok {
        return None;
    }
    let (authority, path) = match rest.strip_prefix(b"//") {
        Some(rest) => {
            let end = rest
                .iter()
                .position(|&b| b == b'/' || b == b'?')
                .unwrap_or(rest.len());
            (Some(&rest[..end]), &rest[end..])
        }
        None => (None, rest),
    };
    let authority_ok = authority.is_none_or(|a| is_uri_text(a, true));
    (authority_ok && is_uri_text(path, false)).then_some((authority, path))
}

/// Whether `bytes` is an `absolute-URI` (RFC 3986 §4.3).
pub(super) fn is_absolute_uri(bytes: &[u8]) -> bool {
    split_absolute_uri(bytes).is_some()
}

/// Whether the path of `path_and_query` has a `.` or `..` segment,
/// written as it is or percent-encoded.
fn has_dot_segment(path_and_query: &[u8]) -> bool {
    let end = path_and_query
        .iter()
        .position(|&b| b == b'?')
        .unwrap_or(path_and_query.len());
    path_and_query[..end].split(|&b| b == b'/').any(|segment| {
        let mut rest = segment;
        let mut dots = 0;
        while !rest.is_empty() {
            if rest[0] == b'.' {
                rest = &rest[1..];
            } else if rest.len() >= 3 && rest[0] == b'%' && rest[1..3].eq_ignore_ascii_case(b"2e") {
                rest = &rest[3..];
            } else {
                return false;
            }
            dots += 1;
        }
        dots == 1 || dots == 2
    })
}

/// Whether `bytes` is `path-absolute [ "?" query ]` (RFC 3986 §3.3,
/// §3.4): it starts with one `/`, not two.
fn is_absolute_path(bytes: &[u8]) -> bool {
    bytes.first() == Some(&b'/') && bytes.get(1) != Some(&b'/') && is_uri_text(bytes, false)
}

/// A `Simple-ref` (RFC 4918 §8.3): an absolute URI or an absolute path
/// with an optional query, the forms of `Destination` and of the
/// resource tags of `If`.
///
/// A path is relative to the request's scheme and authority; a path
/// reference never starts with `//`, which would name another authority.
/// Neither form carries a fragment, and neither has a `.` or `..`
/// segment, written as it is or percent-encoded, which RFC 4918 §8.3
/// forbids senders to use.
///
/// The reference is not decoded or normalized. A server that maps it to
/// its resources compares the scheme and authority of an absolute URI
/// with its own (another server's resource is a 502 (Bad Gateway) for
/// `Destination`, RFC 4918 §9.8.4), decodes the path once, and refuses
/// segments that decode to `/` or NUL before it uses them as file names.
/// The path of an absolute URI may still start with `//`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SimpleRef(String);

impl SimpleRef {
    /// Parses a `Simple-ref`, without surrounding whitespace.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidValue> {
        let path = if is_absolute_path(bytes) {
            bytes
        } else {
            split_absolute_uri(bytes).ok_or(InvalidValue)?.1
        };
        if has_dot_segment(path) {
            return Err(InvalidValue);
        }
        // Only ASCII passed the checks.
        let text = core::str::from_utf8(bytes).map_err(|_| InvalidValue)?;
        Ok(Self(text.into()))
    }

    /// The reference as written.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is an absolute URI rather than a path.
    pub fn is_absolute(&self) -> bool {
        !self.0.starts_with('/')
    }

    /// The reference as a [`Uri`]: an absolute URI with an authority, such
    /// as an `http` URL, or a path and query. Absolute URIs without an
    /// authority, such as `urn:` URIs, are refused.
    pub fn to_uri(&self) -> Result<Uri, InvalidUri> {
        Uri::from_bytes(self.0.as_bytes())
    }
}

impl fmt::Debug for SimpleRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for SimpleRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Parses a `Destination` field value (RFC 4918 §10.3): one
/// [`SimpleRef`], with optional whitespace around it.
pub fn parse_destination(value: &[u8]) -> Result<SimpleRef, InvalidValue> {
    SimpleRef::parse(value.trim_ascii())
}

/// Parses a `Coded-URL`, `"<" absolute-URI ">"` (RFC 4918 §10.1),
/// without surrounding whitespace, and returns the URI.
pub(super) fn parse_coded_url(bytes: &[u8]) -> Result<String, InvalidValue> {
    let uri = bytes
        .strip_prefix(b"<")
        .and_then(|b| b.strip_suffix(b">"))
        .filter(|uri| is_absolute_uri(uri))
        .ok_or(InvalidValue)?;
    Ok(core::str::from_utf8(uri).map_err(|_| InvalidValue)?.into())
}

/// Parses a `Lock-Token` field value (RFC 4918 §10.5): the `Coded-URL`
/// of a lock token, with optional whitespace around it. Returns the lock
/// token, without `<` and `>`.
pub fn parse_lock_token(value: &[u8]) -> Result<String, InvalidValue> {
    parse_coded_url(value.trim_ascii())
}

/// The `Lock-Token` field value for `token`, which is an absolute URI.
pub fn lock_token_value(token: &str) -> Result<String, InvalidValue> {
    if !is_absolute_uri(token.as_bytes()) {
        return Err(InvalidValue);
    }
    Ok(alloc::format!("<{token}>"))
}

/// A compliance class of the `DAV` field (RFC 4918 §10.1, §18).
///
/// `1`, `2` and `3` are the classes of RFC 4918; `bind` is the class of
/// RFC 5842 (§8.1). Extensions name their classes with a token or a
/// `Coded-URL`. Tokens are compared exactly, as written.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ComplianceClass {
    /// A token, such as `1`.
    Token(Cow<'static, str>),
    /// A `Coded-URL`, given here without `<` and `>`.
    CodedUrl(String),
}

impl ComplianceClass {
    /// Class 1: the WebDAV methods and properties without locking.
    pub const ONE: Self = Self::Token(Cow::Borrowed("1"));
    /// Class 2: class 1 and locking.
    pub const TWO: Self = Self::Token(Cow::Borrowed("2"));
    /// Class 3: class 1 with the revisions of RFC 4918 over RFC 2518.
    pub const THREE: Self = Self::Token(Cow::Borrowed("3"));
    /// The binding extensions of RFC 5842.
    pub const BIND: Self = Self::Token(Cow::Borrowed("bind"));
}

impl fmt::Display for ComplianceClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(token) => f.write_str(token),
            Self::CodedUrl(uri) => write!(f, "<{uri}>"),
        }
    }
}

/// Parses a `DAV` field value (RFC 4918 §10.1): a comma-separated list
/// of compliance classes. Field lines that a message repeats are joined
/// with commas first (RFC 9110 §5.3). Empty list elements are skipped,
/// and an empty list is valid.
pub fn parse_dav(value: &[u8]) -> Result<Vec<ComplianceClass>, InvalidValue> {
    let mut classes = Vec::new();
    let mut rest = value;
    loop {
        rest = rest.trim_ascii_start();
        let Some(&first) = rest.first() else {
            return Ok(classes);
        };
        if first == b',' {
            rest = &rest[1..];
            continue;
        }
        // A `Coded-URL` may contain commas, so it ends at `>`.
        let end = match first {
            b'<' => rest.iter().position(|&b| b == b'>').ok_or(InvalidValue)? + 1,
            _ => rest.iter().position(|&b| b == b',').unwrap_or(rest.len()),
        };
        let item = rest[..end].trim_ascii_end();
        if first == b'<' {
            classes.push(ComplianceClass::CodedUrl(parse_coded_url(item)?));
        } else if crate::token::is_token(item) {
            let token = core::str::from_utf8(item).map_err(|_| InvalidValue)?;
            classes.push(ComplianceClass::Token(Cow::Owned(token.into())));
        } else {
            return Err(InvalidValue);
        }
        rest = rest[end..].trim_ascii_start();
        match rest.first() {
            None => return Ok(classes),
            Some(b',') => rest = &rest[1..],
            Some(_) => return Err(InvalidValue),
        }
    }
}

/// The `DAV` field value for `classes`. Fails if a token is not a token
/// or a `Coded-URL` is not an absolute URI.
pub fn dav_value(classes: &[ComplianceClass]) -> Result<String, InvalidValue> {
    let mut out = String::new();
    for (i, class) in classes.iter().enumerate() {
        let valid = match class {
            ComplianceClass::Token(token) => crate::token::is_token(token.as_bytes()),
            ComplianceClass::CodedUrl(uri) => is_absolute_uri(uri.as_bytes()),
        };
        if !valid {
            return Err(InvalidValue);
        }
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&alloc::format!("{class}"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn simple_refs() {
        for good in [
            &b"/"[..],
            b"/a/b%20c?x=1&y=/?",
            b"/~user/:@!$&'()*+,;=",
            b"http://www.example.com/resource2",
            b"http://[::1]:8080/a",
            b"http://h//a",
            b"/a/.../b",
            b"/a/.b/c./%2E%2Ex",
            b"urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2",
            b"DAV:no-lock",
        ] {
            assert!(SimpleRef::parse(good).is_ok(), "{good:?}");
        }
        for bad in [
            &b""[..],
            b"//evil.example/a",
            b"a/b",
            b"../a",
            b"/a#frag",
            b"/a b",
            b"/a%2",
            b"/a%zz",
            b"/[x]",
            b"1http://x/",
            b":x",
            b"http://x/<",
            b"/\xc3\xa9",
            b"http://x/[a]",
            b"urn:[x]",
            b"http://h/a?b[c]",
            b"/a/../b",
            b"/a/./b",
            b"/a/..",
            b"/.",
            b"/a/%2e%2E/b",
            b"/a/.%2e?x",
            b"http://h/a/../b",
        ] {
            assert_eq!(SimpleRef::parse(bad), Err(InvalidValue), "{bad:?}");
        }
        let path = SimpleRef::parse(b"/a?b").unwrap();
        assert!(!path.is_absolute());
        assert_eq!(path.to_uri().unwrap().path_and_query().as_str(), "/a?b");
        let url = SimpleRef::parse(b"http://h.example").unwrap();
        assert!(url.is_absolute());
        let uri = url.to_uri().unwrap();
        assert_eq!(uri.authority().unwrap().host(), "h.example");
        assert_eq!(uri.path_and_query().as_str(), "/");
        assert!(SimpleRef::parse(b"urn:x").unwrap().to_uri().is_err());
    }

    #[test]
    fn destination() {
        assert_eq!(
            parse_destination(b" http://www.example.com/b \t")
                .unwrap()
                .as_str(),
            "http://www.example.com/b"
        );
        assert!(parse_destination(b"b").is_err());
    }

    #[test]
    fn lock_token() {
        let token = "urn:uuid:a515cfa4-5da4-22e1-f5bf-00a0451e6bf7";
        let value = lock_token_value(token).unwrap();
        assert_eq!(value, alloc::format!("<{token}>"));
        assert_eq!(parse_lock_token(value.as_bytes()).unwrap(), token);
        assert_eq!(
            parse_lock_token(b" <opaquelocktoken:x> ").unwrap(),
            "opaquelocktoken:x"
        );
        for bad in [
            &b""[..],
            b"urn:x",
            b"<urn:x",
            b"< urn:x>",
            b"<urn:x >",
            b"</a>",
            b"<>",
            b"<urn:x><urn:y>",
        ] {
            assert_eq!(parse_lock_token(bad), Err(InvalidValue), "{bad:?}");
        }
        assert_eq!(lock_token_value("/a"), Err(InvalidValue));
        assert_eq!(lock_token_value("urn:x>"), Err(InvalidValue));
    }

    #[test]
    fn dav() {
        let classes = parse_dav(b"1, 2, , 3,<http://example.com/ext>,bind").unwrap();
        let comma = parse_dav(b"1, <http://example.com/a,b> ,2").unwrap();
        assert_eq!(
            comma,
            vec![
                ComplianceClass::ONE,
                ComplianceClass::CodedUrl("http://example.com/a,b".into()),
                ComplianceClass::TWO,
            ]
        );
        assert_eq!(parse_dav(dav_value(&comma).unwrap().as_bytes()), Ok(comma));
        assert_eq!(
            classes,
            vec![
                ComplianceClass::ONE,
                ComplianceClass::TWO,
                ComplianceClass::THREE,
                ComplianceClass::CodedUrl("http://example.com/ext".into()),
                ComplianceClass::BIND,
            ]
        );
        assert_eq!(
            dav_value(&classes).unwrap(),
            "1, 2, 3, <http://example.com/ext>, bind"
        );
        assert_eq!(parse_dav(b"").unwrap(), vec![]);
        for bad in [
            &b"1 2"[..],
            b"<x>",
            b"\"1\"",
            b"<urn:x",
            b"<urn:x> 1",
            b"<urn:x>>",
            b"< urn:x>",
        ] {
            assert_eq!(parse_dav(bad), Err(InvalidValue), "{bad:?}");
        }
        assert_eq!(
            dav_value(&[ComplianceClass::Token("a b".into())]),
            Err(InvalidValue)
        );
        assert_eq!(
            dav_value(&[ComplianceClass::CodedUrl("x".into())]),
            Err(InvalidValue)
        );
        assert_eq!(ComplianceClass::BIND.to_string(), "bind");
    }
}
