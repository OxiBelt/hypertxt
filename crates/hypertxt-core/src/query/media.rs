//! Media types and media ranges, as far as the QUERY method needs them
//! (RFC 9110 §8.3.1, §12.5.1).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::sf::Key;
use crate::token::{is_tchar, is_token};

/// A media type (RFC 9110 §8.3.1), such as the value of `Content-Type`:
/// `type/subtype` with parameters.
///
/// The type, the subtype and the parameter names are case-insensitive and
/// stored in lowercase; parameter values keep their case, without the
/// quotes of a quoted string.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MediaType {
    type_: String,
    subtype: String,
    params: Vec<(String, String)>,
}

impl MediaType {
    /// Parses a media type: `type "/" subtype *( OWS ";" OWS [ parameter ] )`
    /// (RFC 9110 §8.3.1, §5.6.6), with optional whitespace around it.
    ///
    /// A `*` type or subtype is a media range, not a media type, and is
    /// refused. Quoted strings must be visible ASCII, spaces and tabs: the
    /// obsolete text that RFC 9110 still allows in them is refused.
    pub fn parse(input: &[u8]) -> Result<Self, InvalidMediaType> {
        let input = trim(input);
        let end = input.iter().position(|&b| b == b';').unwrap_or(input.len());
        let (essence, mut rest) = input.split_at(end);
        let (type_, subtype) = split_essence(essence)?;
        let mut params = Vec::new();
        while let Some((&b';', after)) = rest.split_first() {
            let after = trim_start(after);
            if after.is_empty() || after[0] == b';' {
                rest = after;
                continue;
            }
            let name_len = after.iter().take_while(|&&b| is_tchar(b)).count();
            let (name, after) = after.split_at(name_len);
            let Some((&b'=', after)) = after.split_first() else {
                return Err(InvalidMediaType);
            };
            if name.is_empty() {
                return Err(InvalidMediaType);
            }
            let (value, after) = parameter_value(after)?;
            params.push((lowercase(name), value));
            rest = trim_start(after);
        }
        if !rest.is_empty() {
            return Err(InvalidMediaType);
        }
        Ok(Self {
            type_: lowercase(type_),
            subtype: lowercase(subtype),
            params,
        })
    }

    /// The type, in lowercase.
    pub fn type_(&self) -> &str {
        &self.type_
    }

    /// The subtype, in lowercase.
    pub fn subtype(&self) -> &str {
        &self.subtype
    }

    /// The value of the first parameter called `name` (case-insensitive).
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The parameters, names in lowercase, in order.
    pub fn params(&self) -> impl ExactSizeIterator<Item = (&str, &str)> {
        self.params.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }
}

/// A media range of `Accept-Query` (RFC 10008 §3): `*/*`, `type/*` or
/// `type/subtype`, with parameters that a media type must also have.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MediaRange {
    type_: String,
    subtype: String,
    params: Vec<(String, String)>,
}

impl MediaRange {
    /// The range `type/subtype` without parameters, where `type` and
    /// `subtype` are tokens or `*`; `*/subtype` is not a range (RFC 10008
    /// §3). Both are stored in lowercase.
    pub fn new(type_: &str, subtype: &str) -> Result<Self, InvalidMediaType> {
        let type_ok = type_ == "*" || is_token(type_.as_bytes());
        let subtype_ok = subtype == "*" || is_token(subtype.as_bytes());
        if !type_ok || !subtype_ok || (type_ == "*" && subtype != "*") {
            return Err(InvalidMediaType);
        }
        Ok(Self {
            type_: type_.to_ascii_lowercase(),
            subtype: subtype.to_ascii_lowercase(),
            params: Vec::new(),
        })
    }

    /// Parses `type/subtype` (no parameters), as an `Accept-Query` member
    /// holds it.
    pub fn parse(essence: &str) -> Result<Self, InvalidMediaType> {
        let (type_, subtype) = essence.split_once('/').ok_or(InvalidMediaType)?;
        Self::new(type_, subtype)
    }

    /// Adds a parameter, whose name is stored in lowercase. The name must
    /// be a Structured Field Key once lowercased (a letter or `*`, then
    /// letters, digits, `_`, `-`, `.` or `*`), so that `Accept-Query` can
    /// carry it, and must not be given twice.
    pub fn with_param(
        mut self,
        name: &str,
        value: impl Into<String>,
    ) -> Result<Self, InvalidMediaType> {
        let name = name.to_ascii_lowercase();
        if Key::new(name.as_str()).is_err() || self.params.iter().any(|(n, _)| *n == name) {
            return Err(InvalidMediaType);
        }
        self.params.push((name, value.into()));
        Ok(self)
    }

    /// The type, in lowercase, or `*`.
    pub fn type_(&self) -> &str {
        &self.type_
    }

    /// The subtype, in lowercase, or `*`.
    pub fn subtype(&self) -> &str {
        &self.subtype
    }

    /// The parameters, names in lowercase, in order.
    pub fn params(&self) -> impl ExactSizeIterator<Item = (&str, &str)> {
        self.params.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    /// Whether `media_type` is in the range: the type and subtype match or
    /// are `*`, and every parameter of the range is a parameter of
    /// `media_type` with the same value. Parameter values are compared
    /// exactly, except `charset`, which is case-insensitive (RFC 9110
    /// §8.3.2).
    pub fn matches(&self, media_type: &MediaType) -> bool {
        (self.type_ == "*" || self.type_ == media_type.type_)
            && (self.subtype == "*" || self.subtype == media_type.subtype)
            && self.params.iter().all(|(name, value)| {
                media_type.param(name).is_some_and(|v| {
                    if name == "charset" {
                        v.eq_ignore_ascii_case(value)
                    } else {
                        v == value
                    }
                })
            })
    }
}

impl fmt::Display for MediaRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.type_, self.subtype)
    }
}

/// A media type or media range is malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidMediaType;

impl fmt::Display for InvalidMediaType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid media type")
    }
}

impl core::error::Error for InvalidMediaType {}

fn split_essence(essence: &[u8]) -> Result<(&[u8], &[u8]), InvalidMediaType> {
    let essence = trim(essence);
    let slash = essence
        .iter()
        .position(|&b| b == b'/')
        .ok_or(InvalidMediaType)?;
    let (type_, subtype) = (&essence[..slash], &essence[slash + 1..]);
    if !is_token(type_) || !is_token(subtype) || type_ == b"*" || subtype == b"*" {
        return Err(InvalidMediaType);
    }
    Ok((type_, subtype))
}

/// A token or a quoted string (RFC 9110 §5.6.4), and the bytes after it.
fn parameter_value(input: &[u8]) -> Result<(String, &[u8]), InvalidMediaType> {
    let Some((&b'"', mut rest)) = input.split_first() else {
        let len = input.iter().take_while(|&&b| is_tchar(b)).count();
        if len == 0 {
            return Err(InvalidMediaType);
        }
        return Ok((lossless(&input[..len]), &input[len..]));
    };
    let mut value = Vec::new();
    loop {
        match rest.split_first() {
            Some((&b'"', after)) => return Ok((lossless(&value), after)),
            Some((&b'\\', after)) => match after.split_first() {
                Some((&b, after)) if is_quoted_char(b) => {
                    value.push(b);
                    rest = after;
                }
                _ => return Err(InvalidMediaType),
            },
            Some((&b, after)) if is_quoted_char(b) && b != b'"' && b != b'\\' => {
                value.push(b);
                rest = after;
            }
            _ => return Err(InvalidMediaType),
        }
    }
}

/// `qdtext` and `quoted-pair` characters (RFC 9110 §5.6.4): HTAB, SP and
/// visible ASCII. Obsolete text (bytes above 0x7F) is refused.
const fn is_quoted_char(b: u8) -> bool {
    b == b'\t' || (b >= b' ' && b < 0x7f)
}

/// ASCII bytes as text.
fn lossless(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

fn lowercase(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| char::from(b.to_ascii_lowercase()))
        .collect()
}

fn trim_start(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(bytes.len());
    &bytes[start..]
}

fn trim(bytes: &[u8]) -> &[u8] {
    let bytes = trim_start(bytes);
    let end = bytes
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(0, |i| i + 1);
    &bytes[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn media_types() {
        let t = MediaType::parse(b" Application/SQL ; charset=\"UTF-8\";q=1 ").unwrap();
        assert_eq!((t.type_(), t.subtype()), ("application", "sql"));
        assert_eq!(t.param("CHARSET"), Some("UTF-8"));
        assert_eq!(
            t.params().collect::<Vec<_>>(),
            [("charset", "UTF-8"), ("q", "1")]
        );
        let t = MediaType::parse(b"text/plain;;  ; a=\"x\\\"y\"").unwrap();
        assert_eq!(t.param("a"), Some("x\"y"));
        for bad in [
            &b""[..],
            b"text",
            b"text/",
            b"/plain",
            b"te xt/plain",
            b"text/plain; a",
            b"text/plain; a=",
            b"text/plain; =b",
            b"text/plain; a=\"b",
            b"text/plain; a=b c",
            b"text/plain; a=\"\xc3\xa9\"",
            b"text/plain/x",
            b"*/*",
            b"text/*",
        ] {
            assert_eq!(MediaType::parse(bad), Err(InvalidMediaType), "{bad:?}");
        }
    }

    #[test]
    fn media_ranges() {
        assert!(MediaRange::parse("*/*").is_ok());
        assert!(MediaRange::parse("text/*").is_ok());
        for bad in ["*/plain", "text", "text/", "te xt/plain", "a/b/c", ""] {
            assert_eq!(MediaRange::parse(bad), Err(InvalidMediaType), "{bad:?}");
        }
        let range = MediaRange::parse("a/b").unwrap();
        for bad in ["x y", "x+y", "1x", "_x", ""] {
            assert!(range.clone().with_param(bad, "1").is_err(), "{bad:?}");
        }
        let range = range.with_param("Charset", "a").unwrap();
        assert!(range.clone().with_param("charset", "b").is_err());
        assert_eq!(range.params().collect::<Vec<_>>(), [("charset", "a")]);
    }

    #[test]
    fn matching() {
        let sql = MediaType::parse(b"application/sql; charset=utf-8").unwrap();
        let json = MediaType::parse(b"application/json").unwrap();
        let any = MediaRange::parse("*/*").unwrap();
        let app = MediaRange::parse("application/*").unwrap();
        let sql_utf8 = MediaRange::parse("Application/SQL")
            .unwrap()
            .with_param("charset", "UTF-8")
            .unwrap();
        let sql_v2 = MediaRange::parse("application/sql")
            .unwrap()
            .with_param("version", "2")
            .unwrap();
        assert!(any.matches(&sql) && app.matches(&json));
        assert!(sql_utf8.matches(&sql));
        assert!(!sql_utf8.matches(&json));
        assert!(!sql_v2.matches(&sql));
        assert!(!MediaRange::parse("text/*").unwrap().matches(&sql));
        assert_eq!(sql_utf8.to_string(), "application/sql");
    }
}
