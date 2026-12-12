//! Media ranges of `Accept-Query` (RFC 10008 §3), matched against the
//! shared [`MediaType`].

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::media_type::MediaType;
use crate::sf::Key;
use crate::token::is_token;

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
    pub fn new(type_: &str, subtype: &str) -> Result<Self, InvalidMediaRange> {
        let type_ok = type_ == "*" || is_token(type_.as_bytes());
        let subtype_ok = subtype == "*" || is_token(subtype.as_bytes());
        if !type_ok || !subtype_ok || (type_ == "*" && subtype != "*") {
            return Err(InvalidMediaRange);
        }
        Ok(Self {
            type_: type_.to_ascii_lowercase(),
            subtype: subtype.to_ascii_lowercase(),
            params: Vec::new(),
        })
    }

    /// Parses `type/subtype` (no parameters), as an `Accept-Query` member
    /// holds it.
    pub fn parse(essence: &str) -> Result<Self, InvalidMediaRange> {
        let (type_, subtype) = essence.split_once('/').ok_or(InvalidMediaRange)?;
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
    ) -> Result<Self, InvalidMediaRange> {
        let name = name.to_ascii_lowercase();
        if Key::new(name.as_str()).is_err() || self.params.iter().any(|(n, _)| *n == name) {
            return Err(InvalidMediaRange);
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
        (self.type_ == "*" || self.type_ == media_type.type_())
            && (self.subtype == "*" || self.subtype == media_type.subtype())
            && self.params.iter().all(|(name, value)| {
                media_type.param(name).is_some_and(|v| {
                    if name == "charset" {
                        v.as_bytes().eq_ignore_ascii_case(value.as_bytes())
                    } else {
                        v.as_bytes() == value.as_bytes()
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

/// A media range is malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidMediaRange;

impl fmt::Display for InvalidMediaRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid media range")
    }
}

impl core::error::Error for InvalidMediaRange {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn media_ranges() {
        assert!(MediaRange::parse("*/*").is_ok());
        assert!(MediaRange::parse("text/*").is_ok());
        for bad in ["*/plain", "text", "text/", "te xt/plain", "a/b/c", ""] {
            assert_eq!(MediaRange::parse(bad), Err(InvalidMediaRange), "{bad:?}");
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
        // Parameter names match without regard to case, values exactly.
        let quoted = MediaType::parse(b"application/sql; Version=\"2\"").unwrap();
        assert!(sql_v2.matches(&quoted));
        let other = MediaType::parse(b"application/sql; version=2b").unwrap();
        assert!(!sql_v2.matches(&other));
    }
}
