//! Entity tags (RFC 9110 §8.8.3).
//!
//! An [`EntityTag`] is the value of `ETag` and an element of `If-Match` and
//! `If-None-Match`: an opaque string between double quotes, marked weak
//! by a `W/` prefix. Its characters are any visible character but `"`,
//! and `obs-text`; a backslash is an ordinary character, not an escape, so
//! entity tags are not quoted strings and are parsed on their own.
//!
//! ```
//! use whitetext_core::etag::EntityTag;
//!
//! let strong = EntityTag::parse(br#""xyzzy""#).unwrap();
//! let weak = EntityTag::parse(br#"W/"xyzzy""#).unwrap();
//! assert!(strong.weak_eq(&weak));
//! assert!(!strong.strong_eq(&weak));
//! assert_eq!(weak.to_string(), r#"W/"xyzzy""#);
//! ```

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use crate::field::{self, InvalidField};
use crate::header::HeaderValue;

/// Whether `byte` is an `etagc` (RFC 9110 §8.8.3).
const fn is_etagc(byte: u8) -> bool {
    matches!(byte, 0x21 | 0x23..=0x7e) || field::is_obs_text(byte)
}

/// An entity tag (RFC 9110 §8.8.3).
///
/// `Eq` compares the weakness and the opaque tag; the comparison functions
/// of §8.8.3.2 are [`strong_eq`](Self::strong_eq) and
/// [`weak_eq`](Self::weak_eq).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct EntityTag {
    weak: bool,
    tag: Box<[u8]>,
}

impl EntityTag {
    /// A strong entity tag with the opaque tag `tag` (without quotes), if
    /// every byte of it is an `etagc`.
    pub fn strong(tag: impl Into<Vec<u8>>) -> Result<Self, InvalidField> {
        Self::new(false, tag.into())
    }

    /// A weak entity tag with the opaque tag `tag` (without quotes), if
    /// every byte of it is an `etagc`.
    pub fn weak(tag: impl Into<Vec<u8>>) -> Result<Self, InvalidField> {
        Self::new(true, tag.into())
    }

    fn new(weak: bool, tag: Vec<u8>) -> Result<Self, InvalidField> {
        if !tag.iter().all(|&b| is_etagc(b)) {
            return Err(InvalidField);
        }
        Ok(Self {
            weak,
            tag: tag.into_boxed_slice(),
        })
    }

    /// Parses an entity tag, with optional whitespace around it.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidField> {
        let bytes = field::trim_ows(bytes);
        match Self::parse_prefix(bytes) {
            Some((tag, len)) if len == bytes.len() => Ok(tag),
            _ => Err(InvalidField),
        }
    }

    /// Parses an entity tag at the start of `bytes`, returning it and the
    /// number of bytes it took, for fields that hold entity tags among
    /// other syntax.
    pub fn parse_prefix(bytes: &[u8]) -> Option<(Self, usize)> {
        let (weak, rest) = match bytes {
            [b'W', b'/', rest @ ..] => (true, rest),
            rest => (false, rest),
        };
        let rest = rest.strip_prefix(b"\"")?;
        let len = rest.iter().position(|&b| !is_etagc(b))?;
        if rest[len] != b'"' {
            return None;
        }
        let tag = Self {
            weak,
            tag: rest[..len].into(),
        };
        Some((tag, usize::from(weak) * 2 + len + 2))
    }

    /// Parses a comma-separated list of entity tags (RFC 9110 §5.6.1), as
    /// in `If-Match` and `If-None-Match`, skipping empty elements. The `*`
    /// those fields may hold instead of a list is not an entity tag and is
    /// refused; conditional requests check for it first.
    pub fn parse_list(bytes: &[u8]) -> Result<Vec<Self>, InvalidField> {
        let mut tags = Vec::new();
        let mut rest = bytes;
        loop {
            // Optional whitespace and empty elements before the next tag.
            let skip = rest
                .iter()
                .take_while(|&&b| b == b',' || field::is_ows(b))
                .count();
            rest = &rest[skip..];
            if rest.is_empty() {
                return Ok(tags);
            }
            let (tag, len) = Self::parse_prefix(rest).ok_or(InvalidField)?;
            tags.push(tag);
            rest = &rest[len..];
            let ows = rest.iter().take_while(|&&b| field::is_ows(b)).count();
            match rest.get(ows) {
                None => return Ok(tags),
                Some(b',') => rest = &rest[ows..],
                Some(_) => return Err(InvalidField),
            }
        }
    }

    /// Whether the tag is weak.
    pub fn is_weak(&self) -> bool {
        self.weak
    }

    /// The opaque tag, without quotes.
    pub fn tag(&self) -> &[u8] {
        &self.tag
    }

    /// The strong comparison (§8.8.3.2): both tags are strong and their
    /// opaque tags are equal. Used by `If-Match`, `If-Range` and caches.
    pub fn strong_eq(&self, other: &Self) -> bool {
        !self.weak && !other.weak && self.tag == other.tag
    }

    /// The weak comparison (§8.8.3.2): the opaque tags are equal, whether
    /// or not either is weak. Used by `If-None-Match`.
    pub fn weak_eq(&self, other: &Self) -> bool {
        self.tag == other.tag
    }

    /// The entity tag as a field value.
    pub fn to_header_value(&self) -> HeaderValue {
        // `etagc` excludes NUL, CR and LF.
        HeaderValue::from_vec(self.to_bytes()).unwrap_or_else(|_| HeaderValue::from_static(""))
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.tag.len() + 4);
        if self.weak {
            out.extend_from_slice(b"W/");
        }
        out.push(b'"');
        out.extend_from_slice(&self.tag);
        out.push(b'"');
        out
    }
}

impl fmt::Display for EntityTag {
    /// Formats the entity tag as sent, with `obs-text` written as `\xNN`
    /// and a backslash as `\\`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::token::write_escaped(f, &self.to_bytes(), true)
    }
}

impl fmt::Debug for EntityTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EntityTag({self})")
    }
}

impl TryFrom<&HeaderValue> for EntityTag {
    type Error = InvalidField;

    fn try_from(value: &HeaderValue) -> Result<Self, InvalidField> {
        Self::parse(value.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn parses() {
        let tag = EntityTag::parse(br#""xyzzy""#).unwrap();
        assert!(!tag.is_weak());
        assert_eq!(tag.tag(), b"xyzzy");
        assert_eq!(
            EntityTag::parse(br#" W/"" "#).unwrap(),
            EntityTag::weak("").unwrap()
        );
        // A backslash is a character, not an escape.
        let tag = EntityTag::parse(br#""a\""#).unwrap();
        assert_eq!(tag.tag(), br"a\");
        assert_eq!(tag.to_string(), r#""a\\""#);
        assert_ne!(
            EntityTag::strong(*br"\xe9").unwrap().to_string(),
            EntityTag::strong(*b"\xe9").unwrap().to_string()
        );
        let tag = EntityTag::parse(b"\"\xe9,\"").unwrap();
        assert_eq!(tag.tag(), b"\xe9,");
        assert_eq!(tag.to_string(), r#""\xe9,""#);
        for bad in [
            &b""[..],
            b"xyzzy",
            b"\"xyzzy",
            b"w/\"x\"",
            b"W/x",
            b"W/ \"x\"",
            b"\"a b\"",
            b"\"a\"b\"",
            b"\"a\"\"b\"",
            b"\"\x7f\"",
        ] {
            assert_eq!(EntityTag::parse(bad), Err(InvalidField), "{bad:?}");
        }
    }

    #[test]
    fn comparisons() {
        // The table of RFC 9110 §8.8.3.2.
        let w1 = EntityTag::weak("1").unwrap();
        let w2 = EntityTag::weak("2").unwrap();
        let s1 = EntityTag::strong("1").unwrap();
        let cases = [
            (&w1, &w1, false, true),
            (&w1, &w2, false, false),
            (&w1, &s1, false, true),
            (&s1, &s1, true, true),
        ];
        for (a, b, strong, weak) in cases {
            assert_eq!(a.strong_eq(b), strong, "{a:?} {b:?}");
            assert_eq!(a.weak_eq(b), weak, "{a:?} {b:?}");
        }
    }

    #[test]
    fn lists() {
        let tags = EntityTag::parse_list(br#""xyzzy", "r2d2xxxx", "c3piozzzz""#).unwrap();
        assert_eq!(tags.len(), 3);
        assert_eq!(tags[2].tag(), b"c3piozzzz");
        let tags = EntityTag::parse_list(br#" ,W/"a,b" ,, "c" , "#).unwrap();
        assert_eq!(
            tags,
            vec![
                EntityTag::weak("a,b").unwrap(),
                EntityTag::strong("c").unwrap()
            ]
        );
        assert_eq!(EntityTag::parse_list(b""), Ok(vec![]));
        assert_eq!(EntityTag::parse_list(b" , "), Ok(vec![]));
        for bad in [&br#""a" "b""#[..], b"*", br#""a", b"#, br#""a"x"#] {
            assert_eq!(EntityTag::parse_list(bad), Err(InvalidField), "{bad:?}");
        }
    }

    #[test]
    fn builds_and_formats() {
        let tag = EntityTag::weak("v1").unwrap();
        assert_eq!(tag.to_header_value().as_bytes(), br#"W/"v1""#);
        assert_eq!(alloc::format!("{tag:?}"), r#"EntityTag(W/"v1")"#);
        assert_eq!(EntityTag::strong("a\"b"), Err(InvalidField));
        assert_eq!(EntityTag::strong("a b"), Err(InvalidField));
        assert_eq!(
            EntityTag::parse_prefix(br#"W/"x"]"#).map(|(_, n)| n),
            Some(5)
        );
    }
}
