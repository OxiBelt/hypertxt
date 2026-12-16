//! HTTP Client Hints (RFC 8942): the `Accept-CH` response field, with which
//! a server asks for request fields that describe the client.
//!
//! ```
//! use whitetext_core::HeaderName;
//! use whitetext_core::client_hints::AcceptCh;
//!
//! let accept = AcceptCh::parse_lines([&b"Sec-CH-Example, Sec-CH-Example-2"[..]])?;
//! assert!(accept.contains("sec-ch-example-2"));
//!
//! let mine = AcceptCh::new([HeaderName::from_static("sec-ch-ua-platform")])?;
//! assert_eq!(mine.to_header_value().unwrap(), "sec-ch-ua-platform");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! A server that uses a hint to choose a cacheable response must list it
//! in `Vary` (§2.2, §3.2), and must ignore hints it does not support.
//! A user agent honours `Accept-CH` only from a response received over a
//! secure transport (§3.1), binds the opt-in to the response's origin and
//! replaces any earlier opt-in of that origin with it; this module only
//! parses and builds the field.
//!
//! RFC 8942 refers to RFC 8941; the field is parsed with RFC 9651, which
//! obsoletes it, so a parameter with a Date or Display String is accepted
//! (RFC 9651 §2.4). Parameters carry no meaning here and are ignored.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::fmt;

use crate::header::{HeaderName, HeaderValue};
use crate::sf::{self, BareItem, Item, List, Token};

/// An `Accept-CH` field value (RFC 8942 §3.1): the request fields a server
/// asks for, in order and without duplicates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AcceptCh(Vec<HeaderName>);

impl AcceptCh {
    /// Asks for `hints`. Each name must also be a Structured Field Token
    /// (RFC 9651 §3.3.4), that is start with a letter or `*`; every
    /// Client Hint name starts with a letter.
    pub fn new(hints: impl IntoIterator<Item = HeaderName>) -> Result<Self, InvalidHint> {
        let mut out = Builder::default();
        for hint in hints {
            if !is_token_start(hint.as_str()) {
                return Err(InvalidHint);
            }
            out.push(hint);
        }
        Ok(Self(out.hints))
    }

    /// Parses an `Accept-CH` field from its field lines. Its value must be
    /// a Structured Field List of Tokens (§3.1); any other value is an
    /// error, after which the field is ignored (RFC 9651 §2.2). A Token
    /// that is not a field name, such as `a/b`, cannot name a hint and is
    /// skipped. Parameters are ignored. An absent field parses as no
    /// hints.
    pub fn parse_lines<I>(lines: I) -> Result<Self, ParseError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let list = List::parse_lines(lines).map_err(ParseError::Syntax)?;
        let mut out = Builder::default();
        for entry in &list {
            let token = entry
                .as_item()
                .and_then(|item| item.bare_item.as_token())
                .ok_or(ParseError::Constraint("member is not a token"))?;
            if let Ok(name) = HeaderName::from_bytes(token.as_str().as_bytes()) {
                out.push(name);
            }
        }
        Ok(Self(out.hints))
    }

    /// The hints, in lowercase, in order.
    pub fn hints(&self) -> &[HeaderName] {
        &self.0
    }

    /// Whether `name` is asked for, compared case-insensitively.
    pub fn contains(&self, name: &str) -> bool {
        self.0.iter().any(|h| h.as_str().eq_ignore_ascii_case(name))
    }

    /// Whether no hint is asked for.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The field value, or `None` without hints, since the field is then
    /// omitted (RFC 9651 §4.1).
    pub fn to_header_value(&self) -> Option<HeaderValue> {
        // Every hint starts with a letter or `*` and the rest of a field
        // name is `tchar`, so each one is a Token.
        let mut list = List::new();
        for hint in &self.0 {
            let token = Token::new(hint.as_str());
            debug_assert!(token.is_ok(), "hint {hint:?} is not a token");
            if let Ok(token) = token {
                list.0.push(Item::new(BareItem::Token(token)).into());
            }
        }
        list.to_header_value().ok()
    }
}

fn is_token_start(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '*')
}

/// Collects hints in order, dropping duplicates in O(log n) each.
#[derive(Default)]
struct Builder {
    hints: Vec<HeaderName>,
    seen: BTreeSet<HeaderName>,
}

impl Builder {
    fn push(&mut self, hint: HeaderName) {
        if self.seen.insert(hint.clone()) {
            self.hints.push(hint);
        }
    }
}

/// A field name that cannot be sent in `Accept-CH`: it does not start with
/// a letter or `*`, so it is not a Structured Field Token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidHint;

impl fmt::Display for InvalidHint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("client hint name is not a structured field token")
    }
}

impl core::error::Error for InvalidHint {}

/// An `Accept-CH` field to ignore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The value is not a Structured Field List (RFC 9651 §4.2).
    Syntax(sf::ParseError),
    /// A member is not a Token naming a field (RFC 8942 §3.1).
    Constraint(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(e) => e.fmt(f),
            Self::Constraint(reason) => write!(f, "invalid accept-ch: {reason}"),
        }
    }
}

impl core::error::Error for ParseError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tokens_and_refuses_other_members() {
        let a = AcceptCh::parse_lines(["Sec-CH-Example, Sec-CH-Example-2;x=1", "sec-ch-example"])
            .unwrap();
        assert_eq!(a.hints().len(), 2);
        assert!(a.contains("SEC-CH-EXAMPLE"));
        assert!(
            AcceptCh::parse_lines(Vec::<&str>::new())
                .unwrap()
                .is_empty()
        );
        for bad in ["\"Sec-CH-UA\"", "(a b)", "?1", "a,", "1a"] {
            assert!(AcceptCh::parse_lines([bad]).is_err(), "{bad}");
        }
        let skipped = AcceptCh::parse_lines(["Sec-CH-UA, foo/bar, a:b"]).unwrap();
        assert_eq!(skipped.hints(), [HeaderName::from_static("sec-ch-ua")]);
    }

    #[test]
    fn builds() {
        let a = AcceptCh::new([
            HeaderName::from_static("sec-ch-ua"),
            HeaderName::from_static("dpr"),
            HeaderName::from_static("sec-ch-ua"),
        ])
        .unwrap();
        let v = a.to_header_value().unwrap();
        assert_eq!(v, "sec-ch-ua, dpr");
        assert_eq!(AcceptCh::parse_lines([v.as_bytes()]).unwrap(), a);
        assert_eq!(AcceptCh::default().to_header_value(), None);
        assert!(AcceptCh::new([HeaderName::from_static("1x")]).is_err());
        let star = AcceptCh::parse_lines(["*foo"]).unwrap();
        assert_eq!(AcceptCh::new(star.hints().iter().cloned()).unwrap(), star);
        assert_eq!(star.to_header_value().unwrap(), "*foo");
    }

    #[test]
    fn long_fields_parse_in_linear_time() {
        let names: Vec<alloc::string::String> =
            (0..20_000).map(|i| alloc::format!("h{i}")).collect();
        let field = names.join(",");
        let a = AcceptCh::parse_lines([field.as_bytes(), field.as_bytes()]).unwrap();
        assert_eq!(a.hints().len(), 20_000);
    }
}
