//! Text matches (RFC 6352 §10.5.4) and their collations (§8.3, RFC
//! 4790).

use alloc::string::String;
use core::fmt;

use super::name;
use super::xml::{attribute, yes_no};
use crate::webdav::xml::{Element, Name};

/// A collation of text matches (RFC 4790, RFC 6352 §8.3), named by its
/// identifier.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum Collation {
    /// `i;unicode-casemap` (RFC 5051): characters compared without regard
    /// to case. The default of CardDAV, which servers must support.
    ///
    /// This module folds each character to the lower case of its upper
    /// case, full mappings included (`ß` matches `SS`, the Kelvin sign
    /// matches `k`), without the canonical and compatibility
    /// decomposition (NFKD) of RFC 5051: precomposed and decomposed forms
    /// of one character (`é` and `e` with a combining acute accent) do
    /// not match, and neither do compatibility forms (`ﬁ` and `fi`).
    #[default]
    UnicodeCasemap,
    /// `i;ascii-casemap` (RFC 4790 §9.2): ASCII letters compared without
    /// regard to case, other octets exactly. Servers must support it.
    AsciiCasemap,
    /// `i;octet` (RFC 4790 §9.3): octets compared exactly.
    Octet,
    /// Another identifier, as written; one that a server does not support
    /// is refused with the
    /// [`SUPPORTED_COLLATION`](super::condition::SUPPORTED_COLLATION)
    /// precondition. Wildcards (RFC 4790 §3.2) must not be used in CardDAV
    /// (RFC 6352 §8.3), so an identifier with `*` names no collation.
    Other(String),
}

impl Collation {
    /// The collation an identifier names. `default` names the default
    /// collation, `i;unicode-casemap` (RFC 6352 §8.3, RFC 4790 §3.1).
    /// Identifiers are compared exactly.
    pub fn from_id(id: &str) -> Self {
        match id {
            "i;unicode-casemap" | "default" => Self::UnicodeCasemap,
            "i;ascii-casemap" => Self::AsciiCasemap,
            "i;octet" => Self::Octet,
            _ => Self::Other(String::from(id)),
        }
    }

    /// The identifier.
    pub fn as_str(&self) -> &str {
        match self {
            Self::UnicodeCasemap => "i;unicode-casemap",
            Self::AsciiCasemap => "i;ascii-casemap",
            Self::Octet => "i;octet",
            Self::Other(id) => id,
        }
    }

    /// `text` in the form this collation compares, `None` for an
    /// [`Other`](Self::Other) collation, which this module cannot apply.
    fn fold(&self, text: &str) -> Option<String> {
        match self {
            Self::Octet => Some(String::from(text)),
            Self::AsciiCasemap => Some(text.to_ascii_lowercase()),
            Self::UnicodeCasemap => Some(
                text.chars()
                    .flat_map(char::to_uppercase)
                    .flat_map(char::to_lowercase)
                    .collect(),
            ),
            Self::Other(_) => None,
        }
    }
}

impl fmt::Display for Collation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The `match-type` of a `CARDDAV:text-match` (RFC 6352 §10.5.4), the
/// equality and substring operations of RFC 4790 §4.2.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MatchType {
    /// `equals`: the whole value.
    Equals,
    /// `contains`, the default: anywhere in the value.
    #[default]
    Contains,
    /// `starts-with`: at the start of the value.
    StartsWith,
    /// `ends-with`: at the end of the value.
    EndsWith,
}

impl MatchType {
    /// The type an attribute value names, `None` for another one.
    pub fn from_value(value: &str) -> Option<Self> {
        match value {
            "equals" => Some(Self::Equals),
            "contains" => Some(Self::Contains),
            "starts-with" => Some(Self::StartsWith),
            "ends-with" => Some(Self::EndsWith),
            _ => None,
        }
    }

    /// The attribute value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Equals => "equals",
            Self::Contains => "contains",
            Self::StartsWith => "starts-with",
            Self::EndsWith => "ends-with",
        }
    }
}

/// A `CARDDAV:text-match` (RFC 6352 §10.5.4): a match of a property or
/// parameter value.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TextMatch {
    /// The text to find, as written (whitespace included).
    pub text: String,
    /// The `collation` attribute; `i;unicode-casemap` by default.
    pub collation: Collation,
    /// The `negate-condition` attribute: whether the test matches when
    /// the text is not found.
    pub negate: bool,
    /// The `match-type` attribute; `contains` by default.
    pub match_type: MatchType,
}

impl TextMatch {
    /// A `contains` match of `text` with the default collation, not
    /// negated.
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            collation: Collation::UnicodeCasemap,
            negate: false,
            match_type: MatchType::Contains,
        }
    }

    /// Sets the match type.
    pub fn with_match_type(mut self, match_type: MatchType) -> Self {
        self.match_type = match_type;
        self
    }

    /// Reads a `CARDDAV:text-match` element. The error names the
    /// attribute that is wrong.
    pub(crate) fn read(element: &Element) -> Result<Self, &'static str> {
        let match_type = match attribute(element, "match-type") {
            None => MatchType::Contains,
            Some(value) => MatchType::from_value(value).ok_or("match-type")?,
        };
        Ok(Self {
            text: element.text(),
            collation: attribute(element, "collation")
                .map_or_else(Collation::default, Collation::from_id),
            negate: yes_no(element, "negate-condition", false)?,
            match_type,
        })
    }

    /// The `CARDDAV:text-match` element. The default collation, a
    /// condition that is not negated and the default match type are left
    /// out.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(name("text-match"));
        if self.collation != Collation::UnicodeCasemap {
            element = element.with_attribute(Name::local("collation"), self.collation.as_str());
        }
        if self.negate {
            element = element.with_attribute(Name::local("negate-condition"), "yes");
        }
        if self.match_type != MatchType::Contains {
            element = element.with_attribute(Name::local("match-type"), self.match_type.as_str());
        }
        if !self.text.is_empty() {
            element = element.with_text(self.text.as_str());
        }
        element
    }

    /// Whether the text is found in `value` as the match type and the
    /// collation say, before negation. `None` for an
    /// [`Other`](Collation::Other) collation.
    pub(crate) fn found(&self, value: &str) -> Option<bool> {
        let value = self.collation.fold(value)?;
        let text = self.collation.fold(&self.text)?;
        // The `str` searches are linear in the lengths.
        Some(match self.match_type {
            MatchType::Equals => value == text,
            MatchType::Contains => value.contains(text.as_str()),
            MatchType::StartsWith => value.starts_with(text.as_str()),
            MatchType::EndsWith => value.ends_with(text.as_str()),
        })
    }

    /// Whether `value` matches: the text is found, or with
    /// `negate-condition`, it is not. A match with an
    /// [`Other`](Collation::Other) collation, which this module cannot
    /// apply, never matches, negated or not: a server refuses the query
    /// first ([`Filter::unsupported_collation`]).
    ///
    /// [`Filter::unsupported_collation`]: super::Filter::unsupported_collation
    pub fn matches(&self, value: &str) -> bool {
        self.found(value).is_some_and(|found| found != self.negate)
    }
}
