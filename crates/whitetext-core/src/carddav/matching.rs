//! Text matches (RFC 6352 §10.5.4) and their collations (§8.3, RFC
//! 4790).

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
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
    /// matches `k`), and the capital sharp s `ẞ` (U+1E9E), whose lower
    /// case is `ß`, to `ss` like `ß`, so that `ẞ`, `ß` and `SS` all match
    /// and folding a folded text changes nothing. It does without the
    /// canonical and compatibility decomposition (NFKD) of RFC 5051:
    /// precomposed and decomposed forms of one character (`é` and `e`
    /// with a combining acute accent) do not match, and neither do
    /// compatibility forms (`ﬁ` and `fi`).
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
    /// The text to find, as written (whitespace included). A parsed
    /// filter holds at most [`Filter::MAX_TEXT_LEN`] bytes.
    ///
    /// [`Filter::MAX_TEXT_LEN`]: super::Filter::MAX_TEXT_LEN
    pub text: String,
    /// The `collation` attribute; `i;unicode-casemap` by default.
    pub collation: Collation,
    /// The `negate-condition` attribute: whether the test matches when
    /// the text is not found. A negated match is true exactly when the
    /// same match, not negated, is false for the value it tests (RFC 6352
    /// §10.5.4): the value of one property, or one parameter of one
    /// property as a whole ([`ParamCondition::Defined`]).
    ///
    /// [`ParamCondition::Defined`]: super::ParamCondition::Defined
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
    /// attribute that is wrong, or is `limit` for a text longer than
    /// [`Filter::MAX_TEXT_LEN`](super::Filter::MAX_TEXT_LEN).
    pub(crate) fn read(element: &Element) -> Result<Self, &'static str> {
        let text = element.text();
        if text.len() > super::Filter::MAX_TEXT_LEN {
            return Err("limit");
        }
        let match_type = match attribute(element, "match-type") {
            None => MatchType::Contains,
            Some(value) => MatchType::from_value(value).ok_or("match-type")?,
        };
        Ok(Self {
            text,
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

    /// Whether `value` matches: the text is found, or with
    /// `negate-condition`, it is not. A match with an
    /// [`Other`](Collation::Other) collation, which this module cannot
    /// apply, never matches, negated or not: a server refuses the query
    /// first ([`Filter::unsupported_collation`]).
    ///
    /// The time is linear in the lengths of `value` and the text. To test
    /// many values, [`Filter::prepare`] folds the text once.
    ///
    /// [`Filter::unsupported_collation`]: super::Filter::unsupported_collation
    /// [`Filter::prepare`]: super::Filter::prepare
    pub fn matches(&self, value: &str) -> bool {
        let needle = Needle::new(self);
        match needle.form() {
            Form::AsWritten => needle.found(value) != self.negate,
            Form::Folded => needle.found(&fold_unicode(value)) != self.negate,
            Form::Unsupported => false,
        }
    }
}

/// Folds `text` as `i;unicode-casemap` compares it here (see
/// [`Collation::UnicodeCasemap`]), borrowed when folding leaves it as it
/// is.
pub(crate) fn fold_unicode(text: &str) -> Cow<'_, str> {
    let Some((at, _)) = text.char_indices().find(|&(_, c)| !folds_to_itself(c)) else {
        return Cow::Borrowed(text);
    };
    let (kept, rest) = text.split_at(at);
    let mut out = String::with_capacity(text.len());
    out.push_str(kept);
    for c in rest.chars() {
        if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
        } else if c == '\u{1e9e}' {
            // `ẞ` lowers to `ß`, which folds to `ss`.
            out.push_str("ss");
        } else {
            out.extend(c.to_uppercase().flat_map(char::to_lowercase));
        }
    }
    Cow::Owned(out)
}

/// Whether [`fold_unicode`] leaves `c` as it is.
fn folds_to_itself(c: char) -> bool {
    if c.is_ascii() {
        !c.is_ascii_uppercase()
    } else if c == '\u{1e9e}' {
        false
    } else {
        let mut folded = c.to_uppercase().flat_map(char::to_lowercase);
        folded.next() == Some(c) && folded.next().is_none()
    }
}

/// The form of a value that a [`Needle`] searches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Form {
    /// The value as it is: `i;octet` and `i;ascii-casemap`, which folds
    /// as it compares.
    AsWritten,
    /// The value folded by [`fold_unicode`]: `i;unicode-casemap`.
    Folded,
    /// None: a collation this module cannot apply.
    Unsupported,
}

/// A text match prepared to test many values: its text folded once, and
/// for an `i;ascii-casemap` `contains` match, the table of a
/// Knuth-Morris-Pratt search, so that each test takes time linear in the
/// length of the value alone.
#[derive(Clone, Debug)]
pub(crate) struct Needle<'a> {
    text_match: &'a TextMatch,
    /// The text, folded as the collation compares.
    text: Cow<'a, str>,
    /// For each prefix of `text`, the length of its longest proper prefix
    /// that is also its suffix; empty unless the search uses it.
    table: Vec<usize>,
}

impl<'a> Needle<'a> {
    pub(crate) fn new(text_match: &'a TextMatch) -> Self {
        let raw = text_match.text.as_str();
        let text = match text_match.collation {
            Collation::UnicodeCasemap => fold_unicode(raw),
            Collation::AsciiCasemap if raw.bytes().any(|b| b.is_ascii_uppercase()) => {
                Cow::Owned(raw.to_ascii_lowercase())
            }
            _ => Cow::Borrowed(raw),
        };
        let table = match (&text_match.collation, text_match.match_type) {
            (Collation::AsciiCasemap, MatchType::Contains) => prefix_table(text.as_bytes()),
            _ => Vec::new(),
        };
        Self {
            text_match,
            text,
            table,
        }
    }

    /// The form of the values that [`found`](Self::found) takes.
    pub(crate) fn form(&self) -> Form {
        match self.text_match.collation {
            Collation::Octet | Collation::AsciiCasemap => Form::AsWritten,
            Collation::UnicodeCasemap => Form::Folded,
            Collation::Other(_) => Form::Unsupported,
        }
    }

    /// Whether the match type is `contains`.
    pub(crate) fn is_contains(&self) -> bool {
        self.text_match.match_type == MatchType::Contains
    }

    /// The `negate-condition` of the match.
    pub(crate) fn negate(&self) -> bool {
        self.text_match.negate
    }

    /// Whether the text is found in `value`, given in the
    /// [`form`](Self::form) of the collation, as the match type says,
    /// before negation. The time is linear in the length of `value`: a
    /// text longer than the value is not searched for, and the `str`
    /// searches of `core` (Two-Way, or a vectorised scan for short texts)
    /// are linear in the lengths of both.
    pub(crate) fn found(&self, value: &str) -> bool {
        let text = self.text.as_ref();
        let Some(rest) = value.len().checked_sub(text.len()) else {
            return false;
        };
        let ascii = self.text_match.collation == Collation::AsciiCasemap;
        let (value_bytes, text_bytes) = (value.as_bytes(), text.as_bytes());
        match self.text_match.match_type {
            MatchType::Equals if ascii => value_bytes.eq_ignore_ascii_case(text_bytes),
            MatchType::StartsWith if ascii => value_bytes
                .get(..text.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(text_bytes)),
            MatchType::EndsWith if ascii => value_bytes
                .get(rest..)
                .is_some_and(|end| end.eq_ignore_ascii_case(text_bytes)),
            MatchType::Contains if ascii => search_ascii(value_bytes, text_bytes, &self.table),
            MatchType::Equals => value == text,
            MatchType::Contains => value.contains(text),
            MatchType::StartsWith => value.starts_with(text),
            MatchType::EndsWith => value.ends_with(text),
        }
    }
}

/// The prefix table of a Knuth-Morris-Pratt search for `text`.
fn prefix_table(text: &[u8]) -> Vec<usize> {
    let mut table = alloc::vec![0; text.len()];
    let mut k = 0;
    for i in 1..text.len() {
        while k > 0 && text[i] != text[k] {
            k = table[k - 1];
        }
        if text[i] == text[k] {
            k += 1;
        }
        table[i] = k;
    }
    table
}

/// Whether `text`, in ASCII lower case, is in `value` with ASCII letters
/// compared without regard to case: a Knuth-Morris-Pratt search with the
/// [`prefix_table`] of `text`, linear in the length of `value`.
fn search_ascii(value: &[u8], text: &[u8], table: &[usize]) -> bool {
    if text.is_empty() {
        return true;
    }
    let mut k = 0;
    for &b in value {
        let b = b.to_ascii_lowercase();
        while k > 0 && text[k] != b {
            k = table[k - 1];
        }
        if text[k] == b {
            k += 1;
            if k == text.len() {
                return true;
            }
        }
    }
    false
}
