//! The values that filters test with: time ranges (RFC 4791 §9.9),
//! text matches (§9.7.5) and their collations (§7.5).

use alloc::string::String;
use core::fmt;
use core::ops::Range;

use super::name;
use super::xml::{attribute, format_utc, parse_utc, yes_no};
use crate::icalendar::LocalDateTime;
use crate::webdav::xml::{Element, Name};

/// A collation of text matches (RFC 4790, RFC 4791 §7.5), named by its
/// identifier.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum Collation {
    /// `i;ascii-casemap` (RFC 4790 §9.2): ASCII letters compared without
    /// regard to case, other octets exactly. The default of CalDAV.
    #[default]
    AsciiCasemap,
    /// `i;octet` (RFC 4790 §9.3): octets compared exactly.
    Octet,
    /// Another identifier, as written; one that a server does not support
    /// is refused with the
    /// [`SUPPORTED_COLLATION`](super::condition::SUPPORTED_COLLATION)
    /// precondition. Wildcards (RFC 4790 §3.2) must not be used in CalDAV
    /// (RFC 4791 §7.5), so an identifier with `*` names no collation.
    Other(String),
}

impl Collation {
    /// The collation an identifier names. `default` names the default
    /// collation, `i;ascii-casemap` (RFC 4791 §7.5, RFC 4790 §3.1).
    /// Identifiers are compared exactly.
    pub fn from_id(id: &str) -> Self {
        match id {
            "i;ascii-casemap" | "default" => Self::AsciiCasemap,
            "i;octet" => Self::Octet,
            _ => Self::Other(String::from(id)),
        }
    }

    /// The identifier.
    pub fn as_str(&self) -> &str {
        match self {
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

/// A `CALDAV:time-range` (RFC 4791 §9.9): from `start`, inclusive, to
/// `end`, exclusive, both read in UTC. A missing end is open: negative or
/// positive infinity.
///
/// A parsed range has at least one end and, with both, an end after its
/// start; [`new`](Self::new) checks the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TimeRange {
    /// The `start` attribute, a UTC date-time.
    pub start: Option<LocalDateTime>,
    /// The `end` attribute, a UTC date-time.
    pub end: Option<LocalDateTime>,
}

impl TimeRange {
    /// A range with at least one end and, with both, `end` after `start`
    /// (RFC 4791 §9.9).
    pub fn new(start: Option<LocalDateTime>, end: Option<LocalDateTime>) -> Option<Self> {
        match (start, end) {
            (None, None) => None,
            (Some(start), Some(end)) if end.seconds() <= start.seconds() => None,
            _ => Some(Self { start, end }),
        }
    }

    /// The range in seconds of Unix time (see
    /// [`LocalDateTime::seconds`]), open ends as `i64::MIN` and
    /// `i64::MAX`, as [`Instance::overlaps`] takes it.
    ///
    /// [`Instance::overlaps`]: crate::icalendar::Instance::overlaps
    pub fn to_range(&self) -> Range<i64> {
        self.start.map_or(i64::MIN, LocalDateTime::seconds)
            ..self.end.map_or(i64::MAX, LocalDateTime::seconds)
    }

    /// Reads a time range element: `CALDAV:time-range`, or another with
    /// the same attributes. The error names what is wrong.
    pub(crate) fn read(element: &Element) -> Result<Self, &'static str> {
        let time = |local| match attribute(element, local) {
            None => Ok(None),
            Some(text) => parse_utc(text).map(Some).ok_or(local),
        };
        Self::new(time("start")?, time("end")?).ok_or("time-range")
    }

    /// Adds the `start` and `end` attributes to `element`.
    pub(crate) fn write(&self, mut element: Element) -> Element {
        if let Some(start) = self.start {
            element = element.with_attribute(Name::local("start"), format_utc(start));
        }
        if let Some(end) = self.end {
            element = element.with_attribute(Name::local("end"), format_utc(end));
        }
        element
    }

    /// The `CALDAV:time-range` element.
    pub fn to_element(&self) -> Element {
        self.write(Element::new(name("time-range")))
    }
}

/// A `CALDAV:text-match` (RFC 4791 §9.7.5): a substring match of a
/// property or parameter value.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TextMatch {
    /// The text to find, as written (whitespace included).
    pub text: String,
    /// The `collation` attribute; `i;ascii-casemap` by default.
    pub collation: Collation,
    /// The `negate-condition` attribute: whether the test matches when
    /// the text is not found.
    pub negate: bool,
}

impl TextMatch {
    /// A match of `text` with the default collation, not negated.
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            collation: Collation::AsciiCasemap,
            negate: false,
        }
    }

    pub(crate) fn read(element: &Element) -> Result<Self, &'static str> {
        Ok(Self {
            text: element.text(),
            collation: attribute(element, "collation")
                .map_or_else(Collation::default, Collation::from_id),
            negate: yes_no(element, "negate-condition", false)?,
        })
    }

    /// The `CALDAV:text-match` element. The default collation and a
    /// condition that is not negated are left out.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(name("text-match"));
        if self.collation != Collation::AsciiCasemap {
            element = element.with_attribute(Name::local("collation"), self.collation.as_str());
        }
        if self.negate {
            element = element.with_attribute(Name::local("negate-condition"), "yes");
        }
        if !self.text.is_empty() {
            element = element.with_text(self.text.as_str());
        }
        element
    }
}
