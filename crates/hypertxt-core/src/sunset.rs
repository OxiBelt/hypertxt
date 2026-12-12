//! The `Sunset` response field (RFC 8594): the time at which the resource
//! of a response is expected to become unresponsive.
//!
//! ```
//! use hypertxt_core::date::HttpDate;
//! use hypertxt_core::sunset::Sunset;
//!
//! let s = Sunset::parse_lines([&b"Sat, 31 Dec 2018 23:59:59 GMT"[..]])?;
//! assert_eq!(s.date().unix_secs(), 1_546_300_799);
//! let now = HttpDate::from_unix_secs(1_546_300_800).ok_or("date")?;
//! assert!(s.has_passed_at(now));
//! assert_eq!(s.to_header_value(), "Mon, 31 Dec 2018 23:59:59 GMT");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! The value is an HTTP-date (§3; RFC 9110 §5.6.7), read in any of its
//! three formats and written as an IMF-fixdate. A sunset is a hint (§3):
//! the resource may become unresponsive earlier or later, and one whose
//! sunset has passed may stop answering at any time. A `Link` with the
//! `sunset` relation type (§6; `link::rel::SUNSET` with the `link`
//! feature) points to the sunset policy. A `Deprecation` field (RFC 9745)
//! that comes with it must not be later than the sunset (RFC 9745 §4);
//! [`Sunset::allows_deprecation`] checks that with the `deprecation`
//! feature.

use core::fmt;

use crate::date::{HttpDate, InvalidDate};
use crate::header::HeaderValue;

/// A `Sunset` field value (RFC 8594 §3): an HTTP-date, which may be in the
/// past or the future.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sunset {
    date: HttpDate,
}

impl Sunset {
    /// The sunset at `date`.
    pub const fn new(date: HttpDate) -> Self {
        Self { date }
    }

    /// Parses a `Sunset` field from its field lines: exactly one line,
    /// holding an HTTP-date in any of the formats of RFC 9110 §5.6.7, with
    /// the two-digit years of the RFC 850 format taken to be from 1970 to
    /// 2069. A value that does not parse, or a field given more than once,
    /// is an error, after which the field is ignored. An absent field is
    /// an error too, so check that the field is present to tell the two
    /// apart.
    pub fn parse_lines<I>(lines: I) -> Result<Self, ParseError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        Self::parse_lines_with(lines, HttpDate::parse)
    }

    /// Like [`parse_lines`](Self::parse_lines), reading a two-digit year of
    /// the RFC 850 format as at most 50 years after `now` (RFC 9110
    /// §5.6.7), as [`HttpDate::parse_at`] does.
    pub fn parse_lines_at<I>(lines: I, now: HttpDate) -> Result<Self, ParseError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        Self::parse_lines_with(lines, |b| HttpDate::parse_at(b, now))
    }

    fn parse_lines_with<I>(
        lines: I,
        parse: impl Fn(&[u8]) -> Result<HttpDate, InvalidDate>,
    ) -> Result<Self, ParseError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let mut lines = lines.into_iter();
        let line = lines.next().ok_or(ParseError::Missing)?;
        if lines.next().is_some() {
            return Err(ParseError::Repeated);
        }
        let date = parse(trim_ows(line.as_ref())).map_err(|_| ParseError::Date)?;
        Ok(Self { date })
    }

    /// The sunset date.
    pub const fn date(self) -> HttpDate {
        self.date
    }

    /// Whether the sunset has passed at `now`: it is `now` or earlier, so
    /// the resource may stop answering at any time (§3).
    pub fn has_passed_at(self, now: HttpDate) -> bool {
        self.date <= now
    }

    /// Whether a `Deprecation` field is consistent with this sunset: the
    /// deprecation must not be later (RFC 9745 §4). If it is, the client
    /// developer should ask the resource's developer.
    #[cfg(feature = "deprecation")]
    pub fn allows_deprecation(self, deprecation: crate::deprecation::Deprecation) -> bool {
        deprecation.allows_sunset(self.date.unix_secs())
    }

    /// The field value, an IMF-fixdate such as
    /// `Sat, 31 Dec 2018 23:59:59 GMT`.
    pub fn to_header_value(self) -> HeaderValue {
        self.date.to_header_value()
    }
}

impl From<HttpDate> for Sunset {
    fn from(date: HttpDate) -> Self {
        Self::new(date)
    }
}

impl fmt::Display for Sunset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.date.fmt(f)
    }
}

impl fmt::Debug for Sunset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Sunset").field(&self.date).finish()
    }
}

/// The bytes of `value` without leading and trailing spaces and tabs.
fn trim_ows(value: &[u8]) -> &[u8] {
    let is_ows = |b: &u8| matches!(b, b' ' | b'\t');
    let start = value.iter().position(|b| !is_ows(b)).unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|b| !is_ows(b))
        .map_or(start, |i| i + 1);
    &value[start..end]
}

/// A `Sunset` field to ignore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The field has no line.
    Missing,
    /// The field has more than one line; it holds one date (§3).
    Repeated,
    /// The value is not an HTTP-date (RFC 9110 §5.6.7).
    Date,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "no sunset field",
            Self::Repeated => "sunset field given more than once",
            Self::Date => "sunset value is not an HTTP-date",
        })
    }
}

impl core::error::Error for ParseError {}

#[cfg(test)]
mod tests;
