//! The `Deprecation` response field (RFC 9745): the date at which the
//! resource of a response was or will be deprecated.
//!
//! ```
//! use whitetext_core::deprecation::Deprecation;
//!
//! let d = Deprecation::parse_lines([&b"@1688169599"[..]])?;
//! assert_eq!(d.date(), 1_688_169_599);
//! assert!(d.is_deprecated_at(1_700_000_000));
//! assert_eq!(d.to_header_value(), "@1688169599");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! Deprecation is a hint (§2.2, §5): it changes nothing about how the
//! resource behaves, and a client must work without it. A `Link` with the
//! `deprecation` relation type (§3; `link::rel::DEPRECATION` with the
//! `link` feature) points to the deprecation policy. When a `Sunset`
//! field (RFC 8594; `sunset` with the `sunset` feature) comes with it, the
//! sunset must not be earlier than the deprecation (§4);
//! [`Deprecation::allows_sunset`] checks that.

use core::fmt;

use crate::header::HeaderValue;
use crate::sf::{self, Item};

/// A `Deprecation` field value (RFC 9745 §2.1): a Structured Field Date,
/// in seconds since the Unix epoch, which may be in the past or the
/// future.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Deprecation {
    date: i64,
}

impl Deprecation {
    /// The deprecation at `date`, in seconds since the Unix epoch. A Date
    /// has at most 15 digits (RFC 9651 §3.3.7), so a larger magnitude is
    /// refused.
    pub fn new(date: i64) -> Result<Self, InvalidDate> {
        if date.unsigned_abs() > sf::MAX_INTEGER.unsigned_abs() {
            return Err(InvalidDate);
        }
        Ok(Self { date })
    }

    /// Parses a `Deprecation` field from its field lines. Its value must be
    /// a Structured Field Item that is a Date (§2.1); any other value is an
    /// error, after which the field is ignored (RFC 9651 §2.2). Parameters
    /// are ignored, since none are defined. An absent field is an error
    /// too, so check that the field is present to tell the two apart.
    pub fn parse_lines<I>(lines: I) -> Result<Self, ParseError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let item = Item::parse_lines(lines).map_err(ParseError::Syntax)?;
        let date = item.bare_item.as_date().ok_or(ParseError::NotADate)?;
        Ok(Self { date })
    }

    /// The deprecation date, in seconds since the Unix epoch.
    pub fn date(self) -> i64 {
        self.date
    }

    /// Whether the resource is deprecated at `now`, in seconds since the
    /// Unix epoch: the deprecation date is `now` or earlier.
    pub fn is_deprecated_at(self, now: i64) -> bool {
        self.date <= now
    }

    /// Whether a `Sunset` at `sunset`, in seconds since the Unix epoch, is
    /// consistent with this deprecation: it must not be earlier (§4). If it
    /// is, the client developer should ask the resource's developer.
    pub fn allows_sunset(self, sunset: i64) -> bool {
        sunset >= self.date
    }

    /// The field value, such as `@1688169599`.
    pub fn to_header_value(self) -> HeaderValue {
        // RFC 9651 §4.1.10: `@` and the Integer, which `new` and
        // `parse_lines` keep within 15 digits. These bytes are always a
        // valid field value.
        let value = HeaderValue::from_vec(alloc::format!("@{}", self.date).into_bytes());
        debug_assert!(value.is_ok());
        value.unwrap_or_else(|_| HeaderValue::from_static(""))
    }
}

/// A date that a Structured Field cannot carry: more than 15 digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidDate;

impl fmt::Display for InvalidDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("deprecation date is out of the structured field range")
    }
}

impl core::error::Error for InvalidDate {}

/// A `Deprecation` field to ignore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The value is not a Structured Field Item (RFC 9651 §4.2).
    Syntax(sf::ParseError),
    /// The Item is not a Date (RFC 9745 §2.1).
    NotADate,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(e) => e.fmt(f),
            Self::NotADate => f.write_str("deprecation value is not a date"),
        }
    }
}

impl core::error::Error for ParseError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_rfc_examples_and_refuses_other_items() {
        let d = Deprecation::parse_lines(["@1688169599"]).unwrap();
        assert_eq!(d.date(), 1_688_169_599);
        assert_eq!(
            Deprecation::parse_lines(["@-1;reason=x"]).unwrap().date(),
            -1
        );
        assert!(matches!(
            Deprecation::parse_lines(["1688169599"]),
            Err(ParseError::NotADate)
        ));
        for bad in [
            "",
            "@1.5",
            "@1, @2",
            "@1000000000000000",
            "Fri, 30 Jun 2023 23:59:59 GMT",
            "\"@1\"",
        ] {
            assert!(Deprecation::parse_lines([bad]).is_err(), "{bad}");
        }
        assert!(Deprecation::parse_lines(["@1", "@2"]).is_err());
    }

    #[test]
    fn compares_with_now_and_sunset() {
        let d = Deprecation::new(1_688_169_599).unwrap();
        assert!(d.is_deprecated_at(1_688_169_599));
        assert!(!d.is_deprecated_at(1_688_169_598));
        assert!(d.allows_sunset(1_719_791_999));
        assert!(d.allows_sunset(1_688_169_599));
        assert!(!d.allows_sunset(1_688_169_598));
    }

    #[test]
    fn builds() {
        for date in [
            0,
            1_688_169_599,
            -62_135_596_800,
            sf::MAX_INTEGER,
            -sf::MAX_INTEGER,
        ] {
            let d = Deprecation::new(date).unwrap();
            let v = d.to_header_value();
            assert_eq!(Deprecation::parse_lines([v.as_bytes()]).unwrap(), d);
        }
        assert_eq!(Deprecation::new(0).unwrap().to_header_value(), "@0");
        assert_eq!(Deprecation::new(sf::MAX_INTEGER + 1), Err(InvalidDate));
        assert_eq!(Deprecation::new(i64::MIN), Err(InvalidDate));
    }
}
