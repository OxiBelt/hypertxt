//! Values that WebDAV carries both in header fields and in XML: `Depth`
//! (RFC 4918 §10.2, §14.4), the lock timeout (§10.7, §14.29) and
//! `Overwrite` (§10.6).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// How deep a method applies to a collection (RFC 4918 §10.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Depth {
    /// `0`: the resource only.
    Zero,
    /// `1`: the resource and its internal members.
    One,
    /// `infinity`: the resource and all its members, recursively.
    Infinity,
}

impl Depth {
    /// Parses a `Depth` field value or `DAV:depth` element text. The
    /// keyword `infinity` is compared without regard to case; surrounding
    /// whitespace is ignored.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidValue> {
        match value.trim_ascii() {
            b"0" => Ok(Self::Zero),
            b"1" => Ok(Self::One),
            v if v.eq_ignore_ascii_case(b"infinity") => Ok(Self::Infinity),
            _ => Err(InvalidValue),
        }
    }

    /// The value as it is written.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zero => "0",
            Self::One => "1",
            Self::Infinity => "infinity",
        }
    }
}

impl fmt::Display for Depth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A lock timeout, `TimeType` (RFC 4918 §10.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Timeout {
    /// `Second-n`: `n` seconds, at most 2³² - 1.
    Seconds(u32),
    /// `Infinite`.
    Infinite,
}

impl Timeout {
    /// Parses one `TimeType`. `Second-` and `Infinite` are compared
    /// without regard to case; a number of seconds above 2³² - 1 is
    /// invalid (RFC 4918 §10.7).
    pub fn parse(value: &[u8]) -> Result<Self, InvalidValue> {
        let value = value.trim_ascii();
        if value.eq_ignore_ascii_case(b"Infinite") {
            return Ok(Self::Infinite);
        }
        let digits = match value.split_at_checked(7) {
            Some((prefix, digits)) if prefix.eq_ignore_ascii_case(b"Second-") => digits,
            _ => return Err(InvalidValue),
        };
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return Err(InvalidValue);
        }
        let mut seconds: u32 = 0;
        for &d in digits {
            seconds = seconds
                .checked_mul(10)
                .and_then(|s| s.checked_add(u32::from(d - b'0')))
                .ok_or(InvalidValue)?;
        }
        Ok(Self::Seconds(seconds))
    }

    /// Parses a `Timeout` field value: one or more `TimeType`s separated
    /// by commas, in the client's order of preference. Empty list
    /// elements are skipped (RFC 9110 §5.6.1).
    pub fn parse_list(value: &[u8]) -> Result<Vec<Self>, InvalidValue> {
        let list: Vec<Self> = value
            .split(|&b| b == b',')
            .filter(|item| !item.trim_ascii().is_empty())
            .map(Self::parse)
            .collect::<Result<_, _>>()?;
        if list.is_empty() {
            return Err(InvalidValue);
        }
        Ok(list)
    }

    /// Writes a `Timeout` field value from a list of `TimeType`s.
    pub fn list_to_string(list: &[Self]) -> String {
        let mut out = String::new();
        for (i, timeout) in list.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&alloc::format!("{timeout}"));
        }
        out
    }
}

impl fmt::Display for Timeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Seconds(n) => write!(f, "Second-{n}"),
            Self::Infinite => f.write_str("Infinite"),
        }
    }
}

/// Parses an `Overwrite` field value (RFC 4918 §10.6): `T` is true, `F`
/// false. The letters are compared without regard to case, as field
/// values usually are.
pub fn parse_overwrite(value: &[u8]) -> Result<bool, InvalidValue> {
    match value.trim_ascii() {
        b"T" | b"t" => Ok(true),
        b"F" | b"f" => Ok(false),
        _ => Err(InvalidValue),
    }
}

/// The `Overwrite` field value for `overwrite`.
pub const fn overwrite_value(overwrite: bool) -> &'static str {
    if overwrite { "T" } else { "F" }
}

/// A field value or element text that is not a valid WebDAV value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidValue;

impl fmt::Display for InvalidValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid WebDAV value")
    }
}

impl core::error::Error for InvalidValue {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn depth() {
        assert_eq!(Depth::parse(b"0"), Ok(Depth::Zero));
        assert_eq!(Depth::parse(b" 1 "), Ok(Depth::One));
        assert_eq!(Depth::parse(b"Infinity"), Ok(Depth::Infinity));
        for bad in [&b""[..], b"2", b"00", b"inf", b"-1"] {
            assert_eq!(Depth::parse(bad), Err(InvalidValue));
        }
        assert_eq!(Depth::Infinity.to_string(), "infinity");
    }

    #[test]
    fn timeout() {
        assert_eq!(
            Timeout::parse_list(b"Infinite, Second-4100000000"),
            Ok(alloc::vec![
                Timeout::Infinite,
                Timeout::Seconds(4_100_000_000)
            ])
        );
        assert_eq!(Timeout::parse(b"second-0"), Ok(Timeout::Seconds(0)));
        assert_eq!(
            Timeout::parse(b"Second-4294967295"),
            Ok(Timeout::Seconds(u32::MAX))
        );
        for bad in [
            &b"Second-4294967296"[..],
            b"Second-",
            b"Second-1x",
            b"Second- 1",
            b"Second-+1",
            b"Seconds-1",
            b"1",
            b"",
        ] {
            assert_eq!(Timeout::parse(bad), Err(InvalidValue), "{bad:?}");
        }
        assert_eq!(Timeout::parse_list(b" , "), Err(InvalidValue));
        assert_eq!(Timeout::parse_list(b"Infinite, bogus"), Err(InvalidValue));
        assert_eq!(
            Timeout::list_to_string(&[Timeout::Seconds(60), Timeout::Infinite]),
            "Second-60, Infinite"
        );
    }

    #[test]
    fn overwrite() {
        assert_eq!(parse_overwrite(b"T"), Ok(true));
        assert_eq!(parse_overwrite(b" f"), Ok(false));
        assert_eq!(parse_overwrite(b"true"), Err(InvalidValue));
        assert_eq!(overwrite_value(false), "F");
    }
}
