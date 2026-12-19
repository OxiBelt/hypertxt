//! Dates and times of fields (RFC 9110 §5.6.7) and `Retry-After`
//! (§10.2.3).
//!
//! An [`HttpDate`] is a time in whole seconds, in UTC. It is sent in the
//! IMF-fixdate format (`Sun, 06 Nov 1994 08:49:37 GMT`), and parsed from
//! that format and from the two obsolete ones that recipients must still
//! accept: the RFC 850 format (`Sunday, 06-Nov-94 08:49:37 GMT`) and the
//! format of C's `asctime()` (`Sun Nov  6 08:49:37 1994`).
//!
//! This crate has no clock. The two-digit years of the RFC 850 format are
//! read relative to a time the caller passes to [`HttpDate::parse_at`],
//! as §5.6.7 asks; the `whitetext` crate converts to and from the system
//! clock.
//!
//! ```
//! use whitetext_core::date::HttpDate;
//!
//! let date = HttpDate::parse(b"Sun, 06 Nov 1994 08:49:37 GMT").unwrap();
//! assert_eq!(date.unix_secs(), 784_111_777);
//! assert_eq!(HttpDate::parse(b"Sun Nov  6 08:49:37 1994"), Ok(date));
//! assert_eq!(date.to_string(), "Sun, 06 Nov 1994 08:49:37 GMT");
//! ```

use alloc::string::ToString;
use core::fmt;

use crate::header::HeaderValue;

const DAY_NAMES: [&[u8]; 7] = [b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat", b"Sun"];
const DAY_NAMES_LONG: [&[u8]; 7] = [
    b"Monday",
    b"Tuesday",
    b"Wednesday",
    b"Thursday",
    b"Friday",
    b"Saturday",
    b"Sunday",
];
const MONTHS: [&[u8]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

const SECS_PER_DAY: i64 = 86_400;
/// 0000-01-01T00:00:00Z, the earliest time a four-digit year can name.
const MIN_SECS: i64 = days_from_civil(0, 1, 1) * SECS_PER_DAY;
/// 9999-12-31T23:59:59Z, the latest.
const MAX_SECS: i64 = days_from_civil(9999, 12, 31) * SECS_PER_DAY + SECS_PER_DAY - 1;

/// A date and time of a field (RFC 9110 §5.6.7): whole seconds in UTC,
/// from year 0 to year 9999 of the proleptic Gregorian calendar.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpDate {
    secs: i64,
}

impl HttpDate {
    /// 1970-01-01T00:00:00Z.
    pub const UNIX_EPOCH: Self = Self { secs: 0 };

    /// The time `secs` seconds after the Unix epoch (before it if
    /// negative), if its year has four digits.
    pub const fn from_unix_secs(secs: i64) -> Option<Self> {
        if secs < MIN_SECS || secs > MAX_SECS {
            return None;
        }
        Some(Self { secs })
    }

    /// The seconds since the Unix epoch, negative before it.
    pub const fn unix_secs(&self) -> i64 {
        self.secs
    }

    /// This time plus `secs` seconds, if the result is representable.
    pub const fn checked_add_secs(&self, secs: i64) -> Option<Self> {
        match self.secs.checked_add(secs) {
            Some(secs) => Self::from_unix_secs(secs),
            None => None,
        }
    }

    /// The time of a calendar date (proleptic Gregorian, UTC) and a time of
    /// day, if the date exists, the time of day is valid (seconds up to 59)
    /// and the year has four digits.
    ///
    /// ```
    /// use whitetext_core::date::HttpDate;
    ///
    /// let date = HttpDate::from_date_time(1994, 11, 6, 8, 49, 37).unwrap();
    /// assert_eq!(date.unix_secs(), 784_111_777);
    /// assert_eq!(HttpDate::from_date_time(2023, 2, 29, 0, 0, 0), None);
    /// ```
    pub const fn from_date_time(
        year: i64,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Option<Self> {
        let (month, day) = (month as i64, day as i64);
        if month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        if year < 0 || year > 9999 || day < 1 || day > days_in_month(year, month) {
            return None;
        }
        let secs = hour as i64 * 3600 + minute as i64 * 60 + second as i64;
        Self::from_unix_secs(days_from_civil(year, month, day) * SECS_PER_DAY + secs)
    }

    /// Parses an HTTP-date in any of the three formats of §5.6.7.
    ///
    /// The two-digit years of the RFC 850 format are taken to be from 1970
    /// to 2069. Callers that know the current time use
    /// [`parse_at`](Self::parse_at) instead.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidDate> {
        Self::parse_inner(
            bytes,
            |yy, _, _, _| if yy < 70 { 2000 + yy } else { 1900 + yy },
        )
    }

    /// Parses an HTTP-date in any of the three formats of §5.6.7, reading
    /// a two-digit year of the RFC 850 format as the year with those last
    /// digits that is at most 50 years after `now` (§5.6.7: a timestamp
    /// that appears to be more than 50 years in the future is in the past).
    pub fn parse_at(bytes: &[u8], now: Self) -> Result<Self, InvalidDate> {
        if matches!(bytes.get(3), Some(b',' | b' ')) {
            // IMF-fixdate or asctime: four-digit years.
            return Self::parse(bytes);
        }
        let days = now.secs.div_euclid(SECS_PER_DAY);
        let (year_now, month_now, day_now) = civil_from_days(days);
        let century = year_now - year_now.rem_euclid(100);
        // The same day and time 50 calendar years later.
        let limit = days_from_civil(year_now + 50, month_now, day_now) * SECS_PER_DAY
            + now.secs.rem_euclid(SECS_PER_DAY);
        // The latest year with these last two digits that is not more than
        // 50 years ahead of `now`. The year is chosen before the date is
        // checked, so 29 February in a year that has none is refused rather
        // than moved to another century.
        parse_rfc850(bytes, |yy, month, day, secs| {
            [100, 0]
                .into_iter()
                .map(|offset| century + offset + yy)
                .find(|&year| days_from_civil(year, month, day) * SECS_PER_DAY + secs <= limit)
                .unwrap_or(century - 100 + yy)
        })
    }

    fn parse_inner(
        bytes: &[u8],
        two_digit_year: impl Fn(i64, i64, i64, i64) -> i64,
    ) -> Result<Self, InvalidDate> {
        match bytes.get(3) {
            Some(b',') => parse_imf_fixdate(bytes),
            Some(b' ') => parse_asctime(bytes),
            _ => parse_rfc850(bytes, two_digit_year),
        }
    }

    /// The date as a field value, in IMF-fixdate.
    pub fn to_header_value(&self) -> HeaderValue {
        // An IMF-fixdate is ASCII without control characters.
        HeaderValue::from_vec(self.to_string().into_bytes())
            .unwrap_or_else(|_| HeaderValue::from_static(""))
    }
}

impl fmt::Display for HttpDate {
    /// Formats the date as an IMF-fixdate.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = self.secs.div_euclid(SECS_PER_DAY);
        let rem = self.secs.rem_euclid(SECS_PER_DAY);
        let (year, month, day) = civil_from_days(days);
        // 1970-01-01 was a Thursday (index 3 from Monday).
        let weekday = (days + 3).rem_euclid(7) as usize;
        let month = MONTHS[(month - 1) as usize];
        write!(
            f,
            "{}, {day:02} {} {year:04} {:02}:{:02}:{:02} GMT",
            ascii(DAY_NAMES[weekday]),
            ascii(month),
            rem / 3600,
            rem / 60 % 60,
            rem % 60,
        )
    }
}

fn ascii(bytes: &[u8]) -> &str {
    core::str::from_utf8(bytes).unwrap_or_default()
}

impl core::str::FromStr for HttpDate {
    type Err = InvalidDate;

    fn from_str(s: &str) -> Result<Self, InvalidDate> {
        Self::parse(s.as_bytes())
    }
}

impl TryFrom<&HeaderValue> for HttpDate {
    type Error = InvalidDate;

    fn try_from(value: &HeaderValue) -> Result<Self, InvalidDate> {
        Self::parse(value.as_bytes())
    }
}

impl fmt::Debug for HttpDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HttpDate({self})")
    }
}

/// `Sun, 06 Nov 1994 08:49:37 GMT`
fn parse_imf_fixdate(b: &[u8]) -> Result<HttpDate, InvalidDate> {
    if b.len() != 29 || &b[3..5] != b", " || b[7] != b' ' || b[11] != b' ' || b[16] != b' ' {
        return Err(InvalidDate);
    }
    day_name(&b[..3], &DAY_NAMES)?;
    let day = number(&b[5..7])?;
    let month = month(&b[8..11])?;
    let year = number(&b[12..16])?;
    let secs = time_of_day(&b[17..25])?;
    if &b[25..] != b" GMT" {
        return Err(InvalidDate);
    }
    build(year, month, day, secs)
}

/// `Sunday, 06-Nov-94 08:49:37 GMT`
/// `two_digit_year` chooses the year from its last two digits, the month,
/// the day and the time of day.
fn parse_rfc850(
    b: &[u8],
    two_digit_year: impl Fn(i64, i64, i64, i64) -> i64,
) -> Result<HttpDate, InvalidDate> {
    let comma = b.iter().position(|&c| c == b',').ok_or(InvalidDate)?;
    day_name(&b[..comma], &DAY_NAMES_LONG)?;
    let b = &b[comma..];
    if b.len() != 24 || &b[..2] != b", " || b[4] != b'-' || b[8] != b'-' || b[11] != b' ' {
        return Err(InvalidDate);
    }
    let day = number(&b[2..4])?;
    let month = month(&b[5..8])?;
    let yy = number(&b[9..11])?;
    let secs = time_of_day(&b[12..20])?;
    if &b[20..] != b" GMT" || !(1..=31).contains(&day) {
        return Err(InvalidDate);
    }
    build(two_digit_year(yy, month, day, secs), month, day, secs)
}

/// `Sun Nov  6 08:49:37 1994`
fn parse_asctime(b: &[u8]) -> Result<HttpDate, InvalidDate> {
    if b.len() != 24 || b[3] != b' ' || b[7] != b' ' || b[10] != b' ' || b[19] != b' ' {
        return Err(InvalidDate);
    }
    day_name(&b[..3], &DAY_NAMES)?;
    let month = month(&b[4..7])?;
    let day = match &b[8..10] {
        [b' ', d] => number(&[*d])?,
        digits => number(digits)?,
    };
    let secs = time_of_day(&b[11..19])?;
    let year = number(&b[20..24])?;
    build(year, month, day, secs)
}

fn day_name(name: &[u8], names: &[&[u8]; 7]) -> Result<(), InvalidDate> {
    // The day name is checked for syntax only: §5.6.7 does not ask
    // recipients to check it against the date.
    if names.contains(&name) {
        Ok(())
    } else {
        Err(InvalidDate)
    }
}

fn month(name: &[u8]) -> Result<i64, InvalidDate> {
    let index = MONTHS.iter().position(|&m| m == name).ok_or(InvalidDate)?;
    Ok(index as i64 + 1)
}

fn number(digits: &[u8]) -> Result<i64, InvalidDate> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err(InvalidDate);
    }
    Ok(digits.iter().fold(0, |n, d| n * 10 + i64::from(d - b'0')))
}

/// `HH:MM:SS`, with 60 seconds for a leap second (§5.6.7).
fn time_of_day(b: &[u8]) -> Result<i64, InvalidDate> {
    if b[2] != b':' || b[5] != b':' {
        return Err(InvalidDate);
    }
    let (hour, minute, second) = (number(&b[..2])?, number(&b[3..5])?, number(&b[6..8])?);
    if hour > 23 || minute > 59 || second > 60 {
        return Err(InvalidDate);
    }
    Ok(hour * 3600 + minute * 60 + second)
}

fn build(year: i64, month: i64, day: i64, secs: i64) -> Result<HttpDate, InvalidDate> {
    if day < 1 || day > days_in_month(year, month) {
        return Err(InvalidDate);
    }
    HttpDate::from_unix_secs(days_from_civil(year, month, day) * SECS_PER_DAY + secs)
        .ok_or(InvalidDate)
}

pub(crate) const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
pub(crate) const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The proleptic Gregorian date of a day count from 1970-01-01 (Howard
/// Hinnant's `civil_from_days`).
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

/// The value of a `Retry-After` field (RFC 9110 §10.2.3): a date, or a
/// delay in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RetryAfter {
    /// Retry after this time.
    Date(HttpDate),
    /// Retry after this many seconds. Delays that do not fit in a `u64`
    /// are read as `u64::MAX`.
    Delay(u64),
}

impl RetryAfter {
    /// Parses a `Retry-After` value.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidDate> {
        if !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit) {
            let delay = bytes.iter().try_fold(0u64, |n, d| {
                n.checked_mul(10)?.checked_add(u64::from(d - b'0'))
            });
            return Ok(Self::Delay(delay.unwrap_or(u64::MAX)));
        }
        HttpDate::parse(bytes).map(Self::Date)
    }

    /// Parses a `Retry-After` value, reading the two-digit years of the RFC
    /// 850 date format relative to `now` (see [`HttpDate::parse_at`]).
    pub fn parse_at(bytes: &[u8], now: HttpDate) -> Result<Self, InvalidDate> {
        match Self::parse(bytes)? {
            Self::Date(_) => HttpDate::parse_at(bytes, now).map(Self::Date),
            delay => Ok(delay),
        }
    }
}

impl fmt::Display for RetryAfter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Date(date) => fmt::Display::fmt(date, f),
            Self::Delay(secs) => fmt::Display::fmt(secs, f),
        }
    }
}

/// A field value that is not a valid date.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InvalidDate;

impl fmt::Display for InvalidDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid HTTP date")
    }
}

impl core::error::Error for InvalidDate {}

#[cfg(test)]
#[path = "date_tests.rs"]
mod tests;
