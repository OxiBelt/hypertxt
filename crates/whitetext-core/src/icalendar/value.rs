//! Property value types of iCalendar (RFC 5545 §3.3): dates, times, date
//! times, durations, periods, UTC offsets and text.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

/// A value that does not follow its type's grammar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidValue;

impl fmt::Display for InvalidValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid iCalendar value")
    }
}

impl core::error::Error for InvalidValue {}

/// Seconds in a day.
pub(crate) const DAY: i64 = 86_400;

/// A calendar date of the proleptic Gregorian calendar (RFC 5545 §3.3.4),
/// years 0 to 9999.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    year: u16,
    month: u8,
    day: u8,
}

/// Whether `year` is a leap year.
pub(crate) fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// The number of days of `month` (1 to 12) in `year`.
pub(crate) fn days_in_month(year: i64, month: u8) -> u8 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Parses exactly `n` ASCII digits.
fn digits(text: &str, n: usize) -> Result<u32, InvalidValue> {
    if text.len() != n || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidValue);
    }
    Ok(text
        .bytes()
        .fold(0, |acc, b| acc * 10 + u32::from(b - b'0')))
}

impl Date {
    /// The first date, 0000-01-01.
    pub const MIN: Self = Self {
        year: 0,
        month: 1,
        day: 1,
    };

    /// The last date, 9999-12-31.
    pub const MAX: Self = Self {
        year: 9999,
        month: 12,
        day: 31,
    };

    /// The date, if it exists and its year is at most 9999.
    pub fn new(year: u16, month: u8, day: u8) -> Option<Self> {
        (year <= 9999
            && (1..=12).contains(&month)
            && day >= 1
            && day <= days_in_month(i64::from(year), month))
        .then_some(Self { year, month, day })
    }

    /// Parses `date-value` (`YYYYMMDD`).
    pub fn parse(text: &str) -> Result<Self, InvalidValue> {
        if text.len() != 8 || !text.is_ascii() {
            return Err(InvalidValue);
        }
        let year = digits(&text[..4], 4)?;
        let month = digits(&text[4..6], 2)?;
        let day = digits(&text[6..], 2)?;
        Self::new(year as u16, month as u8, day as u8).ok_or(InvalidValue)
    }

    /// The year.
    pub fn year(self) -> u16 {
        self.year
    }

    /// The month, 1 to 12.
    pub fn month(self) -> u8 {
        self.month
    }

    /// The day of the month, from 1.
    pub fn day(self) -> u8 {
        self.day
    }

    /// The days since 1970-01-01, negative before it.
    pub fn days(self) -> i64 {
        // Howard Hinnant's days_from_civil.
        let (month, day) = (i64::from(self.month), i64::from(self.day));
        let year = i64::from(self.year) - i64::from(month <= 2);
        let era = year.div_euclid(400);
        let yoe = year - era * 400;
        let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// The date `days` after 1970-01-01, if its year is 0 to 9999.
    pub fn from_days(days: i64) -> Option<Self> {
        // Howard Hinnant's civil_from_days.
        let z = days.checked_add(719_468)?;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        let year = u16::try_from(year).ok()?;
        Self::new(year, month as u8, day as u8)
    }

    /// The day of the week, 0 for Monday to 6 for Sunday.
    pub fn weekday(self) -> u8 {
        // 1970-01-01 was a Thursday.
        (self.days() + 3).rem_euclid(7) as u8
    }

    /// The day of the year, from 1.
    pub fn ordinal(self) -> u16 {
        let first = Self {
            year: self.year,
            month: 1,
            day: 1,
        };
        (self.days() - first.days() + 1) as u16
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}{:02}{:02}", self.year, self.month, self.day)
    }
}

/// A time of day (RFC 5545 §3.3.12), seconds up to 60 for a leap second.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Time {
    hour: u8,
    minute: u8,
    second: u8,
}

impl Time {
    /// Midnight.
    pub const MIDNIGHT: Self = Self {
        hour: 0,
        minute: 0,
        second: 0,
    };

    /// The time, if valid.
    pub fn new(hour: u8, minute: u8, second: u8) -> Option<Self> {
        (hour < 24 && minute < 60 && second <= 60).then_some(Self {
            hour,
            minute,
            second,
        })
    }

    /// The hour.
    pub fn hour(self) -> u8 {
        self.hour
    }

    /// The minute.
    pub fn minute(self) -> u8 {
        self.minute
    }

    /// The second.
    pub fn second(self) -> u8 {
        self.second
    }

    /// The seconds since midnight; a leap second counts as the next.
    pub fn seconds(self) -> i64 {
        i64::from(self.hour) * 3600 + i64::from(self.minute) * 60 + i64::from(self.second)
    }

    /// Parses `time` without the `Z` (`HHMMSS`).
    fn parse(text: &str) -> Result<Self, InvalidValue> {
        if text.len() != 6 || !text.is_ascii() {
            return Err(InvalidValue);
        }
        let hour = digits(&text[..2], 2)?;
        let minute = digits(&text[2..4], 2)?;
        let second = digits(&text[4..], 2)?;
        Self::new(hour as u8, minute as u8, second as u8).ok_or(InvalidValue)
    }
}

impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}{:02}{:02}", self.hour, self.minute, self.second)
    }
}

/// A date and time without a time zone: a wall clock reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalDateTime {
    /// The date.
    pub date: Date,
    /// The time of day.
    pub time: Time,
}

impl LocalDateTime {
    /// Midnight at the start of `date`.
    pub fn midnight(date: Date) -> Self {
        Self {
            date,
            time: Time::MIDNIGHT,
        }
    }

    /// The seconds since 1970-01-01T00:00:00 on the same clock, so that
    /// UTC readings give Unix time.
    pub fn seconds(self) -> i64 {
        self.date.days() * DAY + self.time.seconds()
    }

    /// The reading `seconds` after 1970-01-01T00:00:00, if its year is 0
    /// to 9999.
    pub fn from_seconds(seconds: i64) -> Option<Self> {
        let date = Date::from_days(seconds.div_euclid(DAY))?;
        let rest = seconds.rem_euclid(DAY);
        Some(Self {
            date,
            time: Time {
                hour: (rest / 3600) as u8,
                minute: (rest / 60 % 60) as u8,
                second: (rest % 60) as u8,
            },
        })
    }

    /// Parses `date "T" time` without the `Z`.
    fn parse(text: &str) -> Result<Self, InvalidValue> {
        let (date, time) = text.split_once('T').ok_or(InvalidValue)?;
        Ok(Self {
            date: Date::parse(date)?,
            time: Time::parse(time)?,
        })
    }
}

impl fmt::Display for LocalDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}T{}", self.date, self.time)
    }
}

/// How a date-time is anchored (RFC 5545 §3.3.5).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Zone {
    /// Form #1, floating: the same wall clock reading in every zone.
    Floating,
    /// Form #2, UTC (`Z`).
    Utc,
    /// Form #3, local time in the zone of the `TZID` parameter, shared:
    /// the values of one property, and the instances of a recurrence
    /// set, hold one copy of it.
    Tzid(Arc<str>),
}

impl Zone {
    /// The zone of a value with the `TZID` parameter `tzid`, floating
    /// without one.
    pub fn of_tzid(tzid: Option<&str>) -> Self {
        tzid.map_or(Self::Floating, |t| Self::Tzid(Arc::from(t)))
    }
}

/// A date-time value (RFC 5545 §3.3.5).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DateTime {
    /// The wall clock reading (in UTC for [`Zone::Utc`]).
    pub local: LocalDateTime,
    /// Its anchor.
    pub zone: Zone,
}

impl DateTime {
    /// Parses a `date-time`. A `Z` suffix makes it UTC; a `TZID` must not
    /// accompany it (§3.2.19), but producers write one, so it is then
    /// ignored, as common implementations do. Otherwise `tzid` gives the
    /// zone, or none for floating time.
    pub fn parse(text: &str, tzid: Option<&str>) -> Result<Self, InvalidValue> {
        if let Some(utc) = text.strip_suffix('Z') {
            return Ok(Self {
                local: LocalDateTime::parse(utc)?,
                zone: Zone::Utc,
            });
        }
        Self::parse_in(text, &Zone::of_tzid(tzid))
    }

    /// Parses a `date-time` as [`parse`](Self::parse) does, in `zone`
    /// (see [`Zone::of_tzid`]) unless it ends with `Z`; `zone` is shared,
    /// not copied, so that the items of a list cost no copy of a `TZID`.
    pub fn parse_in(text: &str, zone: &Zone) -> Result<Self, InvalidValue> {
        if let Some(utc) = text.strip_suffix('Z') {
            return Ok(Self {
                local: LocalDateTime::parse(utc)?,
                zone: Zone::Utc,
            });
        }
        Ok(Self {
            local: LocalDateTime::parse(text)?,
            zone: zone.clone(),
        })
    }

    /// A UTC date-time.
    pub fn utc(local: LocalDateTime) -> Self {
        Self {
            local,
            zone: Zone::Utc,
        }
    }
}

impl fmt::Display for DateTime {
    /// The value as written, without the `TZID` parameter.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.zone {
            Zone::Utc => write!(f, "{}Z", self.local),
            _ => write!(f, "{}", self.local),
        }
    }
}

/// A `DATE` or `DATE-TIME` value, as `DTSTART` and others hold.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DateOrDateTime {
    /// A date (`VALUE=DATE`).
    Date(Date),
    /// A date-time.
    DateTime(DateTime),
}

impl DateOrDateTime {
    /// The date part.
    pub fn date(&self) -> Date {
        match self {
            Self::Date(date) => *date,
            Self::DateTime(dt) => dt.local.date,
        }
    }
}

impl fmt::Display for DateOrDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Date(date) => date.fmt(f),
            Self::DateTime(dt) => dt.fmt(f),
        }
    }
}

/// A duration (RFC 5545 §3.3.6): nominal days, which follow the wall
/// clock across daylight saving changes, and exact seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct Duration {
    /// Whether it points backwards.
    pub negative: bool,
    /// Nominal days, weeks counted as seven.
    pub days: u32,
    /// Exact seconds (hours, minutes and seconds).
    pub seconds: u32,
}

impl Duration {
    /// Parses `dur-value`: `[+/-]P` then weeks, or days and/or a time
    /// part (`T` with hours, minutes and/or seconds, in order and without
    /// gaps, as the grammar has them).
    pub fn parse(text: &str) -> Result<Self, InvalidValue> {
        let (negative, rest) = match text.as_bytes().first() {
            Some(b'-') => (true, &text[1..]),
            Some(b'+') => (false, &text[1..]),
            _ => (false, text),
        };
        let rest = rest.strip_prefix('P').ok_or(InvalidValue)?;
        let mut duration = Self {
            negative,
            ..Self::default()
        };
        let number = |s: &str| -> Result<u32, InvalidValue> {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(InvalidValue);
            }
            s.parse().map_err(|_| InvalidValue)
        };
        if let Some(weeks) = rest.strip_suffix('W') {
            duration.days = number(weeks)?.checked_mul(7).ok_or(InvalidValue)?;
            return Ok(duration);
        }
        let (date, time) = match rest.split_once('T') {
            Some((date, time)) => (date, Some(time)),
            None => (rest, None),
        };
        if !date.is_empty() {
            duration.days = number(date.strip_suffix('D').ok_or(InvalidValue)?)?;
        } else if time.is_none() {
            return Err(InvalidValue);
        }
        if let Some(mut time) = time {
            // dur-hour / dur-minute / dur-second, each continuing with the
            // next unit only.
            let mut seconds: u64 = 0;
            let mut next_units: &[(char, u64)] = &[('H', 3600), ('M', 60), ('S', 1)];
            let mut any = false;
            while !time.is_empty() {
                let end = time
                    .find(|c: char| !c.is_ascii_digit())
                    .ok_or(InvalidValue)?;
                let unit = time[end..].chars().next().ok_or(InvalidValue)?;
                let position = next_units
                    .iter()
                    .position(|(u, _)| *u == unit)
                    .ok_or(InvalidValue)?;
                // H must be followed by M only, M by S only.
                if any && position != 0 {
                    return Err(InvalidValue);
                }
                let value = u64::from(number(&time[..end])?);
                seconds = seconds
                    .checked_add(
                        value
                            .checked_mul(next_units[position].1)
                            .ok_or(InvalidValue)?,
                    )
                    .ok_or(InvalidValue)?;
                next_units = &next_units[position + 1..];
                time = &time[end + 1..];
                any = true;
            }
            if !any {
                return Err(InvalidValue);
            }
            duration.seconds = u32::try_from(seconds).map_err(|_| InvalidValue)?;
        }
        Ok(duration)
    }

    /// The duration in seconds with days of 24 hours, as for a span in
    /// UTC or floating time; negative when it points backwards.
    pub fn as_seconds(self) -> i64 {
        let total = i64::from(self.days) * DAY + i64::from(self.seconds);
        if self.negative { -total } else { total }
    }

    /// `start` moved by [`as_seconds`](Self::as_seconds), on one clock
    /// (UTC or floating time), where nominal days are 24 hours. In a zone
    /// with daylight saving changes, nominal days move the wall clock and
    /// seconds the instant; the recurrence and time zone code does that.
    pub fn add_to(self, start: LocalDateTime) -> Option<LocalDateTime> {
        LocalDateTime::from_seconds(start.seconds().checked_add(self.as_seconds())?)
    }
}

impl fmt::Display for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negative {
            f.write_str("-")?;
        }
        f.write_str("P")?;
        if self.days != 0 && self.days.is_multiple_of(7) && self.seconds == 0 {
            return write!(f, "{}W", self.days / 7);
        }
        if self.days != 0 || self.seconds == 0 {
            write!(f, "{}D", self.days)?;
        }
        if self.seconds != 0 {
            let (h, m, s) = (
                self.seconds / 3600,
                self.seconds / 60 % 60,
                self.seconds % 60,
            );
            f.write_str("T")?;
            // Write every unit from the first non-zero one, so that the
            // grammar's order holds.
            if h != 0 {
                write!(f, "{h}H{m}M{s}S")?;
            } else if m != 0 {
                write!(f, "{m}M{s}S")?;
            } else {
                write!(f, "{s}S")?;
            }
        }
        Ok(())
    }
}

/// The end of a period.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PeriodEnd {
    /// An explicit end.
    End(DateTime),
    /// A positive duration from the start.
    Duration(Duration),
}

/// A period of time (RFC 5545 §3.3.9).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Period {
    /// The start.
    pub start: DateTime,
    /// The end, or the duration.
    pub end: PeriodEnd,
}

impl Period {
    /// Parses `period`; `tzid` applies to both date-times.
    pub fn parse(text: &str, tzid: Option<&str>) -> Result<Self, InvalidValue> {
        Self::parse_in(text, &Zone::of_tzid(tzid))
    }

    /// Parses `period` with both date-times in `zone`, shared (see
    /// [`DateTime::parse_in`]).
    pub fn parse_in(text: &str, zone: &Zone) -> Result<Self, InvalidValue> {
        let (start, end) = text.split_once('/').ok_or(InvalidValue)?;
        let start = DateTime::parse_in(start, zone)?;
        let end = if end.starts_with(['P', '+', '-']) {
            let duration = Duration::parse(end)?;
            if duration.negative {
                return Err(InvalidValue);
            }
            PeriodEnd::Duration(duration)
        } else {
            PeriodEnd::End(DateTime::parse_in(end, zone)?)
        };
        Ok(Self { start, end })
    }
}

impl fmt::Display for Period {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.end {
            PeriodEnd::End(end) => write!(f, "{}/{}", self.start, end),
            PeriodEnd::Duration(duration) => write!(f, "{}/{}", self.start, duration),
        }
    }
}

/// A UTC offset (RFC 5545 §3.3.14), in seconds east of UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcOffset(pub i32);

impl UtcOffset {
    /// Parses `utc-offset`: a sign, `HHMM` and optional `SS`. `-0000`,
    /// which the grammar forbids, is read as zero, as producers write it.
    pub fn parse(text: &str) -> Result<Self, InvalidValue> {
        if !text.is_ascii() {
            return Err(InvalidValue);
        }
        let (sign, rest) = match text.as_bytes().first() {
            Some(b'+') => (1, &text[1..]),
            Some(b'-') => (-1, &text[1..]),
            _ => return Err(InvalidValue),
        };
        let (hours, minutes, seconds) = match rest.len() {
            4 => (digits(&rest[..2], 2)?, digits(&rest[2..], 2)?, 0),
            6 => (
                digits(&rest[..2], 2)?,
                digits(&rest[2..4], 2)?,
                digits(&rest[4..], 2)?,
            ),
            _ => return Err(InvalidValue),
        };
        if hours > 23 || minutes > 59 || seconds > 59 {
            return Err(InvalidValue);
        }
        Ok(Self(sign * (hours * 3600 + minutes * 60 + seconds) as i32))
    }
}

impl fmt::Display for UtcOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.0 < 0 { '-' } else { '+' };
        let abs = self.0.unsigned_abs();
        write!(f, "{sign}{:02}{:02}", abs / 3600, abs / 60 % 60)?;
        if !abs.is_multiple_of(60) {
            write!(f, "{:02}", abs % 60)?;
        }
        Ok(())
    }
}

/// Decodes a `TEXT` value (RFC 5545 §3.3.11): `\\`, `\;`, `\,` and `\n`
/// or `\N`. A backslash before anything else is kept, as is a lone one at
/// the end.
pub fn unescape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.peek() {
                Some('n' | 'N') => {
                    out.push('\n');
                    chars.next();
                    continue;
                }
                Some(&e @ ('\\' | ';' | ',')) => {
                    out.push(e);
                    chars.next();
                    continue;
                }
                _ => {}
            }
        }
        out.push(c);
    }
    out
}

/// Encodes a `TEXT` value: backslashes, semicolons, commas and line
/// breaks escaped; carriage returns before line breaks dropped.
pub fn escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            '\r' if chars.peek() == Some(&'\n') => {}
            '\r' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// Splits a list value at the commas that are not escaped (RFC 5545
/// §3.1.1), without decoding the parts.
pub fn split_list(value: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (i, c) in value.char_indices() {
        match c {
            '\\' if !escaped => escaped = true,
            ',' if !escaped => {
                parts.push(&value[start..i]);
                start = i + 1;
            }
            _ => escaped = false,
        }
    }
    parts.push(&value[start..]);
    parts
}
