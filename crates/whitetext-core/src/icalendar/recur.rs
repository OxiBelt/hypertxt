//! Recurrence rules (RFC 5545 §3.3.10, §3.8.5.3): the `RECUR` value of
//! `RRULE` and its expansion into occurrence start times.
//!
//! [`Recur::parse`] reads a rule strictly: rule parts in any order, each
//! at most once, `FREQ` required, `COUNT` and `UNTIL` not both, every value
//! within the range of the grammar, and the combinations that the table of
//! §3.3.10 marks "N/A" refused (`BYWEEKNO` outside `YEARLY`, `BYYEARDAY`
//! with `DAILY`, `WEEKLY` or `MONTHLY`, `BYMONTHDAY` with `WEEKLY`,
//! numbered `BYDAY` outside `MONTHLY` and `YEARLY` or with `BYWEEKNO`,
//! `BYSETPOS` without another `BYxxx` part). Names and enumerated values
//! are case-insensitive (§2). Unknown rule parts are refused, among them
//! `RSCALE` and `SKIP` of RFC 7529, which are not supported. One trailing
//! `;` after the last part (`FREQ=DAILY;`), common in real data, is
//! accepted; an empty part elsewhere is not. Writing
//! ([`Display`](fmt::Display)) puts `FREQ` first and the other parts in a
//! fixed order, without a trailing `;`; parsing what it writes gives the
//! same rule.
//!
//! [`Recur::occurrences`] expands a rule on the wall clock of `DTSTART`
//! (see [`Occurrences`]). A `YEARLY` rule with `BYWEEKNO` takes the
//! calendar year as its period, and `BYSECOND=60` generates nothing (see
//! [`Occurrences`]).

mod expand;

use alloc::vec::Vec;
use core::fmt;

pub use expand::{Budget, Occurrences};

use super::value::{Date, DateOrDateTime, DateTime, InvalidValue};

/// The `FREQ` rule part: the unit of the rule's intervals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Frequency {
    /// `SECONDLY`.
    Secondly,
    /// `MINUTELY`.
    Minutely,
    /// `HOURLY`.
    Hourly,
    /// `DAILY`.
    Daily,
    /// `WEEKLY`.
    Weekly,
    /// `MONTHLY`.
    Monthly,
    /// `YEARLY`.
    Yearly,
}

impl Frequency {
    const ALL: [(Self, &'static str); 7] = [
        (Self::Secondly, "SECONDLY"),
        (Self::Minutely, "MINUTELY"),
        (Self::Hourly, "HOURLY"),
        (Self::Daily, "DAILY"),
        (Self::Weekly, "WEEKLY"),
        (Self::Monthly, "MONTHLY"),
        (Self::Yearly, "YEARLY"),
    ];

    /// The name, as written in a rule.
    pub fn as_str(self) -> &'static str {
        Self::ALL[self as usize].1
    }

    fn parse(text: &str) -> Result<Self, InvalidValue> {
        Self::ALL
            .iter()
            .find(|(_, name)| name.eq_ignore_ascii_case(text))
            .map(|(f, _)| *f)
            .ok_or(InvalidValue)
    }
}

/// A day of the week, numbered as [`Date::weekday`]: Monday is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Weekday {
    /// `MO`.
    Monday,
    /// `TU`.
    Tuesday,
    /// `WE`.
    Wednesday,
    /// `TH`.
    Thursday,
    /// `FR`.
    Friday,
    /// `SA`.
    Saturday,
    /// `SU`.
    Sunday,
}

impl Weekday {
    const ALL: [(Self, &'static str); 7] = [
        (Self::Monday, "MO"),
        (Self::Tuesday, "TU"),
        (Self::Wednesday, "WE"),
        (Self::Thursday, "TH"),
        (Self::Friday, "FR"),
        (Self::Saturday, "SA"),
        (Self::Sunday, "SU"),
    ];

    /// The day numbered `index` (0 for Monday to 6 for Sunday).
    pub fn from_index(index: u8) -> Option<Self> {
        Self::ALL.get(usize::from(index)).map(|(day, _)| *day)
    }

    /// The number of the day, 0 for Monday to 6 for Sunday.
    pub fn index(self) -> u8 {
        self as u8
    }

    /// The day of `date`.
    pub fn of(date: Date) -> Self {
        Self::ALL[usize::from(date.weekday() % 7)].0
    }

    /// The two-letter code, as written in a rule.
    pub fn as_str(self) -> &'static str {
        Self::ALL[self as usize].1
    }

    fn parse(text: &str) -> Result<Self, InvalidValue> {
        Self::ALL
            .iter()
            .find(|(_, code)| code.eq_ignore_ascii_case(text))
            .map(|(day, _)| *day)
            .ok_or(InvalidValue)
    }
}

/// An item of `BYDAY`: a day of the week, optionally numbered within the
/// month or year (`1MO` the first Monday, `-1SU` the last Sunday).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WeekdayNum {
    /// The number, 1 to 53 or -53 to -1, if any.
    pub ordinal: Option<i8>,
    /// The day of the week.
    pub weekday: Weekday,
}

impl fmt::Display for WeekdayNum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(n) = self.ordinal {
            write!(f, "{n}")?;
        }
        f.write_str(self.weekday.as_str())
    }
}

/// A recurrence rule, the `RECUR` value (RFC 5545 §3.3.10).
///
/// The fields are public so that rules can be built in code; a rule built
/// so is not checked, and its expansion ignores values out of range and
/// takes an `INTERVAL` of 0 as 1.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Recur {
    /// `FREQ`.
    pub frequency: Frequency,
    /// `UNTIL`: the inclusive end, a date or date-time.
    pub until: Option<DateOrDateTime>,
    /// `COUNT`: the number of occurrences, `DTSTART` included.
    pub count: Option<u32>,
    /// `INTERVAL`, if written; see [`interval`](Self::interval).
    pub interval: Option<u32>,
    /// `BYSECOND`, 0 to 60; 60 is read and written but generates no
    /// occurrence.
    pub by_second: Vec<u8>,
    /// `BYMINUTE`, 0 to 59.
    pub by_minute: Vec<u8>,
    /// `BYHOUR`, 0 to 23.
    pub by_hour: Vec<u8>,
    /// `BYDAY`.
    pub by_day: Vec<WeekdayNum>,
    /// `BYMONTHDAY`, 1 to 31 or -31 to -1.
    pub by_month_day: Vec<i8>,
    /// `BYYEARDAY`, 1 to 366 or -366 to -1.
    pub by_year_day: Vec<i16>,
    /// `BYWEEKNO`, 1 to 53 or -53 to -1.
    pub by_week_no: Vec<i8>,
    /// `BYMONTH`, 1 to 12.
    pub by_month: Vec<u8>,
    /// `BYSETPOS`, 1 to 366 or -366 to -1.
    pub by_set_pos: Vec<i16>,
    /// `WKST`, if written; see [`week_start`](Self::week_start).
    pub week_start: Option<Weekday>,
}

/// The rule parts, in the order they are written, each with its bit in
/// the set of parts seen.
const PARTS: [&str; 14] = [
    "FREQ",
    "UNTIL",
    "COUNT",
    "INTERVAL",
    "BYSECOND",
    "BYMINUTE",
    "BYHOUR",
    "BYDAY",
    "BYMONTHDAY",
    "BYYEARDAY",
    "BYWEEKNO",
    "BYMONTH",
    "BYSETPOS",
    "WKST",
];

/// Parses 1 to `max` ASCII digits.
fn unsigned(text: &str, max: usize) -> Result<u32, InvalidValue> {
    if text.is_empty() || text.len() > max || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidValue);
    }
    text.parse().map_err(|_| InvalidValue)
}

/// Parses an optional sign and 1 to `max` digits, the magnitude within
/// `low..=high`.
fn signed(text: &str, max: usize, low: u32, high: u32) -> Result<i32, InvalidValue> {
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let n = unsigned(digits, max)?;
    if n < low || n > high {
        return Err(InvalidValue);
    }
    let n = n as i32;
    Ok(if negative { -n } else { n })
}

/// Parses a comma-separated list of at least one item.
fn list<T>(
    value: &str,
    item: impl Fn(&str) -> Result<T, InvalidValue>,
) -> Result<Vec<T>, InvalidValue> {
    value.split(',').map(item).collect()
}

fn small(text: &str, high: u32) -> Result<u8, InvalidValue> {
    let n = unsigned(text, 2)?;
    if n > high {
        return Err(InvalidValue);
    }
    Ok(n as u8)
}

fn weekday_num(text: &str) -> Result<WeekdayNum, InvalidValue> {
    let split = text.len().checked_sub(2).ok_or(InvalidValue)?;
    if !text.is_char_boundary(split) {
        return Err(InvalidValue);
    }
    let (number, day) = text.split_at(split);
    let weekday = Weekday::parse(day)?;
    let ordinal = if number.is_empty() {
        None
    } else {
        Some(signed(number, 2, 1, 53)? as i8)
    };
    Ok(WeekdayNum { ordinal, weekday })
}

impl Recur {
    /// A rule of `frequency` with no other parts.
    pub fn new(frequency: Frequency) -> Self {
        Self {
            frequency,
            until: None,
            count: None,
            interval: None,
            by_second: Vec::new(),
            by_minute: Vec::new(),
            by_hour: Vec::new(),
            by_day: Vec::new(),
            by_month_day: Vec::new(),
            by_year_day: Vec::new(),
            by_week_no: Vec::new(),
            by_month: Vec::new(),
            by_set_pos: Vec::new(),
            week_start: None,
        }
    }

    /// The interval, 1 when not written.
    pub fn interval(&self) -> u32 {
        self.interval.unwrap_or(1).max(1)
    }

    /// The first day of the week, Monday when not written.
    pub fn week_start(&self) -> Weekday {
        self.week_start.unwrap_or(Weekday::Monday)
    }

    /// Parses a `RECUR` value strictly (see the [module](self)).
    pub fn parse(text: &str) -> Result<Self, InvalidValue> {
        let mut frequency = None;
        let mut rule = Self::new(Frequency::Yearly);
        let mut seen = 0u16;
        let text = text.strip_suffix(';').unwrap_or(text);
        for part in text.split(';') {
            let (name, value) = part.split_once('=').ok_or(InvalidValue)?;
            let index = PARTS
                .iter()
                .position(|p| p.eq_ignore_ascii_case(name))
                .ok_or(InvalidValue)?;
            if seen & (1 << index) != 0 {
                return Err(InvalidValue);
            }
            seen |= 1 << index;
            match index {
                0 => frequency = Some(Frequency::parse(value)?),
                1 => {
                    rule.until = Some(if value.len() == 8 {
                        DateOrDateTime::Date(Date::parse(value)?)
                    } else {
                        DateOrDateTime::DateTime(DateTime::parse(value, None)?)
                    });
                }
                2 => {
                    let count = unsigned(value, 10)?;
                    if count == 0 {
                        return Err(InvalidValue);
                    }
                    rule.count = Some(count);
                }
                3 => {
                    let interval = unsigned(value, 10)?;
                    if interval == 0 {
                        return Err(InvalidValue);
                    }
                    rule.interval = Some(interval);
                }
                4 => rule.by_second = list(value, |v| small(v, 60))?,
                5 => rule.by_minute = list(value, |v| small(v, 59))?,
                6 => rule.by_hour = list(value, |v| small(v, 23))?,
                7 => rule.by_day = list(value, weekday_num)?,
                8 => rule.by_month_day = list(value, |v| Ok(signed(v, 2, 1, 31)? as i8))?,
                9 => rule.by_year_day = list(value, |v| Ok(signed(v, 3, 1, 366)? as i16))?,
                10 => rule.by_week_no = list(value, |v| Ok(signed(v, 2, 1, 53)? as i8))?,
                11 => {
                    rule.by_month = list(value, |v| {
                        let month = small(v, 12)?;
                        if month == 0 {
                            return Err(InvalidValue);
                        }
                        Ok(month)
                    })?;
                }
                12 => rule.by_set_pos = list(value, |v| Ok(signed(v, 3, 1, 366)? as i16))?,
                _ => rule.week_start = Some(Weekday::parse(value)?),
            }
        }
        rule.frequency = frequency.ok_or(InvalidValue)?;
        rule.check()?;
        Ok(rule)
    }

    /// Refuses the combinations that RFC 5545 forbids.
    fn check(&self) -> Result<(), InvalidValue> {
        use Frequency::{Daily, Monthly, Weekly, Yearly};
        let f = self.frequency;
        let numbered = self.by_day.iter().any(|d| d.ordinal.is_some());
        let refused = (self.count.is_some() && self.until.is_some())
            || (!self.by_week_no.is_empty() && f != Yearly)
            || (!self.by_year_day.is_empty() && matches!(f, Daily | Weekly | Monthly))
            || (!self.by_month_day.is_empty() && f == Weekly)
            || (numbered && !matches!(f, Monthly | Yearly))
            || (numbered && !self.by_week_no.is_empty())
            || (!self.by_set_pos.is_empty() && !self.has_by_parts());
        if refused { Err(InvalidValue) } else { Ok(()) }
    }

    /// Whether a `BYxxx` part other than `BYSETPOS` is present.
    fn has_by_parts(&self) -> bool {
        !(self.by_second.is_empty()
            && self.by_minute.is_empty()
            && self.by_hour.is_empty()
            && self.by_day.is_empty()
            && self.by_month_day.is_empty()
            && self.by_year_day.is_empty()
            && self.by_week_no.is_empty()
            && self.by_month.is_empty())
    }
}

/// Writes `name=` and a comma-separated list, if not empty.
fn write_list<T: fmt::Display>(f: &mut fmt::Formatter<'_>, name: &str, items: &[T]) -> fmt::Result {
    for (i, item) in items.iter().enumerate() {
        if i == 0 {
            write!(f, ";{name}=")?;
        } else {
            f.write_str(",")?;
        }
        write!(f, "{item}")?;
    }
    Ok(())
}

impl fmt::Display for Recur {
    /// The `RECUR` value, `FREQ` first. An `UNTIL` built in code with a
    /// `TZID` zone is written as floating time.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FREQ={}", self.frequency.as_str())?;
        if let Some(until) = &self.until {
            write!(f, ";UNTIL={until}")?;
        }
        if let Some(count) = self.count {
            write!(f, ";COUNT={count}")?;
        }
        if let Some(interval) = self.interval {
            write!(f, ";INTERVAL={interval}")?;
        }
        write_list(f, "BYSECOND", &self.by_second)?;
        write_list(f, "BYMINUTE", &self.by_minute)?;
        write_list(f, "BYHOUR", &self.by_hour)?;
        write_list(f, "BYDAY", &self.by_day)?;
        write_list(f, "BYMONTHDAY", &self.by_month_day)?;
        write_list(f, "BYYEARDAY", &self.by_year_day)?;
        write_list(f, "BYWEEKNO", &self.by_week_no)?;
        write_list(f, "BYMONTH", &self.by_month)?;
        write_list(f, "BYSETPOS", &self.by_set_pos)?;
        if let Some(day) = self.week_start {
            write!(f, ";WKST={}", day.as_str())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod rfc_tests;
#[cfg(test)]
mod tests;
