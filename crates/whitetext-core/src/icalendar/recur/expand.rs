//! The expansion of a recurrence rule into occurrence start times.
//!
//! The rule is evaluated one interval ("period") at a time: a year, a
//! month, a week (starting on `WKST`), a day, an hour, a minute or a
//! second, every `INTERVAL`th one from the period of `DTSTART`. The
//! candidates of a period are the days of the period that pass the
//! day-level `BYxxx` parts, each at the times that the `BYHOUR`,
//! `BYMINUTE` and `BYSECOND` parts give. A part of a unit at least as long
//! as the frequency limits (it filters the period's own day or time); one
//! of a shorter unit expands (it lists values within the period); a unit
//! that no part names takes its value from `DTSTART`, as the table of
//! RFC 5545 §3.3.10 has it. The candidates form a product of sorted
//! lists, so they come in order, `BYSETPOS` picks positions in it, and
//! positions before a bound are skipped by binary search. A period that
//! starts after the upper bound or `UNTIL` ends the expansion without
//! being built, so that a rule that no longer matches stops there.
//! See [`Occurrences`] for the period of `YEARLY` rules with `BYWEEKNO`
//! and for `BYSECOND=60`.

use alloc::vec::Vec;

use super::{Frequency, Recur};
use crate::icalendar::value::{
    DAY, Date, DateOrDateTime, LocalDateTime, Time, days_in_month, is_leap,
};

/// Bounds on the work of an expansion, so that rules that match nothing
/// (`FREQ=SECONDLY;BYMONTH=2;BYMONTHDAY=30`) or match very often end.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Budget {
    /// The most occurrences produced.
    pub max_instances: usize,
    /// The most steps: periods of the rule visited, days of a period
    /// examined and candidates examined. An instance expansion
    /// ([`expand_instances`](crate::icalendar::expand_instances)) also
    /// counts its time zone work here, and shares the steps among all its
    /// rules.
    pub max_steps: usize,
}

impl Budget {
    /// 100 000 occurrences and 1 000 000 steps.
    pub const DEFAULT: Self = Self {
        max_instances: 100_000,
        max_steps: 1_000_000,
    };
}

impl Default for Budget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A set of small numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Bits([u64; 6]);

impl Bits {
    fn set(&mut self, n: i64) {
        if let Ok(n) = usize::try_from(n)
            && let Some(word) = self.0.get_mut(n / 64)
        {
            *word |= 1 << (n % 64);
        }
    }

    fn has(&self, n: i64) -> bool {
        usize::try_from(n)
            .ok()
            .and_then(|n| self.0.get(n / 64).map(|word| (word >> (n % 64)) & 1 == 1))
            .unwrap_or(false)
    }

    fn of(values: impl IntoIterator<Item = i64>) -> Self {
        let mut bits = Self::default();
        for value in values {
            bits.set(value);
        }
        bits
    }

    fn list(&self, max: i64) -> Vec<u8> {
        (0..=max)
            .filter(|n| self.has(*n))
            .map(|n| n as u8)
            .collect()
    }
}

/// Values counted from the start (positive) or from the end (negative).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Signed {
    from_start: Bits,
    from_end: Bits,
}

impl Signed {
    fn of(values: impl IntoIterator<Item = i64>) -> Self {
        let mut set = Self::default();
        for value in values {
            if value > 0 {
                set.from_start.set(value);
            } else {
                set.from_end.set(-value);
            }
        }
        set
    }

    fn matches(&self, from_start: i64, from_end: i64) -> bool {
        self.from_start.has(from_start) || self.from_end.has(from_end)
    }
}

/// `BYDAY`: plain days of the week and numbered ones.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Weekdays {
    plain: Bits,
    numbered: [Signed; 7],
}

/// The rule, prepared for one `DTSTART`.
#[derive(Clone, Debug)]
struct Plan {
    frequency: Frequency,
    months: Option<Bits>,
    by_month: bool,
    week_nos: Option<Signed>,
    year_days: Option<Signed>,
    month_days: Option<Signed>,
    weekdays: Option<Weekdays>,
    /// Allowed hours, minutes and seconds: filters for the units at least
    /// as long as the frequency, values for the others.
    hours: Bits,
    minutes: Bits,
    seconds: Bits,
    hour_list: Vec<u8>,
    minute_list: Vec<u8>,
    second_list: Vec<u8>,
    set_pos: Vec<i16>,
    week_start: i64,
}

impl Plan {
    fn new(rule: &Recur, start: LocalDateTime, date: bool) -> Self {
        use Frequency::{Minutely, Monthly, Secondly, Weekly, Yearly};
        let frequency = rule.frequency;
        let day = start.date;
        let mut months = (!rule.by_month.is_empty())
            .then(|| Bits::of(rule.by_month.iter().map(|&m| i64::from(m))));
        let week_nos = (!rule.by_week_no.is_empty())
            .then(|| Signed::of(rule.by_week_no.iter().map(|&n| i64::from(n))));
        let year_days = (!rule.by_year_day.is_empty())
            .then(|| Signed::of(rule.by_year_day.iter().map(|&n| i64::from(n))));
        let mut month_days = (!rule.by_month_day.is_empty())
            .then(|| Signed::of(rule.by_month_day.iter().map(|&n| i64::from(n))));
        let mut weekdays = (!rule.by_day.is_empty()).then(|| {
            let mut set = Weekdays::default();
            for item in &rule.by_day {
                let index = usize::from(item.weekday.index());
                match item.ordinal {
                    None => set.plain.set(index as i64),
                    Some(n) => {
                        if let Some(numbered) = set.numbered.get_mut(index) {
                            let n = i64::from(n);
                            if n > 0 {
                                numbered.from_start.set(n);
                            } else {
                                numbered.from_end.set(-n);
                            }
                        }
                    }
                }
            }
            set
        });
        let own_weekday = || Weekdays {
            plain: Bits::of([i64::from(day.weekday())]),
            numbered: [Signed::default(); 7],
        };
        let day_parts =
            week_nos.is_some() || year_days.is_some() || month_days.is_some() || weekdays.is_some();
        match frequency {
            Yearly if !day_parts => {
                months.get_or_insert_with(|| Bits::of([i64::from(day.month())]));
                month_days = Some(Signed::of([i64::from(day.day())]));
            }
            Yearly if week_nos.is_some() && year_days.is_none() && month_days.is_none() => {
                weekdays.get_or_insert_with(own_weekday);
            }
            Monthly if month_days.is_none() && weekdays.is_none() => {
                month_days = Some(Signed::of([i64::from(day.day())]));
            }
            Weekly => {
                weekdays.get_or_insert_with(own_weekday);
            }
            _ => {}
        }
        let unit = |list: &[u8], max: i64, fixed: bool, own: u8| {
            if date {
                Bits::of([0])
            } else if !list.is_empty() {
                Bits::of(list.iter().map(|&v| i64::from(v)).filter(|v| *v <= max))
            } else if fixed {
                Bits::of(0..=max)
            } else {
                Bits::of([i64::from(own)])
            }
        };
        let time = start.time;
        let hours = unit(
            &rule.by_hour,
            23,
            frequency <= Frequency::Hourly,
            time.hour(),
        );
        let minutes = unit(&rule.by_minute, 59, frequency <= Minutely, time.minute());
        // BYSECOND=60 is dropped (see Occurrences); DTSTART's own leap
        // second is kept.
        let seconds = unit(&rule.by_second, 59, frequency == Secondly, time.second());
        let mut set_pos: Vec<i16> = rule
            .by_set_pos
            .iter()
            .copied()
            .filter(|p| *p != 0 && (-366..=366).contains(p))
            .collect();
        set_pos.sort_unstable();
        set_pos.dedup();
        Self {
            frequency,
            months,
            by_month: !rule.by_month.is_empty(),
            week_nos,
            year_days,
            month_days,
            weekdays,
            hour_list: hours.list(23),
            minute_list: minutes.list(59),
            second_list: seconds.list(60),
            hours,
            minutes,
            seconds,
            set_pos,
            week_start: i64::from(rule.week_start().index()),
        }
    }

    /// Whether `date` (`day` days after 1970-01-01) passes the day-level
    /// parts.
    fn day_ok(&self, date: Date, day: i64) -> bool {
        let year = i64::from(date.year());
        let month = date.month();
        let dom = i64::from(date.day());
        let dim = i64::from(days_in_month(year, month));
        if self.months.is_some_and(|m| !m.has(i64::from(month))) {
            return false;
        }
        if let Some(week_nos) = &self.week_nos {
            let (week, weeks) = week_no(day, self.week_start);
            if !week_nos.matches(week, weeks - week + 1) {
                return false;
            }
        }
        if let Some(year_days) = &self.year_days {
            let ordinal = i64::from(date.ordinal());
            let length = if is_leap(year) { 366 } else { 365 };
            if !year_days.matches(ordinal, length - ordinal + 1) {
                return false;
            }
        }
        if self
            .month_days
            .is_some_and(|m| !m.matches(dom, dim - dom + 1))
        {
            return false;
        }
        if let Some(weekdays) = &self.weekdays {
            let weekday = weekday(day);
            if weekdays.plain.has(weekday) {
                return true;
            }
            let Some(numbered) = weekdays.numbered.get(weekday as usize) else {
                return false;
            };
            // Numbered days count within the month, or within the year for
            // a yearly rule without BYMONTH.
            let (first, last) = if self.frequency == Frequency::Yearly && !self.by_month {
                (days_from_civil(year, 1, 1), days_from_civil(year, 12, 31))
            } else {
                (day - dom + 1, day - dom + dim)
            };
            return numbered.matches((day - first) / 7 + 1, (last - day) / 7 + 1);
        }
        true
    }
}

/// Howard Hinnant's days_from_civil, for any year.
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The year of the day `days` after 1970-01-01 (Hinnant's
/// civil_from_days).
fn year_of(days: i64) -> i64 {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    yoe + era * 400 + i64::from(mp >= 10)
}

/// The first and last days that a [`Date`] holds.
const MIN_DAY: i64 = days_from_civil(0, 1, 1);
const MAX_DAY: i64 = days_from_civil(9999, 12, 31);

/// The day of the week, 0 for Monday.
fn weekday(days: i64) -> i64 {
    (days + 3).rem_euclid(7)
}

/// The first day of week 1 of `year`: the first week, starting on
/// `week_start`, with at least four days in the year (ISO 8601).
fn week_one(year: i64, week_start: i64) -> i64 {
    let jan1 = days_from_civil(year, 1, 1);
    let start = jan1 - (weekday(jan1) - week_start).rem_euclid(7);
    if start + 3 >= jan1 { start } else { start + 7 }
}

/// The week number of a day and the number of weeks of its week-year.
fn week_no(day: i64, week_start: i64) -> (i64, i64) {
    let start = day - (weekday(day) - week_start).rem_euclid(7);
    let year = year_of(start + 3);
    let first = week_one(year, week_start);
    (
        (start - first) / 7 + 1,
        (week_one(year + 1, week_start) - first) / 7,
    )
}

/// The first day of the month after the one of `date`.
fn next_month(date: Date) -> i64 {
    let (year, month) = (i64::from(date.year()), i64::from(date.month()));
    if month == 12 {
        days_from_civil(year + 1, 1, 1)
    } else {
        days_from_civil(year, month + 1, 1)
    }
}

/// What building a period gave.
enum Built {
    /// The rule has no period left before year 10000.
    Done,
    /// No candidates; continue with this period.
    Skip(i64),
    /// The candidates are ready, maybe none.
    Ready,
}

/// The occurrences of a rule: start times on the wall clock of `DTSTART`
/// (midnight for a `DATE`), in increasing order, without duplicates.
///
/// `DTSTART` comes first and counts toward `COUNT` even when the rule
/// does not match it (RFC 5545 §3.8.5.3). Dates that do not exist (the
/// 30th of February, a fifth Monday) are skipped, not moved. The rule is
/// evaluated on the wall clock: a time that a daylight saving change
/// skips or repeats is produced once, and the caller converts it (see
/// [`TimeZone::to_utc`](crate::icalendar::tz::TimeZone::to_utc)). With a
/// `DATE` `DTSTART`, `BYHOUR`, `BYMINUTE` and `BYSECOND` are ignored
/// (§3.3.10) and only midnight matches, so a sub-daily rule produces the
/// midnights it reaches.
///
/// `UNTIL` is inclusive and compared on the same wall clock: a date
/// includes its whole day, a date-time is taken as written. That is exact
/// when `DTSTART` and `UNTIL` share a clock (both floating, both UTC, both
/// dates); for a `DTSTART` with a `TZID` and a UTC `UNTIL`, convert the
/// `UNTIL` and pass it to [`with_until`](Self::with_until), or pass
/// `None` there and compare the converted occurrences.
///
/// A `YEARLY` rule with `BYWEEKNO` takes the calendar year as its period,
/// as python-dateutil does (RFC 5545 does not say): the numbered weeks
/// are those of the week-numbering year, but only their days within the
/// calendar year count, and `INTERVAL` counts calendar years. With
/// `DTSTART` 2024-01-01, `FREQ=YEARLY;INTERVAL=2;BYWEEKNO=1;BYDAY=MO`
/// gives 2024-01-01, 2024-12-30 (the Monday of week 1 of 2025), then
/// 2028-01-03. `BYSECOND=60` matches no second: a leap second reading is
/// the instant of the next minute's first second (leap seconds are not
/// counted), so it is not a distinct occurrence.
///
/// Iteration ends after the last occurrence, at year 9999, past the bounds
/// set with [`ending_at`](Self::ending_at), or when the [`Budget`] is
/// spent, which [`truncated`](Self::truncated) then reports.
#[derive(Clone, Debug)]
pub struct Occurrences {
    plan: Plan,
    start: LocalDateTime,
    /// The index of the first period: a year, a month number, a day or a
    /// second, by frequency.
    base: i64,
    /// The length of `INTERVAL` periods in the units of `base`.
    step: i64,
    until: Option<LocalDateTime>,
    lower: Option<LocalDateTime>,
    upper: Option<LocalDateTime>,
    count: Option<u32>,
    budget: Budget,
    produced: usize,
    steps: usize,
    counted: u64,
    next: i64,
    started: bool,
    done: bool,
    truncated: bool,
    days: Vec<Date>,
    hours: Vec<u8>,
    minutes: Vec<u8>,
    seconds: Vec<u8>,
    picks: Option<Vec<usize>>,
    cursor: usize,
    len: usize,
}

impl Recur {
    /// The occurrences of the rule from `dtstart`, the `DTSTART` value
    /// (its wall clock reading; for a `DATE`, midnight), with
    /// [`Budget::DEFAULT`].
    pub fn occurrences(&self, dtstart: &DateOrDateTime) -> Occurrences {
        let (start, date) = match dtstart {
            DateOrDateTime::Date(date) => (LocalDateTime::midnight(*date), true),
            DateOrDateTime::DateTime(dt) => (dt.local, false),
        };
        let plan = Plan::new(self, start, date);
        let interval = i64::from(self.interval());
        let time = start.time;
        let day = start.date.days();
        let hour_start = day * DAY + i64::from(time.hour()) * 3600;
        let (base, step) = match self.frequency {
            Frequency::Yearly => (i64::from(start.date.year()), interval),
            Frequency::Monthly => (
                i64::from(start.date.year()) * 12 + i64::from(start.date.month()) - 1,
                interval,
            ),
            Frequency::Weekly => (
                day - (weekday(day) - plan.week_start).rem_euclid(7),
                7 * interval,
            ),
            Frequency::Daily => (day, interval),
            Frequency::Hourly => (hour_start, 3600 * interval),
            Frequency::Minutely => (hour_start + i64::from(time.minute()) * 60, 60 * interval),
            Frequency::Secondly => (start.seconds(), interval),
        };
        let until = self.until.as_ref().map(|until| match until {
            DateOrDateTime::Date(date) => LocalDateTime {
                date: *date,
                time: Time::new(23, 59, 60).unwrap_or(Time::MIDNIGHT),
            },
            DateOrDateTime::DateTime(dt) => dt.local,
        });
        Occurrences {
            plan,
            start,
            base,
            step,
            until,
            lower: None,
            upper: None,
            count: self.count,
            budget: Budget::DEFAULT,
            produced: 0,
            steps: 0,
            counted: 0,
            next: 0,
            started: false,
            done: false,
            truncated: false,
            days: Vec::new(),
            hours: Vec::new(),
            minutes: Vec::new(),
            seconds: Vec::new(),
            picks: None,
            cursor: 0,
            len: 0,
        }
    }
}

impl Occurrences {
    /// Replaces the `UNTIL` bound by `until` on the wall clock of
    /// `DTSTART`, or removes it.
    pub fn with_until(mut self, until: Option<LocalDateTime>) -> Self {
        self.until = until;
        self
    }

    /// Produces only the occurrences at or after `lower`. They still count
    /// toward `COUNT`; without `COUNT`, the periods before `lower` are not
    /// visited at all.
    pub fn starting_at(mut self, lower: LocalDateTime) -> Self {
        self.lower = Some(lower);
        self
    }

    /// Ends the iteration at the first occurrence after `upper`.
    pub fn ending_at(mut self, upper: LocalDateTime) -> Self {
        self.upper = Some(upper);
        self
    }

    /// Sets the bounds on the work.
    pub fn with_budget(mut self, budget: Budget) -> Self {
        self.budget = budget;
        self
    }

    /// Whether the iteration ended because the [`Budget`] was spent,
    /// before the rule or the bounds ended it.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// The steps spent so far.
    pub fn steps(&self) -> usize {
        self.steps
    }

    /// Changes the most steps, counting those already spent, for a caller
    /// that shares one budget among several iterations.
    pub(crate) fn set_max_steps(&mut self, max_steps: usize) {
        self.budget.max_steps = max_steps;
    }

    /// Whether a period starting at the reading `seconds` is past the
    /// upper bound or `UNTIL`: its candidates are at or after its start.
    fn past(&self, seconds: i64) -> bool {
        let Some(start) = LocalDateTime::from_seconds(seconds) else {
            return false;
        };
        let after = |bound: Option<LocalDateTime>| bound.is_some_and(|b| start > b);
        after(self.upper) || after(self.until)
    }

    fn finish(&mut self) -> Option<LocalDateTime> {
        self.done = true;
        None
    }

    fn spend(&mut self, steps: usize) -> bool {
        self.steps = self.steps.saturating_add(steps);
        if self.steps > self.budget.max_steps {
            self.truncated = true;
            self.done = true;
            return false;
        }
        true
    }

    fn emit(&mut self, at: LocalDateTime) -> Option<LocalDateTime> {
        if self.produced >= self.budget.max_instances {
            self.truncated = true;
            return self.finish();
        }
        self.produced += 1;
        Some(at)
    }

    /// The index of the period that holds `at`, or the one before it.
    fn period_of(&self, at: LocalDateTime) -> i64 {
        let day = at.date.days();
        let unit = match self.plan.frequency {
            Frequency::Yearly => i64::from(at.date.year()),
            Frequency::Monthly => i64::from(at.date.year()) * 12 + i64::from(at.date.month()) - 1,
            Frequency::Weekly | Frequency::Daily => day,
            _ => day * DAY + at.time.seconds().min(DAY - 1),
        };
        (unit - self.base).div_euclid(self.step).max(0)
    }

    /// The first period at or after `unit` (in the units of `base`),
    /// after the period `k`.
    fn period_from(&self, unit: i64, k: i64) -> Built {
        let distance = unit - self.base;
        let next = distance.div_euclid(self.step) + i64::from(distance.rem_euclid(self.step) != 0);
        Built::Skip(next.max(k + 1))
    }

    fn build(&mut self, k: i64) -> Built {
        use Frequency::{Daily, Minutely, Monthly, Secondly, Weekly, Yearly};
        self.days.clear();
        self.hours.clear();
        self.minutes.clear();
        self.seconds.clear();
        self.picks = None;
        self.cursor = 0;
        self.len = 0;
        let Some(at) = k
            .checked_mul(self.step)
            .and_then(|offset| self.base.checked_add(offset))
        else {
            return Built::Done;
        };
        let frequency = self.plan.frequency;
        let mut scanned = 0;
        match frequency {
            Yearly | Monthly => {
                let (year, months) = if frequency == Yearly {
                    (at, 1..=12)
                } else {
                    let month = at.rem_euclid(12) + 1;
                    (at.div_euclid(12), month..=month)
                };
                if year > 9999 || self.past(days_from_civil(year, *months.start(), 1) * DAY) {
                    return Built::Done;
                }
                for month in months {
                    if self.plan.months.is_some_and(|m| !m.has(month)) {
                        continue;
                    }
                    let first = days_from_civil(year, month, 1);
                    for day in first..first + i64::from(days_in_month(year, month as u8)) {
                        scanned += 1;
                        if let Some(date) = Date::from_days(day)
                            && self.plan.day_ok(date, day)
                        {
                            self.days.push(date);
                        }
                    }
                }
            }
            Weekly | Daily => {
                if at > MAX_DAY || self.past(at * DAY) {
                    return Built::Done;
                }
                let length = if frequency == Weekly { 7 } else { 1 };
                for day in at.max(MIN_DAY)..(at + length).min(MAX_DAY + 1) {
                    scanned += 1;
                    let Some(date) = Date::from_days(day) else {
                        continue;
                    };
                    if frequency == Daily
                        && self
                            .plan
                            .months
                            .is_some_and(|m| !m.has(i64::from(date.month())))
                    {
                        return self.period_from(next_month(date), k);
                    }
                    if self.plan.day_ok(date, day) {
                        self.days.push(date);
                    }
                }
            }
            _ => {
                let day = at.div_euclid(DAY);
                if day > MAX_DAY || self.past(at) {
                    return Built::Done;
                }
                let Some(date) = Date::from_days(day) else {
                    return Built::Skip(k + 1);
                };
                if self
                    .plan
                    .months
                    .is_some_and(|m| !m.has(i64::from(date.month())))
                {
                    return self.period_from(next_month(date) * DAY, k);
                }
                if !self.plan.day_ok(date, day) {
                    return self.period_from((day + 1) * DAY, k);
                }
                let rest = at.rem_euclid(DAY);
                let (hour, minute, second) = (rest / 3600, rest / 60 % 60, rest % 60);
                let hour_start = day * DAY + hour * 3600;
                if !self.plan.hours.has(hour) {
                    return self.period_from(hour_start + 3600, k);
                }
                self.hours.push(hour as u8);
                if frequency <= Minutely {
                    if !self.plan.minutes.has(minute) {
                        return self.period_from(hour_start + (minute + 1) * 60, k);
                    }
                    self.minutes.push(minute as u8);
                }
                if frequency == Secondly {
                    if !self.plan.seconds.has(second) {
                        return Built::Skip(k + 1);
                    }
                    self.seconds.push(second as u8);
                }
                self.days.push(date);
            }
        }
        if !self.spend(scanned) {
            return Built::Done;
        }
        if self.hours.is_empty() {
            self.hours.extend_from_slice(&self.plan.hour_list);
        }
        if self.minutes.is_empty() {
            self.minutes.extend_from_slice(&self.plan.minute_list);
        }
        if self.seconds.is_empty() {
            self.seconds.extend_from_slice(&self.plan.second_list);
        }
        self.len = self.days.len() * self.hours.len() * self.minutes.len() * self.seconds.len();
        Built::Ready
    }

    /// The candidate at `index` of the current period.
    fn candidate(&self, index: usize) -> Option<LocalDateTime> {
        let (h, m, s) = (self.hours.len(), self.minutes.len(), self.seconds.len());
        let per_day = h.checked_mul(m)?.checked_mul(s)?;
        let date = *self.days.get(index.checked_div(per_day)?)?;
        let rest = index % per_day;
        let time = Time::new(
            *self.hours.get(rest / (m * s))?,
            *self.minutes.get(rest / s % m)?,
            *self.seconds.get(rest % s)?,
        )?;
        Some(LocalDateTime { date, time })
    }

    /// The first index whose candidate is after `at` (or at it, when not
    /// `strict`).
    fn first_index(&self, at: LocalDateTime, strict: bool) -> usize {
        let (mut low, mut high) = (0, self.len);
        while low < high {
            let middle = low + (high - low) / 2;
            let before = self
                .candidate(middle)
                .is_some_and(|c| if strict { c <= at } else { c < at });
            if before {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }

    /// Sets the cursor of a period just built.
    fn position(&mut self) {
        if !self.plan.set_pos.is_empty() {
            let len = self.len as i64;
            let mut picks: Vec<usize> = self
                .plan
                .set_pos
                .iter()
                .filter_map(|&p| {
                    let p = i64::from(p);
                    let index = if p > 0 { p - 1 } else { len + p };
                    (0..len).contains(&index).then_some(index as usize)
                })
                .collect();
            picks.sort_unstable();
            picks.dedup();
            self.len = picks.len();
            self.picks = Some(picks);
            return;
        }
        self.cursor = self.first_index(self.start, true);
        if let Some(lower) = self.lower {
            let first = self.first_index(lower, false);
            if first > self.cursor {
                self.counted = self.counted.saturating_add((first - self.cursor) as u64);
                self.cursor = first;
            }
        }
    }
}

impl Iterator for Occurrences {
    type Item = LocalDateTime;

    fn next(&mut self) -> Option<LocalDateTime> {
        if self.done {
            return None;
        }
        if !self.started {
            self.started = true;
            if self.count == Some(0) {
                return self.finish();
            }
            if self.count.is_none()
                && let Some(lower) = self.lower
            {
                self.next = self.period_of(lower);
            }
            self.counted = 1;
            if self.upper.is_some_and(|upper| self.start > upper) {
                return self.finish();
            }
            if self.lower.is_none_or(|lower| self.start >= lower) {
                return self.emit(self.start);
            }
        }
        loop {
            if self.count.is_some_and(|n| self.counted >= u64::from(n)) {
                return self.finish();
            }
            if self.cursor < self.len {
                if !self.spend(1) {
                    return None;
                }
                let index = match &self.picks {
                    Some(picks) => picks.get(self.cursor).copied(),
                    None => Some(self.cursor),
                };
                self.cursor += 1;
                let Some(at) = index.and_then(|i| self.candidate(i)) else {
                    continue;
                };
                if at <= self.start {
                    continue;
                }
                if self.until.is_some_and(|u| at > u) || self.upper.is_some_and(|u| at > u) {
                    return self.finish();
                }
                self.counted += 1;
                if self.lower.is_some_and(|lower| at < lower) {
                    continue;
                }
                return self.emit(at);
            }
            if !self.spend(1) {
                return None;
            }
            let k = self.next;
            match self.build(k) {
                Built::Done => return self.finish(),
                Built::Skip(next) => self.next = next,
                Built::Ready => {
                    self.next = k + 1;
                    self.position();
                }
            }
        }
    }
}
