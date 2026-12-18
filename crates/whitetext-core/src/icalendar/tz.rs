//! Time zones defined by `VTIMEZONE` components (RFC 5545 §3.6.5), and
//! the conversion of date-time values to UTC.
//!
//! A [`TimeZone`] holds the `STANDARD` and `DAYLIGHT` observances of a
//! `VTIMEZONE`. The offset in effect at an instant is the `TZOFFSETTO` of
//! the observance with the latest onset at or before it (of two at the
//! same instant, the later one written); before the first onset, the
//! `TZOFFSETFROM` of the earliest observance. A local time that a change
//! skips is read with the offset before the gap, so that it moves forward
//! by the gap, and one that a change repeats is read as its first
//! occurrence, the earlier instant (§3.3.5). The gap rule assumes that
//! two changes are further apart than the zone's [`TimeZone::spread`],
//! as in every real zone.
//!
//! The work is bounded whatever the `VTIMEZONE` says. Reading a zone
//! refuses ([`InvalidValue`]) a `TZID` longer than
//! [`TimeZone::MAX_TZID`], more than [`TimeZone::MAX_OBSERVANCES`]
//! observances, more than one `RRULE` in an observance (§3.6.5 says it
//! SHOULD NOT occur more than once), an `RRULE` more frequent than
//! `DAILY` (real zones use `YEARLY`) or with more than one `BYHOUR`,
//! `BYMINUTE` or `BYSECOND` value, so that a rule gives at most one onset
//! a day, and more than [`TimeZone::MAX_LISTED_ONSETS`] onsets given by
//! `DTSTART`, `RDATE` and `RRULE`s with `COUNT` (expanded when the zone
//! is read, within [`TimeZone::BUILD_STEPS`] steps).
//!
//! The onsets of the other rules are computed one calendar year at a
//! time, only for the years that a lookup needs, each year at most once
//! per conversion or per instance expansion, and every year and lookup
//! counts against a step budget: [`TimeZone::LOOKUP_STEPS`] for one
//! conversion through the methods here, the expansion's [`Budget`] in
//! [`expand_instances`](crate::icalendar::expand_instances). A year costs
//! one step and those of its rules, a lookup one step, and a lookup
//! passes the years computed already with one query per run of them, so
//! that the time spent is at most proportional to the steps (times a
//! logarithm). A year in which one observance's rule gives more than
//! [`TimeZone::MAX_YEAR_ONSETS`] onsets fails the lookups that need it, so
//! that the onsets kept are at most that many times the observances for
//! each year computed. A conversion that fails so, or whose budget runs
//! out, gives [`TzError::Exhausted`] (and the expansion is truncated),
//! never an offset found with part of the onsets.
//!
//! [`Timezones`] resolves the three forms of date-time values: UTC, local
//! time with a `TZID` (looked up among the zones it holds; an unknown
//! `TZID` gives [`TzError::UnknownTimeZone`]) and floating time (in a
//! default zone that the caller sets, such as the
//! `CALDAV:calendar-timezone` of RFC 4791 §5.2.2, and in UTC without
//! one). Dates are read as midnight in floating time. Instants are
//! seconds since 1970-01-01T00:00:00Z, leap seconds not counted.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use super::recur::{Budget, Frequency, Recur};
use super::value::{
    Date, DateOrDateTime, DateTime, InvalidValue, LocalDateTime, Time, UtcOffset, Zone,
};
use super::{Component, DateOrPeriod, Property};

/// The seconds of 0000-01-01T00:00:00 and 9999-12-31T23:59:59.
const FIRST_SECOND: i64 = -62_167_219_200;
const LAST_SECOND: i64 = 253_402_300_799;

/// The reading `seconds` after 1970-01-01T00:00:00, clamped to the years
/// 0 to 9999.
pub(crate) fn clamp_local(seconds: i64) -> LocalDateTime {
    LocalDateTime::from_seconds(seconds.clamp(FIRST_SECOND, LAST_SECOND))
        .unwrap_or(LocalDateTime::midnight(Date::MIN))
}

/// Midnight starting the year `year` (0 to 9999).
fn new_year(year: i64) -> LocalDateTime {
    let date = u16::try_from(year)
        .ok()
        .and_then(|year| Date::new(year, 1, 1))
        .unwrap_or(Date::MIN);
    LocalDateTime::midnight(date)
}

/// The step budget of a conversion ran out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Exhausted;

/// Steps spent against a most.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Meter {
    used: usize,
    max: usize,
}

impl Meter {
    pub(crate) fn new(max: usize) -> Self {
        Self { used: 0, max }
    }

    /// The steps left.
    pub(crate) fn remaining(&self) -> usize {
        self.max.saturating_sub(self.used)
    }

    /// Spends `steps`; fails once more than the most are spent.
    pub(crate) fn charge(&mut self, steps: usize) -> Result<(), Exhausted> {
        self.used = self.used.saturating_add(steps);
        if self.used > self.max {
            Err(Exhausted)
        } else {
            Ok(())
        }
    }
}

/// The rule onsets of one zone found so far: the years computed, as runs
/// of consecutive years, and the onsets by instant and observance index.
#[derive(Clone, Debug, Default)]
pub(crate) struct Onsets {
    /// The first year of each run, by its last year.
    runs: BTreeMap<i64, i64>,
    found: BTreeSet<(i64, usize)>,
    /// The iterations of [`TimeZone::latest`], which the steps bound.
    #[cfg(test)]
    visits: usize,
}

impl Onsets {
    /// The first year of the run of computed years that holds `year`.
    fn computed_from(&self, year: i64) -> Option<i64> {
        let (_, &first) = self.runs.range(year..).next()?;
        (first <= year).then_some(first)
    }

    /// Records `year` as computed, joining the runs next to it.
    fn insert_year(&mut self, year: i64) {
        let first = self.runs.remove(&(year - 1)).unwrap_or(year);
        let last = match self.runs.range(year + 1..).next() {
            Some((&last, &next)) if next == year + 1 => last,
            _ => year,
        };
        self.runs.insert(last, first);
    }
}

/// Whether an observance is standard or daylight saving time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObservanceKind {
    /// `STANDARD`.
    Standard,
    /// `DAYLIGHT`.
    Daylight,
}

/// A `STANDARD` or `DAYLIGHT` subcomponent: an offset from UTC and the
/// onsets from which it applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observance {
    /// Standard or daylight saving time.
    pub kind: ObservanceKind,
    /// `DTSTART`, the first onset, on the local clock in effect before
    /// it (with [`offset_from`](Self::offset_from)).
    pub start: LocalDateTime,
    /// `TZOFFSETFROM`, the offset before each onset.
    pub offset_from: UtcOffset,
    /// `TZOFFSETTO`, the offset from each onset.
    pub offset_to: UtcOffset,
    /// The `RRULE` of further onsets, if any.
    pub rule: Option<Recur>,
    /// The `RDATE` onsets, on the same clock as `start`.
    pub dates: Vec<LocalDateTime>,
    /// The `TZNAME`s.
    pub names: Vec<String>,
}

/// The only property named `name`; none or several are refused.
fn single<'a>(component: &'a Component, name: &'a str) -> Result<&'a Property, InvalidValue> {
    let mut found = component.properties_named(name);
    match (found.next(), found.next()) {
        (Some(property), None) => Ok(property),
        _ => Err(InvalidValue),
    }
}

impl Observance {
    /// Reads a `STANDARD` or `DAYLIGHT` subcomponent. `DTSTART`,
    /// `TZOFFSETFROM` and `TZOFFSETTO` are required once each; `DTSTART`
    /// and `RDATE` must be local times (or dates), and `RDATE` values in
    /// UTC are converted with `TZOFFSETFROM`. At most one `RRULE` is
    /// accepted, `DAILY` or less frequent and with at most one `BYHOUR`,
    /// `BYMINUTE` and `BYSECOND` value each, so at most one onset a day.
    pub fn from_component(component: &Component) -> Result<Self, InvalidValue> {
        let kind = match component.name.as_str() {
            "STANDARD" => ObservanceKind::Standard,
            "DAYLIGHT" => ObservanceKind::Daylight,
            _ => return Err(InvalidValue),
        };
        let start = match single(component, "DTSTART")?.date_or_date_time()? {
            DateOrDateTime::DateTime(DateTime {
                local,
                zone: Zone::Floating,
            }) => local,
            _ => return Err(InvalidValue),
        };
        let offset_from = single(component, "TZOFFSETFROM")?.utc_offset()?;
        let offset_to = single(component, "TZOFFSETTO")?.utc_offset()?;
        let mut rules = component.properties_named("RRULE");
        let rule = rules.next().map(|p| Recur::parse(&p.value)).transpose()?;
        let hostile = |r: &Recur| {
            r.frequency < Frequency::Daily
                || r.by_hour.len() > 1
                || r.by_minute.len() > 1
                || r.by_second.len() > 1
        };
        if rules.next().is_some() || rule.as_ref().is_some_and(hostile) {
            return Err(InvalidValue);
        }
        let mut dates = Vec::new();
        for property in component.properties_named("RDATE") {
            for item in property.date_list()? {
                dates.push(match item {
                    DateOrPeriod::Date(DateOrDateTime::Date(date)) => LocalDateTime::midnight(date),
                    DateOrPeriod::Date(DateOrDateTime::DateTime(dt)) => match dt.zone {
                        Zone::Floating => dt.local,
                        Zone::Utc => LocalDateTime::from_seconds(
                            dt.local.seconds() + i64::from(offset_from.0),
                        )
                        .ok_or(InvalidValue)?,
                        Zone::Tzid(_) => return Err(InvalidValue),
                    },
                    DateOrPeriod::Period(_) => return Err(InvalidValue),
                });
            }
        }
        let names = component
            .properties_named("TZNAME")
            .map(Property::text)
            .collect();
        Ok(Self {
            kind,
            start,
            offset_from,
            offset_to,
            rule,
            dates,
            names,
        })
    }

    /// `DTSTART` as a value.
    fn dtstart(&self) -> DateOrDateTime {
        DateOrDateTime::DateTime(DateTime {
            local: self.start,
            zone: Zone::Floating,
        })
    }

    /// The `UNTIL` of `rule` on this observance's clock.
    fn until_of(&self, rule: &Recur) -> Option<LocalDateTime> {
        match rule.until.as_ref()? {
            DateOrDateTime::Date(date) => Some(LocalDateTime {
                date: *date,
                time: Time::new(23, 59, 60).unwrap_or(Time::MIDNIGHT),
            }),
            DateOrDateTime::DateTime(dt) if dt.zone == Zone::Utc => Some(clamp_local(
                dt.local.seconds() + i64::from(self.offset_from.0),
            )),
            DateOrDateTime::DateTime(dt) => Some(dt.local),
        }
    }

    /// The instant of the onset `onset` on this observance's clock.
    fn instant(&self, onset: LocalDateTime) -> i64 {
        onset.seconds() - i64::from(self.offset_from.0)
    }
}

/// An observance whose rule is evaluated by year: its index and the first
/// and last years that the rule can reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ruled {
    index: usize,
    first: i64,
    last: i64,
}

/// A time zone: a `VTIMEZONE` (RFC 5545 §3.6.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeZone {
    tzid: String,
    observances: Vec<Observance>,
    /// The onsets of `DTSTART`, `RDATE` and `COUNT` rules: instant and
    /// observance index, sorted.
    listed: Vec<(i64, usize)>,
    /// The observances whose rule is evaluated by year.
    ruled: Vec<Ruled>,
    /// The smallest and largest `TZOFFSETFROM` of `ruled`.
    from_low: i64,
    from_high: i64,
    /// The offset before the first onset.
    initial: UtcOffset,
    /// The distinct offsets, in increasing order.
    offsets: Vec<i32>,
}

impl TimeZone {
    /// The most `STANDARD` and `DAYLIGHT` observances of a zone.
    pub const MAX_OBSERVANCES: usize = 256;
    /// The most onsets that `DTSTART`, `RDATE` and the `RRULE`s with
    /// `COUNT` of a zone give together.
    pub const MAX_LISTED_ONSETS: usize = 4096;
    /// The most steps (see [`Budget`]) to expand the `RRULE`s with `COUNT`
    /// of a zone when it is read.
    pub const BUILD_STEPS: usize = 200_000;
    /// The most onsets that the `RRULE` without `COUNT` of one observance
    /// gives in one calendar year; a lookup that needs a year with more
    /// fails as one past its budget does ([`TzError::Exhausted`]).
    pub const MAX_YEAR_ONSETS: usize = 64;
    /// The most steps of one conversion through [`offset_at`],
    /// [`to_local`], [`to_utc`] or the [`Timezones`] methods; a year of
    /// rule onsets costs its rules' steps and one more, a lookup one.
    ///
    /// [`offset_at`]: Self::offset_at
    /// [`to_local`]: Self::to_local
    /// [`to_utc`]: Self::to_utc
    pub const LOOKUP_STEPS: usize = 100_000;
    /// The longest `TZID`, in bytes once its escapes are decoded: longer
    /// than any real one (such as the Windows names of Outlook,
    /// `(UTC-05:00) Eastern Time (US & Canada)`), so that a `TZID`
    /// that values copy and lookups compare stays small.
    pub const MAX_TZID: usize = 1024;

    /// Reads a `VTIMEZONE`: one `TZID` of at most
    /// [`MAX_TZID`](Self::MAX_TZID) bytes and at least one observance,
    /// each well formed ([`Observance::from_component`]), within the
    /// limits of the [module](self). Other subcomponents are ignored.
    pub fn from_component(component: &Component) -> Result<Self, InvalidValue> {
        Self::from_component_metered(component, Self::BUILD_STEPS, &mut 0)
    }

    /// Reads a `VTIMEZONE` as [`from_component`](Self::from_component)
    /// does, its `RRULE`s with `COUNT` expanded within `max_steps` steps
    /// (at most [`BUILD_STEPS`](Self::BUILD_STEPS)), and adds the steps
    /// spent to `spent`, failed or not: more than `max_steps` spent is an
    /// expansion that ran out of them, so that a caller with less than
    /// [`BUILD_STEPS`](Self::BUILD_STEPS) left tells its own budget's end
    /// from a zone refused.
    pub(crate) fn from_component_metered(
        component: &Component,
        max_steps: usize,
        spent: &mut usize,
    ) -> Result<Self, InvalidValue> {
        if component.name != "VTIMEZONE" {
            return Err(InvalidValue);
        }
        // `TZID` is TEXT (§3.8.3.1), so its escapes are decoded to match
        // the `TZID` parameter values that refer to it.
        let tzid = super::unescape_text(&single(component, "TZID")?.value);
        if tzid.len() > Self::MAX_TZID {
            return Err(InvalidValue);
        }
        let mut observances = Vec::new();
        for child in &component.components {
            if child.name == "STANDARD" || child.name == "DAYLIGHT" {
                if observances.len() == Self::MAX_OBSERVANCES {
                    return Err(InvalidValue);
                }
                observances.push(Observance::from_component(child)?);
            }
        }
        Self::build(tzid, observances, max_steps.min(Self::BUILD_STEPS), spent)
    }

    /// Prepares the lookups of the observances, the `COUNT` rules
    /// expanded within `max_steps`, the steps spent added to `spent`.
    fn build(
        tzid: String,
        observances: Vec<Observance>,
        max_steps: usize,
        spent: &mut usize,
    ) -> Result<Self, InvalidValue> {
        let initial = observances
            .iter()
            .min_by_key(|o| o.instant(o.start))
            .ok_or(InvalidValue)?
            .offset_from;
        let mut listed = Vec::new();
        let mut ruled = Vec::new();
        let mut steps = 0usize;
        for (index, o) in observances.iter().enumerate() {
            let at = |onset| (o.instant(onset), index);
            listed.push(at(o.start));
            listed.extend(o.dates.iter().map(|&date| at(date)));
            if listed.len() > Self::MAX_LISTED_ONSETS {
                return Err(InvalidValue);
            }
            let Some(rule) = &o.rule else { continue };
            if rule.count.is_none() {
                let first = i64::from(o.start.date.year());
                let last = o.until_of(rule).map_or(9999, |u| i64::from(u.date.year()));
                if last >= first {
                    ruled.push(Ruled { index, first, last });
                }
                continue;
            }
            let mut occurrences = rule.occurrences(&o.dtstart()).with_budget(Budget {
                max_instances: Self::MAX_LISTED_ONSETS,
                max_steps: max_steps.saturating_sub(steps),
            });
            // The first occurrence is DTSTART, listed already.
            let mut over = false;
            for onset in occurrences.by_ref().skip(1) {
                listed.push(at(onset));
                if listed.len() > Self::MAX_LISTED_ONSETS {
                    over = true;
                    break;
                }
            }
            steps = steps.saturating_add(occurrences.steps());
            *spent = spent.saturating_add(occurrences.steps());
            if over || occurrences.truncated() {
                return Err(InvalidValue);
            }
        }
        listed.sort_unstable();
        listed.dedup();
        let froms = ruled
            .iter()
            .filter_map(|r| observances.get(r.index).map(|o| i64::from(o.offset_from.0)));
        let from_low = froms.clone().min().unwrap_or(0);
        let from_high = froms.max().unwrap_or(0);
        let mut offsets: Vec<i32> = observances
            .iter()
            .flat_map(|o| [o.offset_from.0, o.offset_to.0])
            .collect();
        offsets.sort_unstable();
        offsets.dedup();
        Ok(Self {
            tzid,
            observances,
            listed,
            ruled,
            from_low,
            from_high,
            initial,
            offsets,
        })
    }

    /// A zone with one offset at all times; a `TZID` longer than
    /// [`MAX_TZID`](Self::MAX_TZID) is refused.
    pub fn fixed(tzid: &str, offset: UtcOffset) -> Result<Self, InvalidValue> {
        if tzid.len() > Self::MAX_TZID {
            return Err(InvalidValue);
        }
        let observance = Observance {
            kind: ObservanceKind::Standard,
            start: clamp_local(FIRST_SECOND),
            offset_from: offset,
            offset_to: offset,
            rule: None,
            dates: Vec::new(),
            names: Vec::new(),
        };
        Ok(Self {
            tzid: String::from(tzid),
            listed: alloc::vec![(observance.instant(observance.start), 0)],
            observances: alloc::vec![observance],
            ruled: Vec::new(),
            from_low: 0,
            from_high: 0,
            initial: offset,
            offsets: alloc::vec![offset.0],
        })
    }

    /// The `TZID`.
    pub fn tzid(&self) -> &str {
        &self.tzid
    }

    /// The observances, in order.
    pub fn observances(&self) -> &[Observance] {
        &self.observances
    }

    /// About the bytes of memory that the zone holds besides itself: its
    /// `TZID`, its observances (their rules, onsets and names) and what
    /// its lookups are prepared from, as callers that bound memory charge
    /// it.
    #[cfg_attr(not(feature = "caldav-scheduling"), allow(dead_code))]
    pub(crate) fn memory(&self) -> usize {
        const ALLOCATION: usize = 4 * size_of::<usize>();
        let observances: usize = self
            .observances
            .iter()
            .map(|o| {
                let rule = o.rule.as_ref().map_or(0, |r| {
                    9 * ALLOCATION
                        + size_of_val(r.by_second.as_slice())
                        + size_of_val(r.by_minute.as_slice())
                        + size_of_val(r.by_hour.as_slice())
                        + size_of_val(r.by_day.as_slice())
                        + size_of_val(r.by_month_day.as_slice())
                        + size_of_val(r.by_year_day.as_slice())
                        + size_of_val(r.by_week_no.as_slice())
                        + size_of_val(r.by_month.as_slice())
                        + size_of_val(r.by_set_pos.as_slice())
                });
                let names: usize = o
                    .names
                    .iter()
                    .map(|n| n.capacity() + size_of::<String>() + ALLOCATION)
                    .sum();
                rule + names + o.dates.capacity() * size_of::<LocalDateTime>() + 2 * ALLOCATION
            })
            .sum();
        self.tzid.capacity()
            + self.observances.capacity() * size_of::<Observance>()
            + observances
            + self.listed.capacity() * size_of::<(i64, usize)>()
            + self.ruled.capacity() * size_of::<Ruled>()
            + self.offsets.capacity() * size_of::<i32>()
            + 5 * ALLOCATION
    }

    /// Computes the rule onsets of `year`, unless done. More than
    /// [`MAX_YEAR_ONSETS`](Self::MAX_YEAR_ONSETS) onsets of one
    /// observance fail as the budget does, and nothing is kept.
    fn fill(&self, onsets: &mut Onsets, meter: &mut Meter, year: i64) -> Result<(), Exhausted> {
        if onsets.computed_from(year).is_some() {
            return Ok(());
        }
        meter.charge(1)?;
        let first = new_year(year);
        let last = LocalDateTime {
            date: Date::new(first.date.year(), 12, 31).unwrap_or(first.date),
            time: Time::new(23, 59, 60).unwrap_or(Time::MIDNIGHT),
        };
        let mut new = Vec::new();
        for ruled in &self.ruled {
            if year < ruled.first || year > ruled.last {
                continue;
            }
            let Some(o) = self.observances.get(ruled.index) else {
                continue;
            };
            let Some(rule) = &o.rule else { continue };
            let mut occurrences = rule
                .occurrences(&o.dtstart())
                .with_until(o.until_of(rule))
                .starting_at(first)
                .ending_at(last)
                .with_budget(Budget {
                    max_instances: Self::MAX_YEAR_ONSETS + 1,
                    max_steps: meter.remaining(),
                });
            let before = new.len();
            new.extend(
                occurrences
                    .by_ref()
                    .map(|onset| (o.instant(onset), ruled.index)),
            );
            meter.charge(occurrences.steps())?;
            if occurrences.truncated() || new.len() - before > Self::MAX_YEAR_ONSETS {
                return Err(Exhausted);
            }
        }
        onsets.found.extend(new);
        onsets.insert_year(year);
        Ok(())
    }

    /// The latest onset at or before the instant `utc`: its instant and
    /// observance index.
    ///
    /// A run of years computed already is passed with one query, so that
    /// the iterations are at most twice the steps charged: one for the
    /// lookup and at least one for each year computed.
    fn latest(
        &self,
        onsets: &mut Onsets,
        meter: &mut Meter,
        utc: i64,
    ) -> Result<Option<(i64, usize)>, Exhausted> {
        meter.charge(1)?;
        let listed = self.listed.partition_point(|&(at, _)| at <= utc);
        let mut best = listed
            .checked_sub(1)
            .and_then(|i| self.listed.get(i))
            .copied();
        // Rule onsets of later years than the clock's or the rules' last
        // are after `utc` or none; those of a year before `year` are
        // before its start less `from_low`.
        let clock = utc.saturating_add(self.from_high);
        let Some(bottom) = self.ruled.iter().map(|r| r.first).min() else {
            return Ok(best);
        };
        if clock < FIRST_SECOND {
            return Ok(best);
        }
        let last = self.ruled.iter().map(|r| r.last).max().unwrap_or(bottom);
        let mut year = i64::from(clamp_local(clock).date.year()).min(last);
        while year >= bottom {
            #[cfg(test)]
            {
                onsets.visits += 1;
            }
            let Some(first) = onsets.computed_from(year) else {
                self.fill(onsets, meter, year)?;
                continue;
            };
            // The onsets of the years `first` to `year` are all known.
            let found = onsets.found.range(..=(utc, usize::MAX)).next_back();
            best = best.max(found.copied());
            let floor = new_year(first).seconds() - self.from_low;
            if best.is_some_and(|(at, _)| at >= floor) {
                break;
            }
            year = first - 1;
        }
        Ok(best)
    }

    /// The offset at the instant `utc`, with the onsets found so far.
    pub(crate) fn offset_with(
        &self,
        onsets: &mut Onsets,
        meter: &mut Meter,
        utc: i64,
    ) -> Result<UtcOffset, Exhausted> {
        Ok(match self.latest(onsets, meter, utc)? {
            Some((_, index)) => self
                .observances
                .get(index)
                .map_or(self.initial, |o| o.offset_to),
            None => self.initial,
        })
    }

    /// The instant of the wall clock reading `local`, with the onsets
    /// found so far (see [`to_utc`](Self::to_utc)).
    pub(crate) fn utc_with(
        &self,
        onsets: &mut Onsets,
        meter: &mut Meter,
        local: LocalDateTime,
    ) -> Result<i64, Exhausted> {
        let seconds = local.seconds();
        // The largest offset that holds gives the earliest instant.
        for &offset in self.offsets.iter().rev() {
            let utc = seconds - i64::from(offset);
            if self.offset_with(onsets, meter, utc)?.0 == offset {
                return Ok(utc);
            }
        }
        // In a gap: the change lies after `seconds - largest`, so the
        // offset there is the one before the gap, if no other change
        // comes within the spread before it.
        let largest = self.offsets.last().copied().unwrap_or(0);
        let before = self.offset_with(onsets, meter, seconds - i64::from(largest))?;
        Ok(seconds - i64::from(before.0))
    }

    /// The offset from UTC in effect at the instant `utc`;
    /// [`TzError::Exhausted`] if the lookup needs more than
    /// [`LOOKUP_STEPS`](Self::LOOKUP_STEPS) steps.
    pub fn offset_at(&self, utc: i64) -> Result<UtcOffset, TzError> {
        let mut meter = Meter::new(Self::LOOKUP_STEPS);
        Ok(self.offset_with(&mut Onsets::default(), &mut meter, utc)?)
    }

    /// The wall clock reading at the instant `utc`; [`TzError::OutOfRange`]
    /// if its year is not 0 to 9999, [`TzError::Exhausted`] if the lookup
    /// needs more than [`LOOKUP_STEPS`](Self::LOOKUP_STEPS) steps.
    pub fn to_local(&self, utc: i64) -> Result<LocalDateTime, TzError> {
        local_at(utc, self.offset_at(utc)?)
    }

    /// The instant of the wall clock reading `local` (RFC 5545 §3.3.5): of
    /// two instants, the earlier; in a gap, the reading taken with the
    /// offset before the gap (see the [module](self)).
    /// [`TzError::Exhausted`] if the lookups need more than
    /// [`LOOKUP_STEPS`](Self::LOOKUP_STEPS) steps.
    pub fn to_utc(&self, local: LocalDateTime) -> Result<i64, TzError> {
        let mut meter = Meter::new(Self::LOOKUP_STEPS);
        Ok(self.utc_with(&mut Onsets::default(), &mut meter, local)?)
    }

    /// The largest offset less the smallest, in seconds.
    pub fn spread(&self) -> i64 {
        match (self.offsets.first(), self.offsets.last()) {
            (Some(low), Some(high)) => i64::from(*high) - i64::from(*low),
            _ => 0,
        }
    }
}

/// The reading `utc` plus `offset`, within the years 0 to 9999.
fn local_at(utc: i64, offset: UtcOffset) -> Result<LocalDateTime, TzError> {
    utc.checked_add(i64::from(offset.0))
        .and_then(LocalDateTime::from_seconds)
        .ok_or(TzError::OutOfRange)
}

/// Why a time zone conversion failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TzError {
    /// A `TZID` that the [`Timezones`] do not hold.
    UnknownTimeZone,
    /// The step budget ran out ([`TimeZone::LOOKUP_STEPS`] for one
    /// conversion), or a year of a zone's rules has more than
    /// [`TimeZone::MAX_YEAR_ONSETS`] onsets of one observance.
    Exhausted,
    /// A wall clock reading outside the years 0 to 9999.
    OutOfRange,
}

impl fmt::Display for TzError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownTimeZone => "unknown time zone",
            Self::Exhausted => "time zone lookup past its budget",
            Self::OutOfRange => "date-time outside the years 0 to 9999",
        })
    }
}

impl core::error::Error for TzError {}

impl From<Exhausted> for TzError {
    fn from(_: Exhausted) -> Self {
        Self::Exhausted
    }
}

/// The time zones of a calendar, by `TZID`, and the zone of floating time.
///
/// Each conversion has a budget of [`TimeZone::LOOKUP_STEPS`] and fails
/// with a [`TzError`]: for an unknown `TZID`, past the budget, or for a
/// wall clock reading outside the years 0 to 9999.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Timezones {
    zones: BTreeMap<String, TimeZone>,
    floating: Option<TimeZone>,
}

impl Timezones {
    /// No zones; floating time in UTC.
    pub fn new() -> Self {
        Self::default()
    }

    /// The zones of the `VTIMEZONE` children of `calendar`, each well
    /// formed and with a distinct `TZID` (§3.6.5).
    ///
    /// Each zone takes up to [`TimeZone::BUILD_STEPS`] steps to read,
    /// not charged to any budget: a calendar of many `VTIMEZONE`s takes
    /// that many times more. With the `caldav` feature,
    /// `Timezones::from_calendar_metered` charges the work to an
    /// `EvalBudget`.
    pub fn from_calendar(calendar: &Component) -> Result<Self, InvalidValue> {
        let mut zones = Self::new();
        for component in calendar.components_named("VTIMEZONE") {
            if zones.insert(TimeZone::from_component(component)?).is_some() {
                return Err(InvalidValue);
            }
        }
        Ok(zones)
    }

    /// Adds a zone, as one known by reference (RFC 7809); returns the zone
    /// it replaces.
    pub fn insert(&mut self, zone: TimeZone) -> Option<TimeZone> {
        self.zones.insert(zone.tzid.clone(), zone)
    }

    /// The zone of `tzid` (compared exactly).
    pub fn get(&self, tzid: &str) -> Option<&TimeZone> {
        self.zones.get(tzid)
    }

    /// Sets the zone of floating times and dates; without one they are
    /// read in UTC.
    pub fn with_floating(mut self, zone: Option<TimeZone>) -> Self {
        self.floating = zone;
        self
    }

    /// The zone of floating times, if set.
    pub fn floating(&self) -> Option<&TimeZone> {
        self.floating.as_ref()
    }

    /// The zone that `zone` names: `None` for UTC.
    fn resolve(&self, zone: &Zone) -> Result<Option<&TimeZone>, TzError> {
        match zone {
            Zone::Utc => Ok(None),
            Zone::Floating => Ok(self.floating.as_ref()),
            Zone::Tzid(tzid) => self
                .zones
                .get(&**tzid)
                .map(Some)
                .ok_or(TzError::UnknownTimeZone),
        }
    }

    /// A converter for one conversion.
    fn once(&self) -> Converter<'_> {
        Converter::new(self, TimeZone::LOOKUP_STEPS)
    }

    /// The offset of `zone` at the instant `utc`.
    pub fn offset_at(&self, zone: &Zone, utc: i64) -> Result<UtcOffset, TzError> {
        self.once().offset_at(zone, utc)
    }

    /// The instant of a wall clock reading in `zone`.
    pub fn local_to_utc(&self, zone: &Zone, local: LocalDateTime) -> Result<i64, TzError> {
        self.once().local_to_utc(zone, local)
    }

    /// The wall clock reading in `zone` at the instant `utc`.
    pub fn utc_to_local(&self, zone: &Zone, utc: i64) -> Result<LocalDateTime, TzError> {
        local_at(utc, self.offset_at(zone, utc)?)
    }

    /// The instant of a `DATE` (midnight, floating) or `DATE-TIME` value.
    pub fn to_utc(&self, value: &DateOrDateTime) -> Result<i64, TzError> {
        self.once().instant(value)
    }

    /// The [`TimeZone::spread`] of `zone`, 0 for UTC.
    pub fn spread(&self, zone: &Zone) -> Result<i64, TzError> {
        Ok(self.resolve(zone)?.map_or(0, TimeZone::spread))
    }
}

/// The steps of a lookup or insertion of a key of `key` bytes in an
/// ordered map of `entries`: the bytes of the key, and one, for each key
/// of a node that the search may compare (at most 11 in a B-tree of
/// `alloc`, and at most the entries) and each level (at most the bits of
/// the entries, one for an empty map), as many as comparing may read.
pub(crate) fn lookup_steps(key: usize, entries: usize) -> usize {
    let levels = ((usize::BITS - entries.leading_zeros()) as usize).max(1);
    key.saturating_add(1)
        .saturating_mul(levels)
        .saturating_mul(entries.clamp(1, 11))
}

/// Conversions that share one step budget and the rule onsets found, so
/// that each year of each zone is computed once.
///
/// A `TZID` is looked up among the zones for the steps of
/// [`lookup_steps`], unless it is the one looked up last, shared
/// ([`Zone::Tzid`] holds it so), known or not: the values of one
/// property, and the instances of a recurrence set, cost one lookup.
pub(crate) struct Converter<'a> {
    zones: &'a Timezones,
    floating: Onsets,
    /// The onsets of the named zones, by the address of the zone.
    named: BTreeMap<usize, Onsets>,
    /// The `TZID` looked up last, and its zone if known.
    last: Option<(Arc<str>, Option<&'a TimeZone>)>,
    pub(crate) meter: Meter,
}

impl<'a> Converter<'a> {
    /// A converter with a budget of `max_steps`.
    pub(crate) fn new(zones: &'a Timezones, max_steps: usize) -> Self {
        Self {
            zones,
            floating: Onsets::default(),
            named: BTreeMap::new(),
            last: None,
            meter: Meter::new(max_steps),
        }
    }

    /// The zones.
    #[cfg_attr(not(feature = "caldav"), allow(dead_code))]
    pub(crate) fn zones(&self) -> &'a Timezones {
        self.zones
    }

    /// The zone of `zone`, its onsets and the meter; `None` for UTC.
    fn zone(
        &mut self,
        zone: &Zone,
    ) -> Result<Option<(&'a TimeZone, &mut Onsets, &mut Meter)>, TzError> {
        let tz = match zone {
            Zone::Utc => return Ok(None),
            Zone::Floating => {
                return Ok(self
                    .zones
                    .floating
                    .as_ref()
                    .map(|tz| (tz, &mut self.floating, &mut self.meter)));
            }
            Zone::Tzid(tzid) => match &self.last {
                Some((last, tz)) if Arc::ptr_eq(last, tzid) => *tz,
                _ => {
                    self.meter
                        .charge(lookup_steps(tzid.len(), self.zones.zones.len()))?;
                    let tz = self.zones.zones.get(&**tzid);
                    self.last = Some((Arc::clone(tzid), tz));
                    tz
                }
            },
        };
        let tz = tz.ok_or(TzError::UnknownTimeZone)?;
        let key = core::ptr::from_ref(tz) as usize;
        Ok(Some((
            tz,
            self.named.entry(key).or_default(),
            &mut self.meter,
        )))
    }

    /// The [`TimeZone::spread`] of `zone`, 0 for UTC, its `TZID` looked
    /// up as for a conversion.
    pub(crate) fn spread(&mut self, zone: &Zone) -> Result<i64, TzError> {
        Ok(self.zone(zone)?.map_or(0, |(tz, _, _)| tz.spread()))
    }

    /// The offset of `zone` at the instant `utc`.
    pub(crate) fn offset_at(&mut self, zone: &Zone, utc: i64) -> Result<UtcOffset, TzError> {
        match self.zone(zone)? {
            None => Ok(UtcOffset(0)),
            Some((tz, onsets, meter)) => Ok(tz.offset_with(onsets, meter, utc)?),
        }
    }

    /// The instant of a wall clock reading in `zone`.
    pub(crate) fn local_to_utc(
        &mut self,
        zone: &Zone,
        local: LocalDateTime,
    ) -> Result<i64, TzError> {
        match self.zone(zone)? {
            None => Ok(local.seconds()),
            Some((tz, onsets, meter)) => Ok(tz.utc_with(onsets, meter, local)?),
        }
    }

    /// The instant of a `DATE` (midnight, floating) or `DATE-TIME` value.
    pub(crate) fn instant(&mut self, value: &DateOrDateTime) -> Result<i64, TzError> {
        match value {
            DateOrDateTime::Date(date) => {
                self.local_to_utc(&Zone::Floating, LocalDateTime::midnight(*date))
            }
            DateOrDateTime::DateTime(dt) => self.local_to_utc(&dt.zone, dt.local),
        }
    }
}

#[cfg(test)]
mod tests;
