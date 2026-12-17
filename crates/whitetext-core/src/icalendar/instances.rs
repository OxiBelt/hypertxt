//! The instances of a recurring component in a time range, as CalDAV
//! time-range queries need them (RFC 4791 §9.9).
//!
//! [`expand`] takes the components of one `UID`: at most one master
//! (without `RECURRENCE-ID`) and its overrides (with one). The master's
//! recurrence set is `DTSTART`, the `RRULE` occurrences and the `RDATE`
//! values, without duplicates and without the `EXDATE` values (RFC 5545
//! §3.8.5). Each instance gets an end:
//!
//! - with `DTEND` (`DUE` for a `VTODO`), the same exact duration as the
//!   master's, except between two dates, where the days are nominal;
//! - with `DURATION`, the nominal days added on the wall clock of the
//!   instance (an event of `P1D` keeps its time across a daylight saving
//!   change) and the seconds added to the instant;
//! - otherwise one day for a `VEVENT` or `VJOURNAL` starting on a date,
//!   no time for one starting at a date-time and for a `VTODO`;
//! - for an `RDATE` period, the period's own end.
//!
//! Generated starts are converted to UTC as explicit values are (§3.3.5,
//! as the last paragraph of §3.3.10 directs, rather than ignored as an
//! earlier one says): a start that a daylight saving change skips moves
//! forward by the gap, and one that it repeats is the first. Starts that
//! land on the same instant count once.
//!
//! A negative duration counts as none. A `VTODO` without `DTSTART` is
//! anchored on `DUE`, with no time; one with neither has no instances,
//! which [`Expansion::undated`] tells.
//!
//! Instances are matched by their recurrence identifier: for a master
//! starting on a date, the date (a date-time's own wall clock date);
//! otherwise the instant. So `EXDATE` and `RECURRENCE-ID` values in
//! another zone than `DTSTART`, or in UTC, still match. An `EXDATE` date
//! against a master starting at a date-time removes the instances on that
//! date, on their own wall clock, as common implementations do.
//!
//! An override replaces the instance of its `RECURRENCE-ID`, and is an
//! instance of its own even when the master does not generate that
//! identifier or an `EXDATE` removes it, as common implementations do. An
//! override without `DTSTART` starts at its `RECURRENCE-ID`. With
//! `RANGE=THISANDFUTURE` (§3.8.4.4), the later generated instances move
//! by the same time difference, as an exact number of seconds, and take
//! the override's duration; the later override of that kind wins. Its
//! other property changes are not applied, and [`Source::Range`] names
//! the override so that the caller can apply them.
//!
//! The work is bounded by a [`Budget`]: at most `max_instances` instances
//! are returned, and each rule is expanded within `max_steps`;
//! [`Expansion::truncated`] tells when either cut the result short.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use super::recur::{Budget, Recur};
use super::tz::{Timezones, clamp_local};
use super::value::{
    DAY, DateOrDateTime, DateTime, Duration, InvalidValue, LocalDateTime, PeriodEnd, Zone,
};
use super::{Component, DateOrPeriod};

/// The component that describes an instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    /// The master, which generated it.
    Master,
    /// The override (an index into the components given) with the
    /// instance's `RECURRENCE-ID`.
    Override(usize),
    /// The master, which generated it, moved by the `RANGE=THISANDFUTURE`
    /// override at this index.
    Range(usize),
}

/// An instance: its start and end, in seconds since 1970-01-01T00:00:00Z.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Instance {
    /// The start.
    pub start: i64,
    /// The end, at or after the start.
    pub end: i64,
    /// The recurrence identifier: the original start, as a
    /// `RECURRENCE-ID` names it.
    pub recurrence_id: DateOrDateTime,
    /// The component that describes it.
    pub source: Source,
}

impl Instance {
    /// Whether the instance overlaps the range: it starts before the end
    /// and ends after the start, or takes no time and starts within the
    /// range (the `VEVENT` test of RFC 4791 §9.9). The `VTODO` tests
    /// differ at the edges of the range; callers can apply them to the
    /// instances.
    pub fn overlaps(&self, range: &Range<i64>) -> bool {
        if self.end > self.start {
            self.start < range.end && self.end > range.start
        } else {
            self.start >= range.start && self.start < range.end
        }
    }
}

/// The instances that [`expand`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Expansion {
    /// The instances overlapping the range, by start and then end.
    pub instances: Vec<Instance>,
    /// The index of the master, if any.
    pub master: Option<usize>,
    /// Whether the [`Budget`] cut the instances short.
    pub truncated: bool,
    /// Whether the master is a `VTODO` without `DTSTART` and `DUE`.
    pub undated: bool,
}

/// Why components could not be expanded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstanceError {
    /// A value that does not follow its type's grammar.
    InvalidValue,
    /// More than one master, or two overrides with the same
    /// `RECURRENCE-ID`.
    Structure,
    /// A `VEVENT` or `VJOURNAL` master without `DTSTART`.
    MissingStart,
    /// A `TZID` that the [`Timezones`] do not hold.
    UnknownTimeZone,
}

impl fmt::Display for InstanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidValue => "invalid iCalendar value",
            Self::Structure => "conflicting recurrence components",
            Self::MissingStart => "component without DTSTART",
            Self::UnknownTimeZone => "unknown time zone",
        })
    }
}

impl core::error::Error for InstanceError {}

impl From<InvalidValue> for InstanceError {
    fn from(_: InvalidValue) -> Self {
        Self::InvalidValue
    }
}

/// How long an instance lasts.
#[derive(Clone, Copy, Debug)]
enum Length {
    /// Exact seconds.
    Exact(i64),
    /// Nominal days on the wall clock, then exact seconds.
    Nominal(Duration),
}

impl Length {
    /// An upper bound in seconds.
    fn most(self) -> i64 {
        match self {
            Self::Exact(seconds) => seconds,
            Self::Nominal(duration) => duration.as_seconds() + DAY,
        }
    }
}

/// The start and length of a component.
struct Timing {
    start: DateOrDateTime,
    length: Length,
}

fn value_of(component: &Component, name: &str) -> Result<Option<DateOrDateTime>, InvalidValue> {
    component
        .property(name)
        .map(|p| p.date_or_date_time())
        .transpose()
}

fn utc(zones: &Timezones, value: &DateOrDateTime) -> Result<i64, InstanceError> {
    zones.to_utc(value).ok_or(InstanceError::UnknownTimeZone)
}

/// The wall clock reading and zone of a value; dates are floating.
fn clock_of(value: &DateOrDateTime) -> (LocalDateTime, Zone) {
    match value {
        DateOrDateTime::Date(date) => (LocalDateTime::midnight(*date), Zone::Floating),
        DateOrDateTime::DateTime(dt) => (dt.local, dt.zone.clone()),
    }
}

/// The start and length of `component`; `fallback` is the start when it
/// has no `DTSTART` (an override's `RECURRENCE-ID`).
fn timing(
    component: &Component,
    zones: &Timezones,
    fallback: Option<&DateOrDateTime>,
) -> Result<Option<Timing>, InstanceError> {
    let todo = component.name == "VTODO";
    let end = value_of(component, if todo { "DUE" } else { "DTEND" })?;
    let start = match (value_of(component, "DTSTART")?, end.clone(), fallback) {
        (Some(start), _, _) => start,
        (None, Some(due), _) if todo => {
            return Ok(Some(Timing {
                start: due,
                length: Length::Exact(0),
            }));
        }
        (None, _, Some(fallback)) => fallback.clone(),
        (None, _, None) if todo => return Ok(None),
        (None, _, None) => return Err(InstanceError::MissingStart),
    };
    let duration = component
        .property("DURATION")
        .map(|p| p.duration())
        .transpose()?;
    let length = match (&start, end, duration) {
        (DateOrDateTime::Date(s), Some(DateOrDateTime::Date(e)), _) => Length::Nominal(Duration {
            days: u32::try_from((e.days() - s.days()).max(0)).unwrap_or(0),
            ..Duration::default()
        }),
        (_, Some(end), _) => Length::Exact((utc(zones, &end)? - utc(zones, &start)?).max(0)),
        (_, None, Some(duration)) if duration.negative => Length::Exact(0),
        (_, None, Some(duration)) => Length::Nominal(duration),
        (DateOrDateTime::Date(_), None, None) if !todo => Length::Nominal(Duration {
            days: 1,
            ..Duration::default()
        }),
        _ => Length::Exact(0),
    };
    Ok(Some(Timing { start, length }))
}

/// The end of an instance starting at `local` in `zone` (the instant
/// `start`).
fn end_of(
    zones: &Timezones,
    local: LocalDateTime,
    zone: &Zone,
    start: i64,
    length: Length,
) -> Result<i64, InstanceError> {
    let duration = match length {
        Length::Exact(seconds) => return Ok(start.saturating_add(seconds)),
        Length::Nominal(duration) if duration.days == 0 => {
            return Ok(start.saturating_add(duration.as_seconds()));
        }
        Length::Nominal(duration) => duration,
    };
    let moved = local.seconds() + i64::from(duration.days) * DAY;
    let end = match LocalDateTime::from_seconds(moved) {
        Some(moved) => zones
            .local_to_utc(zone, moved)
            .ok_or(InstanceError::UnknownTimeZone)?,
        None => start.saturating_add(i64::from(duration.days) * DAY),
    };
    Ok(end.saturating_add(i64::from(duration.seconds)).max(start))
}

/// An override.
struct Override {
    index: usize,
    recurrence_id: DateOrDateTime,
    key: i64,
    future: bool,
    /// The move of later instances, for `RANGE=THISANDFUTURE`.
    delta: i64,
    start: i64,
    end: i64,
}

/// The matching key of a recurrence identifier: a day number for a master
/// starting on a date, an instant otherwise.
fn key_of(zones: &Timezones, value: &DateOrDateTime, dates: bool) -> Result<i64, InstanceError> {
    if dates {
        Ok(value.date().days())
    } else {
        utc(zones, value)
    }
}

/// Collects the generated instances.
struct Collector<'a> {
    range: Range<i64>,
    exact: BTreeSet<i64>,
    excluded_days: BTreeSet<i64>,
    overridden: BTreeSet<i64>,
    /// The `THISANDFUTURE` overrides, by key.
    futures: Vec<&'a Override>,
    seen: BTreeSet<i64>,
    kept: Vec<Instance>,
}

impl Collector<'_> {
    fn add(&mut self, key: i64, day: i64, recurrence_id: DateOrDateTime, start: i64, end: i64) {
        if !self.seen.insert(key)
            || self.exact.contains(&key)
            || self.excluded_days.contains(&day)
            || self.overridden.contains(&key)
        {
            return;
        }
        let later = self.futures.partition_point(|f| f.key < key);
        let (start, end, source) = match later.checked_sub(1).and_then(|i| self.futures.get(i)) {
            Some(f) => {
                let moved = start.saturating_add(f.delta);
                (moved, moved + (f.end - f.start), Source::Range(f.index))
            }
            None => (start, end, Source::Master),
        };
        let instance = Instance {
            start,
            end,
            recurrence_id,
            source,
        };
        if instance.overlaps(&self.range) {
            self.kept.push(instance);
        }
    }
}

/// The instances of `components`, the master and overrides of one `UID`,
/// that overlap `range` (see [`Instance::overlaps`]), with the zones of
/// `zones`.
pub fn expand(
    components: &[&Component],
    zones: &Timezones,
    range: Range<i64>,
    budget: Budget,
) -> Result<Expansion, InstanceError> {
    let mut master = None;
    let mut ids = Vec::new();
    for (index, component) in components.iter().enumerate() {
        match component.property("RECURRENCE-ID") {
            None if master.replace(index).is_some() => return Err(InstanceError::Structure),
            None => {}
            Some(property) => {
                let future = property
                    .parameter_value("RANGE")
                    .is_some_and(|r| r.eq_ignore_ascii_case("THISANDFUTURE"));
                ids.push((index, property.date_or_date_time()?, future));
            }
        }
    }
    let mut out = Expansion {
        master,
        ..Expansion::default()
    };
    let master_timing = match master.and_then(|i| components.get(i)) {
        Some(component) => timing(component, zones, None)?,
        None => None,
    };
    out.undated = master.is_some() && master_timing.is_none();
    let dates = master_timing
        .as_ref()
        .map(|t| matches!(t.start, DateOrDateTime::Date(_)));
    let mut overrides = Vec::with_capacity(ids.len());
    let mut keys = BTreeSet::new();
    for (index, recurrence_id, future) in ids {
        let component = components.get(index).ok_or(InstanceError::Structure)?;
        let as_dates = dates.unwrap_or(matches!(recurrence_id, DateOrDateTime::Date(_)));
        let key = key_of(zones, &recurrence_id, as_dates)?;
        if !keys.insert(key) {
            return Err(InstanceError::Structure);
        }
        let own =
            timing(component, zones, Some(&recurrence_id))?.ok_or(InstanceError::Structure)?;
        let start = utc(zones, &own.start)?;
        let (local, zone) = clock_of(&own.start);
        let end = end_of(zones, local, &zone, start, own.length)?;
        let delta = start - utc(zones, &recurrence_id)?;
        overrides.push(Override {
            index,
            recurrence_id,
            key,
            future,
            delta,
            start,
            end,
        });
    }
    if let (Some(timing), Some(index)) = (master_timing, master) {
        let component = components.get(index).ok_or(InstanceError::Structure)?;
        generate(
            component, &timing, zones, &overrides, &range, budget, &mut out,
        )?;
    }
    for o in &overrides {
        let instance = Instance {
            start: o.start,
            end: o.end,
            recurrence_id: o.recurrence_id.clone(),
            source: Source::Override(o.index),
        };
        if instance.overlaps(&range) {
            out.instances.push(instance);
        }
    }
    out.instances.sort_by_key(|i| (i.start, i.end));
    if out.instances.len() > budget.max_instances {
        out.instances.truncate(budget.max_instances);
        out.truncated = true;
    }
    Ok(out)
}

/// Adds the instances that the master generates.
fn generate(
    component: &Component,
    timing: &Timing,
    zones: &Timezones,
    overrides: &[Override],
    range: &Range<i64>,
    budget: Budget,
    out: &mut Expansion,
) -> Result<(), InstanceError> {
    let dates = matches!(timing.start, DateOrDateTime::Date(_));
    let (anchor, clock) = clock_of(&timing.start);
    let spread = zones.spread(&clock).ok_or(InstanceError::UnknownTimeZone)?;
    let mut futures: Vec<&Override> = overrides.iter().filter(|o| o.future).collect();
    futures.sort_by_key(|f| f.key);
    let shift = futures
        .iter()
        .map(|f| f.delta.saturating_abs().saturating_add(f.end - f.start))
        .max()
        .unwrap_or(0);
    let longest = timing.length.most();
    let mut collector = Collector {
        range: range.clone(),
        exact: BTreeSet::new(),
        excluded_days: BTreeSet::new(),
        overridden: overrides.iter().map(|o| o.key).collect(),
        futures,
        seen: BTreeSet::new(),
        kept: Vec::new(),
    };
    for property in component.properties_named("EXDATE") {
        for item in property.date_list()? {
            let value = match item {
                DateOrPeriod::Date(value) => value,
                DateOrPeriod::Period(period) => DateOrDateTime::DateTime(period.start),
            };
            match &value {
                DateOrDateTime::Date(date) if !dates => {
                    collector.excluded_days.insert(date.days());
                }
                _ => {
                    collector.exact.insert(key_of(zones, &value, dates)?);
                }
            }
        }
    }
    let rdates: Vec<DateOrPeriod> = component
        .properties_named("RDATE")
        .map(|p| p.date_list())
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .collect();
    let cap = budget
        .max_instances
        .saturating_add(rdates.len())
        .saturating_add(1);
    // The local window in which generated starts can give instances that
    // overlap the range.
    let window = |utc: i64, sign: i64| -> Result<LocalDateTime, InstanceError> {
        let offset = zones
            .offset_at(&clock, utc)
            .ok_or(InstanceError::UnknownTimeZone)?;
        Ok(clamp_local(
            utc.saturating_add(i64::from(offset.0))
                .saturating_add(sign * spread),
        ))
    };
    let lower = window(
        range.start.saturating_sub(longest).saturating_sub(shift),
        -1,
    )?;
    let upper = window(range.end.saturating_add(shift), 1)?;
    let rules: Vec<Recur> = component
        .properties_named("RRULE")
        .map(|p| Recur::parse(&p.value))
        .collect::<Result<_, _>>()?;
    let add = |collector: &mut Collector<'_>, local: LocalDateTime| {
        let start = zones
            .local_to_utc(&clock, local)
            .ok_or(InstanceError::UnknownTimeZone)?;
        let end = end_of(zones, local, &clock, start, timing.length)?;
        let (key, id) = if dates {
            (local.date.days(), DateOrDateTime::Date(local.date))
        } else {
            let id = DateTime {
                local,
                zone: clock.clone(),
            };
            (start, DateOrDateTime::DateTime(id))
        };
        collector.add(key, local.date.days(), id, start, end);
        Ok::<i64, InstanceError>(start)
    };
    if rules.is_empty() {
        add(&mut collector, anchor)?;
    }
    for rule in &rules {
        // A UTC UNTIL of a rule on another clock is compared in UTC.
        let until = match &rule.until {
            Some(DateOrDateTime::DateTime(dt)) if dt.zone == Zone::Utc && clock != Zone::Utc => {
                Some(dt.local.seconds())
            }
            _ => None,
        };
        let mut occurrences = rule
            .occurrences(&timing.start)
            .starting_at(lower)
            .ending_at(upper)
            .with_budget(Budget {
                max_instances: usize::MAX,
                max_steps: budget.max_steps,
            });
        if until.is_some() {
            occurrences = occurrences.with_until(None);
        }
        for local in occurrences.by_ref() {
            if let Some(until) = until {
                let start = zones
                    .local_to_utc(&clock, local)
                    .ok_or(InstanceError::UnknownTimeZone)?;
                if start > until.saturating_add(spread) {
                    break;
                }
                if start > until {
                    continue;
                }
            }
            add(&mut collector, local)?;
            if collector.kept.len() > cap {
                out.truncated = true;
                break;
            }
        }
        out.truncated |= occurrences.truncated();
    }
    for item in rdates {
        let (value, period_end) = match item {
            DateOrPeriod::Date(value) => (value, None),
            DateOrPeriod::Period(period) => {
                (DateOrDateTime::DateTime(period.start), Some(period.end))
            }
        };
        let start = utc(zones, &value)?;
        let (local, zone) = clock_of(&value);
        let end = match period_end {
            Some(PeriodEnd::End(end)) => utc(zones, &DateOrDateTime::DateTime(end))?.max(start),
            Some(PeriodEnd::Duration(duration)) => {
                end_of(zones, local, &zone, start, Length::Nominal(duration))?
            }
            None => end_of(zones, local, &zone, start, timing.length)?,
        };
        let key = if dates { local.date.days() } else { start };
        collector.add(key, local.date.days(), value, start, end);
    }
    out.instances.append(&mut collector.kept);
    Ok(())
}

#[cfg(test)]
mod tests;
