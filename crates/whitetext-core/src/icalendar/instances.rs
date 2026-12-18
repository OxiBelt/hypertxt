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
//! The instances returned are those that touch the range taken as closed
//! ([`Instance::touches`]): a superset of those that the time-range tests
//! of RFC 4791 §9.9 match, which differ at the edges of the range between
//! `VEVENT` and `VTODO`. The caller applies the exact test to them:
//! [`Instance::overlaps`] for a `VEVENT`, those of the §9.9 table for a
//! `VTODO`.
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
//! are returned, and `max_steps` bounds the whole expansion: the steps of
//! every `RRULE` of the master together (one budget, shared in turn) and
//! the time zone work, where each year of a zone's rule onsets is
//! computed at most once per expansion and each offset lookup costs a
//! step (see [`tz`](super::tz)). [`Expansion::truncated`] tells when the
//! budget cut the result short, or a zone has a year with more onsets
//! than [`TimeZone::MAX_YEAR_ONSETS`](super::TimeZone::MAX_YEAR_ONSETS),
//! which no budget can compute; the instances that only touch the range
//! count against `max_instances` too. When the steps run out, the expansion
//! stops there and keeps the instances found, and an error in what it did
//! not read is not reported. The instances share the `TZID` of the value
//! they come from ([`Zone::Tzid`] holds it shared), which is looked up
//! among the zones once, rather than copied and compared per instance.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use super::recur::{Budget, Recur};
use super::tz::{Converter, Exhausted, Timezones, TzError, clamp_local};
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
    /// Whether the end was given as a date or date-time (`DTEND`, `DUE`,
    /// the end of an `RDATE` period), rather than computed from a
    /// `DURATION` or a default: RFC 4791 §9.9 tests such an end strictly
    /// even when it equals the start.
    pub explicit_end: bool,
    /// The recurrence identifier: the original start, as a
    /// `RECURRENCE-ID` names it.
    pub recurrence_id: DateOrDateTime,
    /// The component that describes it.
    pub source: Source,
}

impl Instance {
    /// Whether the instance overlaps the range, as the `VEVENT` test of
    /// RFC 4791 §9.9 has it: it starts before the end of the range and
    /// ends after its start; or, when it takes no time and its end is
    /// not [explicit](Self::explicit_end) (a zero `DURATION`, or no end),
    /// it starts within the range.
    ///
    /// [`expand`] returns the instances that [touch](Self::touches) the
    /// range, a superset: callers apply this test to the instances of a
    /// `VEVENT`, and the tests of §9.9 for a `VTODO` (which differ at the
    /// edges of the range and look at which properties the component
    /// has) to those of a `VTODO`.
    pub fn overlaps(&self, range: &Range<i64>) -> bool {
        if self.end > self.start || self.explicit_end {
            self.start < range.end && self.end > range.start
        } else {
            self.start >= range.start && self.start < range.end
        }
    }

    /// Whether the instance touches the range taken as closed: it starts
    /// at or before the end of the range and ends at or after its start.
    /// Every instance that a test of RFC 4791 §9.9 on its start and end
    /// matches touches it.
    pub fn touches(&self, range: &Range<i64>) -> bool {
        self.start <= range.end && self.end >= range.start
    }
}

/// The instances that [`expand`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Expansion {
    /// The instances that [touch](Instance::touches) the range, edges
    /// included, by start and then end; apply [`Instance::overlaps`] or
    /// the `VTODO` tests of RFC 4791 §9.9 to them.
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
    /// Whether the end was given as a value.
    explicit: bool,
}

/// Why an expansion stopped.
enum Stop {
    /// An error, returned.
    Error(InstanceError),
    /// The step budget ran out: the expansion is truncated.
    Exhausted,
}

impl From<InstanceError> for Stop {
    fn from(error: InstanceError) -> Self {
        Self::Error(error)
    }
}

impl From<InvalidValue> for Stop {
    fn from(_: InvalidValue) -> Self {
        Self::Error(InstanceError::InvalidValue)
    }
}

impl From<TzError> for Stop {
    fn from(error: TzError) -> Self {
        match error {
            TzError::UnknownTimeZone => Self::Error(InstanceError::UnknownTimeZone),
            TzError::Exhausted => Self::Exhausted,
            TzError::OutOfRange => Self::Error(InstanceError::InvalidValue),
        }
    }
}

impl From<Exhausted> for Stop {
    fn from(_: Exhausted) -> Self {
        Self::Exhausted
    }
}

fn value_of(component: &Component, name: &str) -> Result<Option<DateOrDateTime>, InvalidValue> {
    component
        .property(name)
        .map(|p| p.date_or_date_time())
        .transpose()
}

fn utc(tz: &mut Converter<'_>, value: &DateOrDateTime) -> Result<i64, Stop> {
    Ok(tz.instant(value)?)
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
    tz: &mut Converter<'_>,
    fallback: Option<&DateOrDateTime>,
) -> Result<Option<Timing>, Stop> {
    let todo = component.name == "VTODO";
    let end = value_of(component, if todo { "DUE" } else { "DTEND" })?;
    let start = match (value_of(component, "DTSTART")?, end.clone(), fallback) {
        (Some(start), _, _) => start,
        (None, Some(due), _) if todo => {
            return Ok(Some(Timing {
                start: due,
                length: Length::Exact(0),
                explicit: true,
            }));
        }
        (None, _, Some(fallback)) => fallback.clone(),
        (None, _, None) if todo => return Ok(None),
        (None, _, None) => return Err(InstanceError::MissingStart.into()),
    };
    let duration = component
        .property("DURATION")
        .map(|p| p.duration())
        .transpose()?;
    let explicit = end.is_some();
    let length = match (&start, end, duration) {
        (DateOrDateTime::Date(s), Some(DateOrDateTime::Date(e)), _) => Length::Nominal(Duration {
            days: u32::try_from((e.days() - s.days()).max(0)).unwrap_or(0),
            ..Duration::default()
        }),
        (_, Some(end), _) => Length::Exact((utc(tz, &end)? - utc(tz, &start)?).max(0)),
        (_, None, Some(duration)) if duration.negative => Length::Exact(0),
        (_, None, Some(duration)) => Length::Nominal(duration),
        (DateOrDateTime::Date(_), None, None) if !todo => Length::Nominal(Duration {
            days: 1,
            ..Duration::default()
        }),
        _ => Length::Exact(0),
    };
    Ok(Some(Timing {
        start,
        length,
        explicit,
    }))
}

/// The end of an instance starting at `local` in `zone` (the instant
/// `start`).
fn end_of(
    tz: &mut Converter<'_>,
    local: LocalDateTime,
    zone: &Zone,
    start: i64,
    length: Length,
) -> Result<i64, Stop> {
    let duration = match length {
        Length::Exact(seconds) => return Ok(start.saturating_add(seconds)),
        Length::Nominal(duration) if duration.days == 0 => {
            return Ok(start.saturating_add(duration.as_seconds()));
        }
        Length::Nominal(duration) => duration,
    };
    let moved = local.seconds() + i64::from(duration.days) * DAY;
    let end = match LocalDateTime::from_seconds(moved) {
        Some(moved) => tz.local_to_utc(zone, moved)?,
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
    explicit: bool,
}

/// The matching key of a recurrence identifier: a day number for a master
/// starting on a date, an instant otherwise.
fn key_of(tz: &mut Converter<'_>, value: &DateOrDateTime, dates: bool) -> Result<i64, Stop> {
    if dates {
        Ok(value.date().days())
    } else {
        utc(tz, value)
    }
}

/// The start and end of an instance, and whether the end was explicit.
#[derive(Clone, Copy)]
struct Span {
    start: i64,
    end: i64,
    explicit: bool,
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
    fn add(&mut self, key: i64, day: i64, recurrence_id: DateOrDateTime, span: Span) {
        if !self.seen.insert(key)
            || self.exact.contains(&key)
            || self.excluded_days.contains(&day)
            || self.overridden.contains(&key)
        {
            return;
        }
        let later = self.futures.partition_point(|f| f.key < key);
        let (span, source) = match later.checked_sub(1).and_then(|i| self.futures.get(i)) {
            Some(f) => {
                let moved = span.start.saturating_add(f.delta);
                let span = Span {
                    start: moved,
                    end: moved + (f.end - f.start),
                    explicit: f.explicit,
                };
                (span, Source::Range(f.index))
            }
            None => (span, Source::Master),
        };
        let instance = Instance {
            start: span.start,
            end: span.end,
            explicit_end: span.explicit,
            recurrence_id,
            source,
        };
        if instance.touches(&self.range) {
            self.kept.push(instance);
        }
    }
}

/// The instances of `components`, the master and overrides of one `UID`,
/// that touch `range`, edges included (see [`Instance::touches`]), with
/// the zones of `zones`, within `budget` (see the [module](self)). The
/// caller applies the exact test of RFC 4791 §9.9 to them.
pub fn expand(
    components: &[&Component],
    zones: &Timezones,
    range: Range<i64>,
    budget: Budget,
) -> Result<Expansion, InstanceError> {
    expand_metered(components, zones, range, budget).result
}

/// An expansion as [`expand_metered`] returns it.
#[cfg_attr(not(feature = "caldav"), allow(dead_code))]
pub(crate) struct Metered {
    pub(crate) result: Result<Expansion, InstanceError>,
    /// The steps spent, also on failure, so that a caller can share one
    /// budget among several expansions.
    pub(crate) spent: usize,
    /// By component index, an instant at or after the start of every
    /// instance that the component describes, whatever the range:
    /// `i64::MAX` for the one that the master's rules may extend without
    /// end (the master, or its last `RANGE=THISANDFUTURE` override), so
    /// that a caller that expands over growing windows knows when the
    /// others have all their instances. Empty when the times cannot be
    /// read.
    pub(crate) reach: Vec<i64>,
}

/// As [`expand`], with the steps spent and the reach of each component.
pub(crate) fn expand_metered(
    components: &[&Component],
    zones: &Timezones,
    range: Range<i64>,
    budget: Budget,
) -> Metered {
    let mut tz = Converter::new(zones, budget.max_steps);
    let mut reach = Vec::new();
    let result = expand_with(components, &mut tz, range, budget, &mut reach);
    Metered {
        result,
        spent: budget.max_steps.saturating_sub(tz.meter.remaining()),
        reach,
    }
}

fn expand_with(
    components: &[&Component],
    tz: &mut Converter<'_>,
    range: Range<i64>,
    budget: Budget,
    reach: &mut Vec<i64>,
) -> Result<Expansion, InstanceError> {
    let mut out = Expansion::default();
    match collect(components, tz, &range, budget, &mut out, reach) {
        Ok(()) => {}
        Err(Stop::Exhausted) => out.truncated = true,
        Err(Stop::Error(error)) => return Err(error),
    }
    out.instances.sort_by_key(|i| (i.start, i.end));
    if out.instances.len() > budget.max_instances {
        out.instances.truncate(budget.max_instances);
        out.truncated = true;
    }
    Ok(out)
}

/// Adds the instances of `components` to `out`.
fn collect(
    components: &[&Component],
    tz: &mut Converter<'_>,
    range: &Range<i64>,
    budget: Budget,
    out: &mut Expansion,
    reach: &mut Vec<i64>,
) -> Result<(), Stop> {
    let mut master = None;
    let mut ids = Vec::new();
    for (index, component) in components.iter().enumerate() {
        match component.property("RECURRENCE-ID") {
            None if master.replace(index).is_some() => {
                return Err(InstanceError::Structure.into());
            }
            None => {}
            Some(property) => {
                let future = property
                    .parameter_value("RANGE")
                    .is_some_and(|r| r.eq_ignore_ascii_case("THISANDFUTURE"));
                ids.push((index, property.date_or_date_time()?, future));
            }
        }
    }
    out.master = master;
    let master_timing = match master.and_then(|i| components.get(i)) {
        Some(component) => timing(component, tz, None)?,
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
        let key = key_of(tz, &recurrence_id, as_dates)?;
        if !keys.insert(key) {
            return Err(InstanceError::Structure.into());
        }
        let own = timing(component, tz, Some(&recurrence_id))?.ok_or(InstanceError::Structure)?;
        let start = utc(tz, &own.start)?;
        let (local, zone) = clock_of(&own.start);
        let end = end_of(tz, local, &zone, start, own.length)?;
        let delta = start - utc(tz, &recurrence_id)?;
        overrides.push(Override {
            index,
            recurrence_id,
            key,
            future,
            delta,
            start,
            end,
            explicit: own.explicit,
        });
    }
    let generates = master.filter(|_| master_timing.is_some());
    *reach = reaches(components.len(), generates, &overrides, dates == Some(true));
    if let (Some(timing), Some(index)) = (master_timing, master) {
        let component = components.get(index).ok_or(InstanceError::Structure)?;
        let mut generator = Generator::new(component, &timing, tz, &overrides, range)?;
        let result = generator.run(component, &timing, tz, budget, out);
        out.instances.append(&mut generator.collector.kept);
        result?;
    }
    for o in &overrides {
        let instance = Instance {
            start: o.start,
            end: o.end,
            explicit_end: o.explicit,
            recurrence_id: o.recurrence_id.clone(),
            source: Source::Override(o.index),
        };
        if instance.touches(range) {
            out.instances.push(instance);
        }
    }
    Ok(())
}

/// The reach of each of `count` components (see [`Metered::reach`]),
/// with `master`, the index of the master if it generates instances, and
/// its `overrides`; `dates` when the keys are days.
fn reaches(count: usize, master: Option<usize>, overrides: &[Override], dates: bool) -> Vec<i64> {
    let mut reach = alloc::vec![i64::MIN; count];
    for o in overrides {
        if let Some(slot) = reach.get_mut(o.index) {
            *slot = o.start;
        }
    }
    let Some(master) = master else {
        return reach;
    };
    // The generated instances before the key of the first future
    // override are the master's, those from one to the next the
    // earlier's, moved by its delta: their keys, and so their original
    // starts, are before the next key (a day starts within a day of its
    // midnight in UTC, offsets being less than a day).
    let bound = |key: i64| {
        if dates {
            key.saturating_add(2).saturating_mul(DAY)
        } else {
            key
        }
    };
    let mut futures: Vec<&Override> = overrides.iter().filter(|o| o.future).collect();
    futures.sort_by_key(|f| f.key);
    let (mut owner, mut delta) = (master, 0);
    for f in futures {
        if let Some(slot) = reach.get_mut(owner) {
            *slot = (*slot).max(bound(f.key).saturating_add(delta));
        }
        (owner, delta) = (f.index, f.delta);
    }
    if let Some(slot) = reach.get_mut(owner) {
        *slot = i64::MAX;
    }
    reach
}

/// The generation of the master's instances.
struct Generator<'o> {
    dates: bool,
    clock: Zone,
    spread: i64,
    collector: Collector<'o>,
}

impl<'o> Generator<'o> {
    fn new(
        component: &Component,
        timing: &Timing,
        tz: &mut Converter<'_>,
        overrides: &'o [Override],
        range: &Range<i64>,
    ) -> Result<Self, Stop> {
        let dates = matches!(timing.start, DateOrDateTime::Date(_));
        let (_, clock) = clock_of(&timing.start);
        let spread = tz.spread(&clock)?;
        let mut futures: Vec<&Override> = overrides.iter().filter(|o| o.future).collect();
        futures.sort_by_key(|f| f.key);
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
                        collector.exact.insert(key_of(tz, &value, dates)?);
                    }
                }
            }
        }
        Ok(Self {
            dates,
            clock,
            spread,
            collector,
        })
    }

    /// The local reading, on the master's clock, of the instant `utc`
    /// moved by the spread in the direction `sign`: a bound of the
    /// starts that can give instances overlapping the range.
    fn window(&self, tz: &mut Converter<'_>, utc: i64, sign: i64) -> Result<LocalDateTime, Stop> {
        let offset = tz.offset_at(&self.clock, utc)?;
        Ok(clamp_local(
            utc.saturating_add(i64::from(offset.0))
                .saturating_add(sign * self.spread),
        ))
    }

    /// Adds the generated start `local`; returns its instant.
    fn add(
        &mut self,
        tz: &mut Converter<'_>,
        timing: &Timing,
        local: LocalDateTime,
    ) -> Result<i64, Stop> {
        let start = tz.local_to_utc(&self.clock, local)?;
        let end = end_of(tz, local, &self.clock, start, timing.length)?;
        let (key, id) = if self.dates {
            (local.date.days(), DateOrDateTime::Date(local.date))
        } else {
            let id = DateTime {
                local,
                zone: self.clock.clone(),
            };
            (start, DateOrDateTime::DateTime(id))
        };
        let span = Span {
            start,
            end,
            explicit: timing.explicit,
        };
        self.collector.add(key, local.date.days(), id, span);
        Ok(start)
    }

    /// Generates the instances of the rules and the `RDATE`s.
    fn run(
        &mut self,
        component: &Component,
        timing: &Timing,
        tz: &mut Converter<'_>,
        budget: Budget,
        out: &mut Expansion,
    ) -> Result<(), Stop> {
        let rdates: Vec<DateOrPeriod> = component
            .properties_named("RDATE")
            .map(|p| p.date_list())
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .collect();
        let rules: Vec<Recur> = component
            .properties_named("RRULE")
            .map(|p| Recur::parse(&p.value))
            .collect::<Result<_, _>>()?;
        let cap = budget
            .max_instances
            .saturating_add(rdates.len())
            .saturating_add(1);
        let range = self.collector.range.clone();
        let shift = self
            .collector
            .futures
            .iter()
            .map(|f| f.delta.saturating_abs().saturating_add(f.end - f.start))
            .max()
            .unwrap_or(0);
        let longest = timing.length.most();
        let lower = self.window(
            tz,
            range.start.saturating_sub(longest).saturating_sub(shift),
            -1,
        )?;
        let upper = self.window(tz, range.end.saturating_add(shift), 1)?;
        if rules.is_empty() {
            let (anchor, _) = clock_of(&timing.start);
            self.add(tz, timing, anchor)?;
        }
        for rule in &rules {
            // A UTC UNTIL of a rule on another clock is compared in UTC.
            let until = match &rule.until {
                Some(DateOrDateTime::DateTime(dt))
                    if dt.zone == Zone::Utc && self.clock != Zone::Utc =>
                {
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
                    max_steps: 0,
                });
            if until.is_some() {
                occurrences = occurrences.with_until(None);
            }
            // The rule's steps are charged as they are spent, so that the
            // rules and the time zone work share one budget.
            let mut charged: usize = 0;
            loop {
                occurrences.set_max_steps(charged.saturating_add(tz.meter.remaining()));
                let next = occurrences.next();
                tz.meter.charge(occurrences.steps() - charged)?;
                charged = occurrences.steps();
                let Some(local) = next else { break };
                if let Some(until) = until {
                    let start = tz.local_to_utc(&self.clock, local)?;
                    if start > until.saturating_add(self.spread) {
                        break;
                    }
                    if start > until {
                        continue;
                    }
                }
                self.add(tz, timing, local)?;
                if self.collector.kept.len() > cap {
                    out.truncated = true;
                    break;
                }
            }
            if occurrences.truncated() {
                return Err(Stop::Exhausted);
            }
        }
        for item in rdates {
            let (value, period_end) = match item {
                DateOrPeriod::Date(value) => (value, None),
                DateOrPeriod::Period(period) => {
                    (DateOrDateTime::DateTime(period.start), Some(period.end))
                }
            };
            let start = utc(tz, &value)?;
            let (local, zone) = clock_of(&value);
            let (end, explicit) = match period_end {
                Some(PeriodEnd::End(end)) => {
                    (utc(tz, &DateOrDateTime::DateTime(end))?.max(start), true)
                }
                Some(PeriodEnd::Duration(duration)) => (
                    end_of(tz, local, &zone, start, Length::Nominal(duration))?,
                    false,
                ),
                None => (
                    end_of(tz, local, &zone, start, timing.length)?,
                    timing.explicit,
                ),
            };
            let key = if self.dates { local.date.days() } else { start };
            let span = Span {
                start,
                end,
                explicit,
            };
            self.collector.add(key, local.date.days(), value, span);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
