//! The work budget that the evaluation of filters, the shaping of
//! calendar data and free busy time share, and the reading of times and
//! recurrence sets that they have in common.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::Cell;
use core::cmp::Ordering;
use core::fmt;
use core::ops::Range;

use super::condition::SUPPORTED_COLLATION;
use super::matching::Collation;
use crate::icalendar::instances::{Expansion, Instance, Source, expand_metered};
use crate::icalendar::tz::{Converter, TzError};
use crate::icalendar::{
    Budget, Component, Date, DateOrDateTime, LocalDateTime, Period, PeriodEnd, Property, Timezones,
    Zone,
};
use crate::webdav::xml::Name;

pub(super) const DAY: i64 = 86_400;

/// The work that an evaluation ([`Filter::matches`](super::Filter::matches)), a
/// shaping of calendar data
/// ([`CalendarDataRequest::shape`](super::CalendarDataRequest::shape)) or a
/// free busy computation ([`FreeBusy::add`](super::FreeBusy::add)) may still
/// do: steps, instances and output bytes. Every piece of work that grows
/// with the input or the output is charged, so that the time spent and
/// the memory used follow the budget:
///
/// - each filter, component, property and parameter examined costs a step,
///   and each byte of the names compared (those of the length sought);
/// - each value read (a time, a list item, a text matched) costs a step and
///   its bytes, a text match also the length of the text, and the `TZID`
///   of a property its bytes once for all its values, which share it;
/// - grouping components into recurrence sets by `UID` costs a step and
///   the bytes that the comparisons of each lookup read;
/// - finding the zone of a `TZID` costs the bytes of the `TZID` for each
///   key that the lookup may compare (each level of the map, and each key
///   of a node, up to 11), once for the values that share it, such as
///   the instances of a recurrence set (a `TZID` is at most
///   [`TimeZone::MAX_TZID`](crate::icalendar::TimeZone::MAX_TZID) bytes);
/// - an expansion of recurring components costs the names of their
///   properties and the bytes of those that set their times, its own steps
///   (time zone work included) and a step and an instance for each
///   instance it returns;
/// - copying the calendar object costs a step per property and component
///   it holds; each component that `CALDAV:expand` writes costs a step per
///   property and component and the bytes of its names, parameters and
///   values from the output bytes, so that the output is bounded too;
/// - a `CALDAV:comp` selection costs a step per property and component, the
///   bytes of the names requested for each level of a sort of them (once
///   per shaping), and each byte compared in looking a name up;
/// - reading the zones of the object with
///   [`Timezones::from_calendar_metered`] costs the bytes of its
///   `VTIMEZONE`s and the steps of their `RRULE`s with `COUNT` (up to
///   [`TimeZone::BUILD_STEPS`](crate::icalendar::TimeZone::BUILD_STEPS)
///   a zone), as the example below does; [`Timezones::from_calendar`]
///   is not charged.
///
/// A budget bounds the work it is given to: [`DEFAULT`](Self::DEFAULT)
/// is the cap of one calendar object (1 000 000 steps take about 0.03 s
/// of CPU time), and [`for_report`](Self::for_report) the budget of a
/// whole report, which grows with its objects up to
/// [`REPORT_MAX`](Self::REPORT_MAX). One budget for a whole report
/// bounds the report (its work, and its memory: the responses, the busy
/// periods of a [`FreeBusy`](super::FreeBusy)); one per object bounds
/// each object, not the report, as the objects can be many. A server
/// bounds both: it makes the report's budget, gives each object a share
/// of it with [`take`](Self::take), capped at the object's budget, and
/// gives back what the object leaves with [`restore`](Self::restore):
///
/// ```
/// # use whitetext_core::caldav::{EvalBudget, EvalError, Filter};
/// # use whitetext_core::icalendar::{Component, Timezones};
/// fn matching<'c>(
///     filter: &Filter,
///     objects: &'c [Component],
/// ) -> Result<Vec<&'c Component>, EvalError> {
///     let mut report = EvalBudget::for_report(objects.len());
///     let mut found = Vec::new();
///     for object in objects {
///         let mut share = report.take(EvalBudget::DEFAULT);
///         // Zones that cannot be read leave their TZIDs unknown.
///         let matched = Timezones::from_calendar_metered(object, &mut share)
///             .map(Result::unwrap_or_default)
///             .and_then(|zones| filter.matches(object, &zones, &mut share));
///         report.restore(share);
///         if matched? {
///             found.push(object);
///         }
///     }
///     Ok(found)
/// }
/// ```
///
/// The share caps the memory of one object too: an expansion keeps at
/// most the instances its share has left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvalBudget {
    steps: usize,
    instances: usize,
    output: usize,
}

impl EvalBudget {
    /// The output bytes of [`new`](Self::new): 16 MiB.
    pub const DEFAULT_OUTPUT: usize = 16 << 20;

    /// The budget of one calendar object, that of [`Budget::DEFAULT`]:
    /// 1 000 000 steps and 100 000 instances, and
    /// [`DEFAULT_OUTPUT`](Self::DEFAULT_OUTPUT) bytes.
    pub const DEFAULT: Self = Self::new(Budget::DEFAULT);

    /// What [`for_report`](Self::for_report) gives for each calendar
    /// object: 20 000 steps, 200 instances and 16 KiB of output, many
    /// times what a usual object costs (a few hundred steps for one
    /// event or a weekly rule over a month), so that the objects that
    /// cost more borrow from the others.
    pub const PER_OBJECT: Self = Self {
        steps: 20_000,
        instances: 200,
        output: 16 << 10,
    };

    /// The most that [`for_report`](Self::for_report) gives:
    /// 200 000 000 steps, 5 000 000 instances and 256 MiB of output:
    /// the steps of 10 000 calendar objects, the instances of 25 000 and
    /// the output of 16 384, and about 2 000 steps each for 100 000.
    /// A million steps take about 0.03 s of CPU time for usual data and
    /// up to about 0.08 s for adversarial data (long `TZID`s), so this
    /// is between about 6 s and 16 s.
    pub const REPORT_MAX: Self = Self {
        steps: 200_000_000,
        instances: 5_000_000,
        output: 256 << 20,
    };

    /// The budget of a report on `objects` calendar objects:
    /// [`PER_OBJECT`](Self::PER_OBJECT) for each, at least
    /// [`DEFAULT`](Self::DEFAULT) and at most
    /// [`REPORT_MAX`](Self::REPORT_MAX) (in each of steps, instances and
    /// output bytes). Give each object a share of it with
    /// [`take`](Self::take) (see [`EvalBudget`]).
    pub const fn for_report(objects: usize) -> Self {
        const fn scale(each: usize, objects: usize, least: usize, most: usize) -> usize {
            let total = each.saturating_mul(objects);
            if total < least {
                least
            } else if total > most {
                most
            } else {
                total
            }
        }
        let (each, least, most) = (Self::PER_OBJECT, Self::DEFAULT, Self::REPORT_MAX);
        Self {
            steps: scale(each.steps, objects, least.steps, most.steps),
            instances: scale(each.instances, objects, least.instances, most.instances),
            output: scale(each.output, objects, least.output, most.output),
        }
    }

    /// A budget of `budget.max_steps` steps, `budget.max_instances`
    /// instances and [`DEFAULT_OUTPUT`](Self::DEFAULT_OUTPUT) output
    /// bytes.
    pub const fn new(budget: Budget) -> Self {
        Self {
            steps: budget.max_steps,
            instances: budget.max_instances,
            output: Self::DEFAULT_OUTPUT,
        }
    }

    /// The budget with `bytes` output bytes: the most that the components
    /// written by `CALDAV:expand` may hold.
    pub const fn with_output(mut self, bytes: usize) -> Self {
        self.output = bytes;
        self
    }

    /// The steps and instances left.
    pub fn remaining(&self) -> Budget {
        Budget {
            max_instances: self.instances,
            max_steps: self.steps,
        }
    }

    /// The output bytes left.
    pub fn remaining_output(&self) -> usize {
        self.output
    }

    /// Takes from this budget a share of at most `most` (each of steps,
    /// instances and output bytes), for one calendar object of a report.
    /// [`restore`](Self::restore) gives back what the object leaves.
    pub fn take(&mut self, most: Self) -> Self {
        let share = Self {
            steps: self.steps.min(most.steps),
            instances: self.instances.min(most.instances),
            output: self.output.min(most.output),
        };
        self.steps -= share.steps;
        self.instances -= share.instances;
        self.output -= share.output;
        share
    }

    /// Charges `steps` steps and `output` output bytes for work done
    /// outside the evaluation of calendar data, such as the reading of
    /// zones and the comparisons and messages of implicit scheduling;
    /// past the budget, it is spent and the charge fails.
    pub(crate) fn charge(&mut self, steps: usize, output: usize) -> Result<(), EvalError> {
        match (
            self.steps.checked_sub(steps),
            self.output.checked_sub(output),
        ) {
            (Some(steps), Some(output)) => {
                self.steps = steps;
                self.output = output;
                Ok(())
            }
            _ => {
                self.steps = 0;
                self.output = 0;
                Err(EvalError::Exhausted)
            }
        }
    }

    /// Gives back `output` bytes that a [`charge`](Self::charge) took
    /// for memory that is freed again, such as the keys and texts that
    /// implicit scheduling compares, so that the output bytes bound what
    /// is held at once. The sum saturates at `usize::MAX`. Once the steps
    /// are spent (as a failed charge spends them), nothing is given back:
    /// what failed stays failed.
    #[cfg(feature = "caldav-scheduling")]
    pub(crate) fn release(&mut self, output: usize) {
        if self.steps != 0 {
            self.output = self.output.saturating_add(output);
        }
    }

    /// Charges `instances` instances, such as those that implicit
    /// scheduling expands to check a `RECURRENCE-ID`; past the budget, the
    /// instances are spent and the charge fails.
    #[cfg(feature = "caldav-scheduling")]
    pub(crate) fn charge_instances(&mut self, instances: usize) -> Result<(), EvalError> {
        match self.instances.checked_sub(instances) {
            Some(left) => {
                self.instances = left;
                Ok(())
            }
            None => {
                self.instances = 0;
                Err(EvalError::Exhausted)
            }
        }
    }

    /// Gives back `rest`, what is left of a share that
    /// [`take`](Self::take) gave. Giving back more than was taken is a
    /// misuse that grows the budget past what it was given; the sums
    /// saturate at `usize::MAX` rather than overflow.
    pub fn restore(&mut self, rest: Self) {
        self.steps = self.steps.saturating_add(rest.steps);
        self.instances = self.instances.saturating_add(rest.instances);
        self.output = self.output.saturating_add(rest.output);
    }
}

impl Default for EvalBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why an evaluation, a shaping or a free busy computation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvalError {
    /// The [`EvalBudget`] ran out: the server cannot answer within its
    /// limits. It answers 507 (Insufficient Storage), with the
    /// `DAV:number-of-matches-within-limits` postcondition of a
    /// `CALDAV:calendar-query` (RFC 4791 §7.8), or another 5xx status.
    Exhausted,
    /// A text match names a collation that is not evaluated here: a
    /// server refuses the request first with 403 (Forbidden) and the
    /// [`SUPPORTED_COLLATION`] precondition (RFC 4791 §7.8).
    UnsupportedCollation(Collation),
    /// A filter built in code is nested deeper than
    /// [`Filter::MAX_DEPTH`](super::Filter::MAX_DEPTH), or a calendar data
    /// request deeper than
    /// [`CalendarDataRequest::MAX_DEPTH`](super::CalendarDataRequest::MAX_DEPTH).
    TooDeep,
}

impl EvalError {
    /// The precondition that a server reports in a `DAV:error` body, if
    /// any: [`SUPPORTED_COLLATION`] for an unsupported collation.
    pub fn condition(&self) -> Option<Name> {
        match self {
            Self::UnsupportedCollation(_) => Some(SUPPORTED_COLLATION),
            Self::Exhausted | Self::TooDeep => None,
        }
    }
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted => f.write_str("CalDAV evaluation past its budget"),
            Self::UnsupportedCollation(c) => write!(f, "unsupported collation {c}"),
            Self::TooDeep => f.write_str("CalDAV filter or request nested too deep"),
        }
    }
}

impl core::error::Error for EvalError {}

/// Whether a time is absent, unreadable or at an instant.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Time {
    Absent,
    Invalid,
    At(i64),
}

/// A recurrence set expanded: the sibling indices of the components
/// given to the expansion, and the expansion, `None` when the times
/// cannot be read.
pub(super) struct SetExpansion {
    pub(super) members: Vec<usize>,
    pub(super) expansion: Option<Expansion>,
    /// By position, an instant at or after the start of every instance
    /// of the member, whatever the range (`i64::MAX` for the one that a
    /// rule may extend without end).
    pub(super) reach: Vec<i64>,
}

impl SetExpansion {
    /// The position in [`members`](Self::members) of the component that
    /// describes `instance`.
    pub(super) fn position(&self, instance: &Instance) -> Option<usize> {
        match instance.source {
            Source::Master => self.expansion.as_ref()?.master,
            Source::Override(at) | Source::Range(at) => Some(at),
        }
    }

    /// The sibling index of the component that describes `instance`.
    pub(super) fn owner(&self, instance: &Instance) -> Option<usize> {
        self.members.get(self.position(instance)?).copied()
    }

    /// Which members describe an instance that passes its test (`tests`,
    /// by position) over `range`.
    pub(super) fn passing(&self, tests: &[InstanceTest], range: &Range<i64>) -> Vec<bool> {
        let mut passing = alloc::vec![false; self.members.len()];
        for instance in self.instances() {
            if let Some(at) = self.position(instance)
                && let (Some(test), Some(flag)) = (tests.get(at), passing.get_mut(at))
                && !*flag
            {
                *flag = test.passes(instance, range);
            }
        }
        passing
    }

    /// Whether the budget cut the expansion short.
    pub(super) fn truncated(&self) -> bool {
        self.expansion.as_ref().is_some_and(|e| e.truncated)
    }

    /// The instances, none when the times cannot be read.
    pub(super) fn instances(&self) -> &[Instance] {
        self.expansion.as_ref().map_or(&[], |e| &e.instances)
    }
}

/// The work of one evaluation: time zone conversions and expansions
/// within the budget.
pub(super) struct Work<'z> {
    tz: Converter<'z>,
    instances: usize,
    output: usize,
}

impl<'z> Work<'z> {
    pub(super) fn new(zones: &'z Timezones, budget: &EvalBudget) -> Self {
        Self {
            tz: Converter::new(zones, budget.steps),
            instances: budget.instances,
            output: budget.output,
        }
    }

    /// Takes the work done from `budget`.
    pub(super) fn finish(self, budget: &mut EvalBudget) {
        budget.steps = self.tz.meter.remaining();
        budget.instances = self.instances;
        budget.output = self.output;
    }

    /// The date, on the clock of floating time, at the instant `utc`.
    pub(super) fn floating_date(&mut self, utc: i64) -> Result<Option<Date>, EvalError> {
        let offset = match self.tz.offset_at(&Zone::Floating, utc) {
            Ok(offset) => offset,
            Err(TzError::Exhausted) => return Err(EvalError::Exhausted),
            Err(TzError::UnknownTimeZone | TzError::OutOfRange) => return Ok(None),
        };
        let local = utc.saturating_add(i64::from(offset.0));
        Ok(Date::from_days(local.div_euclid(DAY)))
    }

    /// Charges `bytes` of output.
    pub(super) fn charge_output(&mut self, bytes: usize) -> Result<(), EvalError> {
        let left = self.output.checked_sub(bytes);
        self.output = left.unwrap_or(0);
        left.map(|_| ()).ok_or(EvalError::Exhausted)
    }

    pub(super) fn charge(&mut self, steps: usize) -> Result<(), EvalError> {
        self.tz
            .meter
            .charge(steps)
            .map_err(|_| EvalError::Exhausted)
    }

    /// The instant of a value; `None` when it cannot be read.
    pub(super) fn instant(&mut self, value: &DateOrDateTime) -> Result<Option<i64>, EvalError> {
        match self.tz.instant(value) {
            Ok(t) => Ok(Some(t)),
            Err(TzError::Exhausted) => Err(EvalError::Exhausted),
            Err(TzError::UnknownTimeZone | TzError::OutOfRange) => Ok(None),
        }
    }

    /// The instant of a wall clock reading in `zone`.
    pub(super) fn local_instant(
        &mut self,
        zone: &Zone,
        local: LocalDateTime,
    ) -> Result<Option<i64>, EvalError> {
        match self.tz.local_to_utc(zone, local) {
            Ok(t) => Ok(Some(t)),
            Err(TzError::Exhausted) => Err(EvalError::Exhausted),
            Err(TzError::UnknownTimeZone | TzError::OutOfRange) => Ok(None),
        }
    }

    /// Whether `a` and `b` are equal without regard to ASCII case: a step,
    /// and one per byte compared.
    pub(super) fn same_name(&mut self, a: &str, b: &str) -> Result<bool, EvalError> {
        if a.len() != b.len() {
            self.charge(1)?;
            return Ok(false);
        }
        let mut compared = 0usize;
        let equal = a.bytes().zip(b.bytes()).all(|(x, y)| {
            compared += 1;
            x.eq_ignore_ascii_case(&y)
        });
        self.charge(compared.saturating_add(1))?;
        Ok(equal)
    }

    /// The first property `name` of `component`, a step charged for each
    /// property examined (see [`same_name`](Self::same_name)).
    pub(super) fn property<'c>(
        &mut self,
        component: &'c Component,
        name: &str,
    ) -> Result<Option<&'c Property>, EvalError> {
        for property in &component.properties {
            if self.same_name(&property.name, name)? {
                return Ok(Some(property));
            }
        }
        Ok(None)
    }

    /// Whether `component` has a property `name`.
    pub(super) fn has(&mut self, component: &Component, name: &str) -> Result<bool, EvalError> {
        Ok(self.property(component, name)?.is_some())
    }

    /// The properties `name` of `component`, all of them examined.
    pub(super) fn properties<'c>(
        &mut self,
        component: &'c Component,
        name: &str,
    ) -> Result<Vec<&'c Property>, EvalError> {
        let mut found = Vec::new();
        for property in &component.properties {
            if self.same_name(&property.name, name)? {
                found.push(property);
            }
        }
        Ok(found)
    }

    /// The first value of the parameter `name` of `property`, a step
    /// charged for each parameter examined.
    pub(super) fn parameter<'p>(
        &mut self,
        property: &'p Property,
        name: &str,
    ) -> Result<Option<&'p str>, EvalError> {
        for parameter in &property.parameters {
            if self.same_name(&parameter.name, name)? {
                return Ok(Some(parameter.value()));
            }
        }
        Ok(None)
    }

    /// Whether the parameter `name` of `property` is `value`, compared
    /// without regard to ASCII case.
    pub(super) fn parameter_is(
        &mut self,
        property: &Property,
        name: &str,
        value: &str,
    ) -> Result<bool, EvalError> {
        match self.parameter(property, name)? {
            Some(found) => self.same_name(found, value),
            None => Ok(false),
        }
    }

    /// The time of the first property `name` of `component`.
    pub(super) fn time_of(&mut self, component: &Component, name: &str) -> Result<Time, EvalError> {
        let Some(property) = self.property(component, name)? else {
            return Ok(Time::Absent);
        };
        self.charge(property_bytes(property))?;
        let Ok(value) = property.date_or_date_time() else {
            return Ok(Time::Invalid);
        };
        Ok(self.instant(&value)?.map_or(Time::Invalid, Time::At))
    }

    /// The start and end of a period; `None` when it cannot be read.
    pub(super) fn period_span(&mut self, period: &Period) -> Result<Option<(i64, i64)>, EvalError> {
        let start = DateOrDateTime::DateTime(period.start.clone());
        let Some(start) = self.instant(&start)? else {
            return Ok(None);
        };
        let end = match &period.end {
            PeriodEnd::End(end) => match self.instant(&DateOrDateTime::DateTime(end.clone()))? {
                Some(end) => end,
                None => return Ok(None),
            },
            PeriodEnd::Duration(duration) => start.saturating_add(duration.as_seconds()),
        };
        Ok(Some((start, end.max(start))))
    }

    /// The zone of the date-times of `property`, its `TZID` read (and
    /// charged) once for all its values, which share it.
    pub(super) fn zone_of(&mut self, property: &Property) -> Result<Zone, EvalError> {
        let tzid = self.parameter(property, "TZID")?;
        if let Some(tzid) = tzid {
            self.charge(tzid.len().saturating_add(1))?;
        }
        Ok(Zone::of_tzid(tzid))
    }

    /// The periods of a `FREEBUSY` property that can be read.
    pub(super) fn periods(&mut self, property: &Property) -> Result<Vec<(i64, i64)>, EvalError> {
        let zone = self.zone_of(property)?;
        let mut spans = Vec::new();
        for item in property.value.split(',') {
            self.charge(item.len().saturating_add(1))?;
            if let Ok(period) = Period::parse_in(item, &zone)
                && let Some(span) = self.period_span(&period)?
            {
                spans.push(span);
            }
        }
        Ok(spans)
    }

    /// Expands the recurrence set of the sibling indices `set` over
    /// `range`: the components that have a start (see
    /// [`has_instances`](Self::has_instances)). The expansion reads the
    /// properties of each: their names, and the values of the recurrence
    /// properties, are charged, besides the steps that it counts.
    pub(super) fn expand_set(
        &mut self,
        siblings: &[Component],
        set: &[usize],
        range: Range<i64>,
    ) -> Result<SetExpansion, EvalError> {
        let mut members = Vec::with_capacity(set.len());
        for &index in set {
            if let Some(component) = siblings.get(index)
                && self.has_instances(component)?
            {
                self.charge(expansion_bytes(component))?;
                members.push(index);
            }
        }
        let components: Vec<&Component> = members.iter().filter_map(|&i| siblings.get(i)).collect();
        self.charge(components.len().saturating_add(1))?;
        let budget = Budget {
            max_instances: self.instances,
            max_steps: self.tz.meter.remaining(),
        };
        let metered = expand_metered(&components, self.tz.zones(), range, budget);
        self.charge(metered.spent)?;
        let expansion = metered.result.ok();
        if let Some(expansion) = &expansion {
            self.instances = self.instances.saturating_sub(expansion.instances.len());
            // The instances are sorted.
            self.charge(expansion.instances.len())?;
        }
        Ok(SetExpansion {
            members,
            expansion,
            reach: metered.reach,
        })
    }

    /// Groups the `candidates` (indices of `siblings`) by name and `UID`:
    /// the sets, as sibling indices, and the set of each candidate. A
    /// component without `UID` is a set of its own. Each lookup costs a
    /// step and the bytes that its comparisons read.
    pub(super) fn recurrence_sets(
        &mut self,
        siblings: &[Component],
        candidates: &[usize],
    ) -> Result<(Vec<Vec<usize>>, Vec<usize>), EvalError> {
        let read = Cell::new(0usize);
        // The counter that the keys share does not take part in their order.
        #[allow(clippy::mutable_key_type)]
        let mut by_uid: BTreeMap<SetKey<'_>, usize> = BTreeMap::new();
        let mut sets: Vec<Vec<usize>> = Vec::new();
        let mut set_of = Vec::with_capacity(candidates.len());
        for &index in candidates {
            let Some(component) = siblings.get(index) else {
                continue;
            };
            let fresh = sets.len();
            let set = match self.property(component, "UID")? {
                Some(uid) => {
                    let key = SetKey {
                        name: &component.name,
                        uid: &uid.value,
                        read: &read,
                    };
                    let set = *by_uid.entry(key).or_insert(fresh);
                    self.charge(read.take().saturating_add(1))?;
                    set
                }
                None => fresh,
            };
            if set == fresh {
                sets.push(Vec::new());
            }
            if let Some(members) = sets.get_mut(set) {
                members.push(index);
            }
            set_of.push(set);
        }
        Ok((sets, set_of))
    }

    /// Whether a component of a recurrence set has a start to expand: an
    /// override always (its `RECURRENCE-ID`), a `VTODO` with `DTSTART` or
    /// `DUE`, another with `DTSTART`.
    pub(super) fn has_instances(&mut self, component: &Component) -> Result<bool, EvalError> {
        Ok(self.has(component, "RECURRENCE-ID")?
            || self.has(component, "DTSTART")?
            || (component.name == "VTODO" && self.has(component, "DUE")?))
    }

    /// A `VTODO` without `DTSTART`, `DUE` and `RECURRENCE-ID`, tested on
    /// `COMPLETED` and `CREATED`.
    pub(super) fn is_undated_todo(&mut self, component: &Component) -> Result<bool, EvalError> {
        Ok(component.name == "VTODO" && !self.has_instances(component)?)
    }

    /// The test of §9.9 for the instances that `component` describes.
    pub(super) fn instance_test(
        &mut self,
        component: &Component,
    ) -> Result<InstanceTest, EvalError> {
        if component.name != "VTODO" {
            return Ok(InstanceTest::Event);
        }
        let due = self.has(component, "DUE")?;
        let dtstart =
            self.has(component, "DTSTART")? || (self.has(component, "RECURRENCE-ID")? && !due);
        let duration = self.has(component, "DURATION")?;
        Ok(InstanceTest::Todo {
            dtstart,
            duration,
            due,
        })
    }

    /// The tests of the members of an expansion, by position.
    pub(super) fn member_tests(
        &mut self,
        siblings: &[Component],
        expansion: &SetExpansion,
    ) -> Result<Vec<InstanceTest>, EvalError> {
        let mut tests = Vec::with_capacity(expansion.members.len());
        for component in expansion.members.iter().filter_map(|&i| siblings.get(i)) {
            tests.push(self.instance_test(component)?);
        }
        Ok(tests)
    }
}

/// A key of the recurrence sets, a component name and a `UID`, that
/// counts in `read` the bytes that its comparisons read, so that a lookup
/// is charged what it does, whatever the keys.
struct SetKey<'a> {
    name: &'a str,
    uid: &'a str,
    read: &'a Cell<usize>,
}

impl Ord for SetKey<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        let mut read = 0usize;
        let order = compare_counting(self.name, other.name, &mut read)
            .then_with(|| compare_counting(self.uid, other.uid, &mut read));
        self.read.set(self.read.get().saturating_add(read));
        order
    }
}

impl PartialOrd for SetKey<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for SetKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for SetKey<'_> {}

/// Compares `a` and `b` byte by byte, adding the bytes read (the common
/// prefix and one) to `read`.
fn compare_counting(a: &str, b: &str, read: &mut usize) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let common = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    *read = read.saturating_add(common).saturating_add(1);
    a.get(common..).cmp(&b.get(common..))
}

/// The bytes of a property: its name, value and parameters.
pub(super) fn property_bytes(property: &Property) -> usize {
    let parameters = property.parameters.iter().fold(0usize, |total, p| {
        p.values
            .iter()
            .fold(total.saturating_add(p.name.len() + 1), |t, v| {
                t.saturating_add(v.len() + 1)
            })
    });
    parameters
        .saturating_add(property.name.len())
        .saturating_add(property.value.len())
        .saturating_add(1)
}

/// What an expansion reads of a component: the names of its
/// properties, and the parameters and values of those that set its
/// times and recurrence.
fn expansion_bytes(component: &Component) -> usize {
    component.properties.iter().fold(1usize, |total, p| {
        let read = matches!(
            p.name.as_str(),
            "DTSTART"
                | "DTEND"
                | "DUE"
                | "DURATION"
                | "RECURRENCE-ID"
                | "RRULE"
                | "RDATE"
                | "EXDATE"
        );
        total.saturating_add(if read {
            property_bytes(p)
        } else {
            p.name.len() + 1
        })
    })
}

/// How the instances of a component are tested against a time range: the
/// `VTODO` table of §9.9 on the properties that the component has, the
/// `VEVENT` one (which is also that of `VJOURNAL`) otherwise.
#[derive(Clone, Copy, Debug)]
pub(super) enum InstanceTest {
    Event,
    Todo {
        dtstart: bool,
        duration: bool,
        due: bool,
    },
}

impl InstanceTest {
    /// Whether `instance` passes the test over `range`.
    pub(super) fn passes(self, instance: &Instance, range: &Range<i64>) -> bool {
        let Self::Todo {
            dtstart,
            duration,
            due,
        } = self
        else {
            return instance.overlaps(range);
        };
        let (s, e) = (range.start, range.end);
        let (start, end) = (instance.start, instance.end);
        match (dtstart, duration, due) {
            (true, _, true) => (s < end || s <= start) && (e > start || e >= end),
            (true, true, false) => s <= end && (e > start || e >= end),
            (true, false, false) => s <= start && e > start,
            (false, _, _) => s < end && e >= end,
        }
    }
}

#[cfg(test)]
#[path = "work_tests.rs"]
mod tests;
