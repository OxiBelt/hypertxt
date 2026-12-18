//! The busy time of a `CALDAV:free-busy-query` report (RFC 4791 §7.10);
//! see [`FreeBusy`].

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use super::matching::TimeRange;
use super::shape::utc_text;
use super::work::{EvalBudget, EvalError, Work};
use crate::icalendar::{Component, DateTime, LocalDateTime, Parameter, Property, Timezones};

/// A type of busy time (RFC 5545 §3.2.9), in the order a period lists
/// them when they start together.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BusyType {
    /// `BUSY`.
    Busy,
    /// `BUSY-UNAVAILABLE`.
    BusyUnavailable,
    /// `BUSY-TENTATIVE`.
    BusyTentative,
}

impl BusyType {
    /// The `FBTYPE` value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Busy => "BUSY",
            Self::BusyUnavailable => "BUSY-UNAVAILABLE",
            Self::BusyTentative => "BUSY-TENTATIVE",
        }
    }

    /// The type of an `FBTYPE` value, compared without regard to case:
    /// `None` for `FREE`, [`Busy`](Self::Busy) for an extension.
    pub fn from_fbtype(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("FREE") {
            None
        } else if value.eq_ignore_ascii_case("BUSY-UNAVAILABLE") {
            Some(Self::BusyUnavailable)
        } else if value.eq_ignore_ascii_case("BUSY-TENTATIVE") {
            Some(Self::BusyTentative)
        } else {
            Some(Self::Busy)
        }
    }
}

/// A busy period, in seconds since 1970-01-01T00:00:00Z.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BusyPeriod {
    /// The type.
    pub kind: BusyType,
    /// The start.
    pub start: i64,
    /// The end, after the start.
    pub end: i64,
}

/// The busy time of calendar objects in a time range, for a
/// `CALDAV:free-busy-query` report (RFC 4791 §7.10).
///
/// [`FreeBusy`] collects the busy time of the calendar objects that a
/// report targets, one at a time, within the time range of the request:
///
/// - each instance of a `VEVENT` that overlaps the range (the test of
///   §9.9), unless the component that describes it is
///   `TRANSP:TRANSPARENT` or `STATUS:CANCELLED` (`FREE` in the table of
///   §7.10, which is not returned): `BUSY-TENTATIVE` for
///   `STATUS:TENTATIVE`, `BUSY` otherwise (`CONFIRMED`, none, or an
///   extension);
/// - the `FREEBUSY` periods of `VFREEBUSY` components, with their
///   `FBTYPE` (`BUSY` by default; `FREE` left out; an extension counted
///   as `BUSY`).
///
/// Instances that take no time are not busy time. The periods are
/// clipped to the range, and those of one type that overlap or touch are
/// coalesced (§7.10); periods of different types may overlap. Other
/// components (`VTODO`, `VJOURNAL`, `VAVAILABILITY`) are not considered.
///
/// The result is a `VFREEBUSY` ([`FreeBusy::to_component`]) whose
/// `DTSTART` and `DTEND` are the range (left out for an open end) and
/// whose busy periods are `FREEBUSY` properties, one per period, by
/// start, in UTC with a duration, as in the example of §7.10.1.
///
/// The periods are coalesced when those added since the last time
/// outnumber those then kept, so that adding many calendar objects takes
/// time in proportion to their periods (and its logarithm), and memory in
/// proportion to the coalesced periods and those of the last object. The
/// [`EvalBudget`] of a report, shared by its calendar objects, bounds the
/// periods found; the periods kept are bounded besides, by
/// [`DEFAULT_MAX_PERIODS`](Self::DEFAULT_MAX_PERIODS) or
/// [`with_max_periods`](Self::with_max_periods): past it, once coalesced,
/// [`add`](Self::add) fails with [`EvalError::Exhausted`], then and for
/// every later calendar object, and the busy time is incomplete.
///
/// A range without an end (§9.9 allows one) leaves the instances of a rule
/// without an end unbounded: their expansion exhausts any budget. A server
/// ends such a range itself, at a horizon of its choosing, and reports that
/// end in `DTEND`, rather than answer 507 for every recurring event.
#[derive(Clone, Debug)]
pub struct FreeBusy {
    range: TimeRange,
    busy: Vec<BusyPeriod>,
    /// How many periods of `busy` were coalesced last.
    coalesced: usize,
    /// The most periods kept, coalesced.
    max_periods: usize,
    /// Whether more than `max_periods` were found.
    full: bool,
}

impl PartialEq for FreeBusy {
    fn eq(&self, other: &Self) -> bool {
        self.range == other.range && self.periods() == other.periods()
    }
}

impl Eq for FreeBusy {}

impl FreeBusy {
    /// The most busy periods kept by default, coalesced: 100 000.
    pub const DEFAULT_MAX_PERIODS: usize = 100_000;

    /// No busy time yet in `range`, the `CALDAV:time-range` of the
    /// request.
    pub fn new(range: TimeRange) -> Self {
        Self {
            range,
            busy: Vec::new(),
            coalesced: 0,
            max_periods: Self::DEFAULT_MAX_PERIODS,
            full: false,
        }
    }

    /// Keeps at most `max` busy periods, coalesced, rather than
    /// [`DEFAULT_MAX_PERIODS`](Self::DEFAULT_MAX_PERIODS).
    pub fn with_max_periods(mut self, max: usize) -> Self {
        self.max_periods = max;
        self
    }

    /// The range.
    pub fn range(&self) -> TimeRange {
        self.range
    }

    /// Adds the busy time of `calendar`, a calendar object, its times read
    /// with `zones`, within `budget`, which the [report](EvalBudget)
    /// shares. On failure, the busy time found in `calendar` before it is
    /// kept; past the most periods kept, it fails at once.
    pub fn add(
        &mut self,
        calendar: &Component,
        zones: &Timezones,
        budget: &mut EvalBudget,
    ) -> Result<(), EvalError> {
        if self.full {
            return Err(EvalError::Exhausted);
        }
        let mut work = Work::new(zones, budget);
        let result = self.collect(calendar, &mut work);
        work.finish(budget);
        if self.busy.len() > self.coalesced.saturating_mul(2) {
            self.compact()?;
        }
        result
    }

    /// Coalesces the periods; fails past the most kept.
    fn compact(&mut self) -> Result<(), EvalError> {
        self.busy = coalesce(core::mem::take(&mut self.busy));
        self.coalesced = self.busy.len();
        if self.busy.len() > self.max_periods {
            self.full = true;
            return Err(EvalError::Exhausted);
        }
        Ok(())
    }

    fn collect(&mut self, calendar: &Component, work: &mut Work<'_>) -> Result<(), EvalError> {
        let range = self.range.to_range();
        let siblings = &calendar.components;
        work.charge(siblings.len().saturating_add(1))?;
        let events: Vec<usize> = siblings
            .iter()
            .enumerate()
            .filter(|(_, c)| c.name == "VEVENT")
            .map(|(i, _)| i)
            .collect();
        let (sets, _) = work.recurrence_sets(siblings, &events)?;
        for set in &sets {
            let expansion = work.expand_set(siblings, set, range.clone())?;
            let mut kinds = Vec::with_capacity(expansion.members.len());
            for event in expansion.members.iter().filter_map(|&i| siblings.get(i)) {
                kinds.push(event_type(work, event)?);
            }
            for instance in expansion.instances() {
                let kind = expansion.position(instance).and_then(|at| kinds.get(at));
                if let Some(&Some(kind)) = kind
                    && instance.overlaps(&range)
                {
                    self.push(kind, instance.start, instance.end, &range)?;
                }
            }
            if expansion.truncated() {
                return Err(EvalError::Exhausted);
            }
        }
        for freebusy in calendar.components.iter().filter(|c| c.name == "VFREEBUSY") {
            for property in work.properties(freebusy, "FREEBUSY")? {
                let kind = work.parameter(property, "FBTYPE")?;
                if let Some(kind) = kind {
                    work.charge(kind.len())?;
                }
                let kind = kind.map_or(Some(BusyType::Busy), BusyType::from_fbtype);
                let Some(kind) = kind else { continue };
                for (start, end) in work.periods(property)? {
                    self.push(kind, start, end, &range)?;
                }
            }
        }
        Ok(())
    }

    /// Adds a period, clipped to `range`, if it takes time in it; the
    /// periods are coalesced when they reach twice the most kept.
    fn push(
        &mut self,
        kind: BusyType,
        start: i64,
        end: i64,
        range: &Range<i64>,
    ) -> Result<(), EvalError> {
        let (start, end) = (start.max(range.start), end.min(range.end));
        if end > start {
            self.busy.push(BusyPeriod { kind, start, end });
            if self.busy.len() > self.max_periods.saturating_mul(2) {
                self.compact()?;
            }
        }
        Ok(())
    }

    /// The busy periods, coalesced, by start and then type: a sort of
    /// those kept, which [`to_component`](Self::to_component) does once.
    pub fn periods(&self) -> Vec<BusyPeriod> {
        coalesce(self.busy.clone())
    }

    /// The `VFREEBUSY` component, stamped at `dtstamp` (UTC).
    pub fn to_component(&self, dtstamp: LocalDateTime) -> Component {
        let mut out =
            Component::new("VFREEBUSY").with_property(Property::new("DTSTAMP", utc(dtstamp)));
        if let Some(start) = self.range.start {
            out.properties.push(Property::new("DTSTART", utc(start)));
        }
        if let Some(end) = self.range.end {
            out.properties.push(Property::new("DTEND", utc(end)));
        }
        for period in self.periods() {
            let value = alloc::format!(
                "{}/{}",
                utc_text(period.start),
                duration(period.end.saturating_sub(period.start))
            );
            let mut property = Property::new("FREEBUSY", value);
            if period.kind != BusyType::Busy {
                property = property.with_parameter(Parameter::new("FBTYPE", period.kind.as_str()));
            }
            out.properties.push(property);
        }
        out
    }

    /// The response body of the report (§7.10): a `VCALENDAR` with
    /// `VERSION:2.0`, `PRODID` and the `VFREEBUSY`.
    pub fn to_calendar(&self, prodid: &str, dtstamp: LocalDateTime) -> Component {
        Component::new("VCALENDAR")
            .with_property(Property::new("VERSION", "2.0"))
            .with_property(Property::text_property("PRODID", prodid))
            .with_component(self.to_component(dtstamp))
    }
}

fn utc(value: LocalDateTime) -> String {
    alloc::format!("{}", DateTime::utc(value))
}

/// The busy type of a `VEVENT`, `None` when it is free (§7.10).
fn event_type(work: &mut Work<'_>, event: &Component) -> Result<Option<BusyType>, EvalError> {
    let mut is = |name: &str, value: &str| match work.property(event, name)? {
        Some(property) => work.same_name(&property.value, value),
        None => Ok(false),
    };
    Ok(
        if is("TRANSP", "TRANSPARENT")? || is("STATUS", "CANCELLED")? {
            None
        } else if is("STATUS", "TENTATIVE")? {
            Some(BusyType::BusyTentative)
        } else {
            Some(BusyType::Busy)
        },
    )
}

/// Merges the periods of one type that overlap or touch; sorts them by
/// start and then type.
fn coalesce(mut busy: Vec<BusyPeriod>) -> Vec<BusyPeriod> {
    busy.sort_by_key(|p| (p.kind, p.start, p.end));
    let mut out: Vec<BusyPeriod> = Vec::with_capacity(busy.len());
    for period in busy {
        match out.last_mut() {
            Some(last) if last.kind == period.kind && period.start <= last.end => {
                last.end = last.end.max(period.end);
            }
            _ => out.push(period),
        }
    }
    out.sort_by_key(|p| (p.start, p.kind, p.end));
    out
}

/// A positive duration of `seconds` (RFC 5545 §3.3.6): days, then the
/// hours, minutes and seconds from the first to the last that is not
/// zero, as the grammar wants them contiguous.
fn duration(seconds: i64) -> String {
    let seconds = seconds.max(0);
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let mut out = String::from("P");
    if days > 0 {
        out.push_str(&alloc::format!("{days}D"));
    }
    if rest > 0 || days == 0 {
        let units = [(rest / 3600, 'H'), (rest / 60 % 60, 'M'), (rest % 60, 'S')];
        let first = units.iter().position(|u| u.0 != 0).unwrap_or(2);
        let last = units.iter().rposition(|u| u.0 != 0).unwrap_or(2);
        out.push('T');
        for (value, unit) in units.iter().take(last + 1).skip(first) {
            out.push_str(&alloc::format!("{value}{unit}"));
        }
    }
    out
}

#[cfg(test)]
#[path = "freebusy_tests.rs"]
mod tests;
