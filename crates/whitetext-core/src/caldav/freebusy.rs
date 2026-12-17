//! The busy time of a `CALDAV:free-busy-query` report (RFC 4791 §7.10);
//! see [`FreeBusy`].

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use super::matching::TimeRange;
use super::shape::utc_text;
use super::work::{EvalBudget, EvalError, Work, recurrence_sets};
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeBusy {
    range: TimeRange,
    busy: Vec<BusyPeriod>,
}

impl FreeBusy {
    /// No busy time yet in `range`, the `CALDAV:time-range` of the
    /// request.
    pub fn new(range: TimeRange) -> Self {
        Self {
            range,
            busy: Vec::new(),
        }
    }

    /// The range.
    pub fn range(&self) -> TimeRange {
        self.range
    }

    /// Adds the busy time of `calendar`, a calendar object, its times read
    /// with `zones`, within `budget`. On failure, the busy time found in
    /// `calendar` before it is kept.
    pub fn add(
        &mut self,
        calendar: &Component,
        zones: &Timezones,
        budget: &mut EvalBudget,
    ) -> Result<(), EvalError> {
        let mut work = Work::new(zones, budget);
        let result = self.collect(calendar, &mut work);
        work.finish(budget);
        self.busy = coalesce(core::mem::take(&mut self.busy));
        result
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
        let (sets, _) = recurrence_sets(siblings, &events);
        for set in &sets {
            let expansion = work.expand_set(siblings, set, range.clone())?;
            for instance in expansion.instances() {
                let Some(event) = expansion.owner(instance).and_then(|i| siblings.get(i)) else {
                    continue;
                };
                if instance.overlaps(&range)
                    && let Some(kind) = event_type(event)
                {
                    self.push(kind, instance.start, instance.end, &range);
                }
            }
            if expansion.truncated() {
                return Err(EvalError::Exhausted);
            }
        }
        for freebusy in calendar.components_named("VFREEBUSY") {
            for property in freebusy.properties_named("FREEBUSY") {
                let kind = property
                    .parameter_value("FBTYPE")
                    .map_or(Some(BusyType::Busy), BusyType::from_fbtype);
                let Some(kind) = kind else { continue };
                for (start, end) in work.periods(property)? {
                    self.push(kind, start, end, &range);
                }
            }
        }
        Ok(())
    }

    /// Adds a period, clipped to `range`, if it takes time in it.
    fn push(&mut self, kind: BusyType, start: i64, end: i64, range: &Range<i64>) {
        let (start, end) = (start.max(range.start), end.min(range.end));
        if end > start {
            self.busy.push(BusyPeriod { kind, start, end });
        }
    }

    /// The busy periods, coalesced, by start and then type.
    pub fn periods(&self) -> &[BusyPeriod] {
        &self.busy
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
        for period in &self.busy {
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
fn event_type(event: &Component) -> Option<BusyType> {
    let is = |name: &str, value: &str| {
        event
            .property(name)
            .is_some_and(|p| p.value.eq_ignore_ascii_case(value))
    };
    if is("TRANSP", "TRANSPARENT") || is("STATUS", "CANCELLED") {
        None
    } else if is("STATUS", "TENTATIVE") {
        Some(BusyType::BusyTentative)
    } else {
        Some(BusyType::Busy)
    }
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
