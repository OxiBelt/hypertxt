//! Whether the `RECURRENCE-ID`s that a change or a message names are
//! instances of a master's recurrence set: one expansion of the master
//! over the span of the values, charged to the budget.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use super::itip::{charge, property_size, recurrence_id, size};
use super::object::value_key;
use super::scheduler::SchedulingError;
use crate::caldav::EvalBudget;
use crate::icalendar::instances::{Source, expand_metered};
use crate::icalendar::tz::{Converter, TzError};
use crate::icalendar::{Component, DateOrDateTime, Property, Timezones, Zone};

/// A date or date-time value to look up: the property that holds it (a
/// `RECURRENCE-ID`, or an `EXDATE`, for its `TZID` and `VALUE`) and the
/// value as written.
pub(super) type Candidate<'p> = (&'p Property, &'p str);

/// The keys ([`value_key`]) of the `candidates` that are instances that
/// `master`, a component of `calendar`, generates: from `DTSTART`,
/// `RRULE` and `RDATE`, but not those that its `EXDATE`s exclude. The
/// values are matched as written (zone and value), as instances are
/// elsewhere, after an expansion of `master` alone over the instants
/// that they span, in the zones of the `VTIMEZONE`s of `calendar`. A
/// value that cannot be read, or whose zone is unknown, is not an
/// instance; nor is any when the master cannot be expanded.
///
/// The `VTIMEZONE`s, the values and what the expansion reads of the
/// master are charged their bytes before they are read, the expansion
/// its steps and instances; an expansion that the budget cuts short
/// fails with [`SchedulingError::Exhausted`], as its instances are not
/// all known.
pub(super) fn instances_of(
    calendar: &Component,
    master: &Component,
    candidates: &[Candidate<'_>],
    budget: &mut EvalBudget,
) -> Result<BTreeSet<String>, SchedulingError> {
    let mut found = BTreeSet::new();
    if candidates.is_empty() {
        return Ok(found);
    }
    let zone_bytes = calendar
        .components
        .iter()
        .filter(|c| c.name == "VTIMEZONE")
        .map(size)
        .fold(0, usize::saturating_add);
    let value_bytes = candidates
        .iter()
        .map(|(p, v)| property_size(p).min(v.len().saturating_add(64)))
        .fold(0, usize::saturating_add);
    charge(budget, zone_bytes.saturating_add(value_bytes))?;
    let zones = Timezones::from_calendar(calendar).unwrap_or_default();
    // The instants of the values, and the keys of those that read.
    let mut wanted = BTreeSet::new();
    let mut span: Option<(i64, i64)> = None;
    let mut tz = Converter::new(&zones, budget.remaining().max_steps);
    for (property, value) in candidates {
        let Ok(parsed) = recurrence_id(property, value).date_or_date_time() else {
            continue;
        };
        let at = match tz.instant(&parsed) {
            Ok(at) => at,
            Err(TzError::Exhausted) => return Err(SchedulingError::Exhausted),
            Err(TzError::UnknownTimeZone | TzError::OutOfRange) => continue,
        };
        span = Some(span.map_or((at, at), |(low, high)| (low.min(at), high.max(at))));
        wanted.insert(value_key(property, value));
    }
    let spent = budget
        .remaining()
        .max_steps
        .saturating_sub(tz.meter.remaining());
    charge(budget, spent)?;
    let Some((low, high)) = span else {
        return Ok(found);
    };
    charge(budget, expansion_bytes(master))?;
    let metered = expand_metered(
        &[master],
        &zones,
        low..high.saturating_add(1),
        budget.remaining(),
    );
    charge(budget, metered.spent)?;
    let Ok(expansion) = metered.result else {
        return Ok(found);
    };
    budget.charge_instances(expansion.instances.len())?;
    if expansion.truncated {
        return Err(SchedulingError::Exhausted);
    }
    let generated: Vec<&DateOrDateTime> = expansion
        .instances
        .iter()
        .filter(|i| i.source == Source::Master)
        .map(|i| &i.recurrence_id)
        .collect();
    charge(budget, generated.len().saturating_mul(32))?;
    for id in generated {
        let key = key_of(id);
        if let Some(key) = wanted.take(&key) {
            found.insert(key);
        }
    }
    Ok(found)
}

/// What an expansion reads of `master`, as CalDAV charges it: the names
/// of its properties, and those that set its times and recurrence whole.
fn expansion_bytes(master: &Component) -> usize {
    const READ: [&str; 8] = [
        "DTSTART",
        "DTEND",
        "DUE",
        "DURATION",
        "RECURRENCE-ID",
        "RRULE",
        "RDATE",
        "EXDATE",
    ];
    master.properties.iter().fold(1usize, |total, p| {
        total.saturating_add(if READ.contains(&p.name.as_str()) {
            property_size(p)
        } else {
            p.name.len() + 1
        })
    })
}

/// The key ([`value_key`]) of a recurrence identifier as an expansion
/// gives it: its `TZID` and its value as written.
fn key_of(id: &DateOrDateTime) -> String {
    let tzid = match id {
        DateOrDateTime::DateTime(at) => match &at.zone {
            Zone::Tzid(tzid) => tzid.as_ref(),
            Zone::Floating | Zone::Utc => "",
        },
        DateOrDateTime::Date(_) => "",
    };
    alloc::format!("{tzid}|{id}")
}

/// The `(property, value)` of each value of the properties `name` of
/// `component` (such as `EXDATE`) whose key is not in `known`, charged
/// the bytes of the properties first.
pub(super) fn values_not_in<'c>(
    component: &'c Component,
    name: &'c str,
    known: &BTreeSet<String>,
    budget: &mut EvalBudget,
) -> Result<Vec<Candidate<'c>>, SchedulingError> {
    let bytes = component
        .properties_named(name)
        .map(property_size)
        .fold(0, usize::saturating_add);
    charge(budget, bytes)?;
    Ok(component
        .properties_named(name)
        .flat_map(|p| p.value.split(',').map(move |v| (p, v)))
        .filter(|(p, v)| !known.contains(&value_key(p, v)))
        .collect())
}
