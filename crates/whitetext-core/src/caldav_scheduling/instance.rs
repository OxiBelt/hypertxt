//! Whether the `RECURRENCE-ID`s that a change or a message names are
//! instances of a master's recurrence set, matched as RFC 5545 §3.8.4.4
//! has it: expansions of the master around the values, charged to the
//! budget.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::itip::{
    PROPERTY_OVERHEAD, charge, charge_bytes, property_memory, property_size, recurrence_id,
    text_size,
};
use super::object::value_key;
use super::scheduler::SchedulingError;
use crate::caldav::EvalBudget;
use crate::icalendar::instances::{Source, expand_metered};
use crate::icalendar::tz::{Converter, TzError};
use crate::icalendar::{
    Component, DateOrDateTime, DateOrPeriod, LocalDateTime, Parameter, Property, Timezones, Zone,
};

/// A date or date-time value to look up: the property that holds it (a
/// `RECURRENCE-ID`, or an `EXDATE`, for its `TZID` and `VALUE`) and the
/// value as written.
pub(super) type Candidate<'p> = (&'p Property, &'p str);

/// The seconds of a day: candidates closer than this share an expansion.
const DAY: i64 = 86_400;

/// What names an instance (RFC 5545 §3.8.4.4): a `DATE` its day, a
/// floating `DATE-TIME` its reading, and one in UTC or with a `TZID` its
/// instant, whichever of the two it is written in. A `DATE` never names
/// the instance of a `DATE-TIME`, nor a floating time that of a fixed one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum When {
    /// A day, by its number.
    Day(i64),
    /// A floating date-time, by its reading in seconds.
    Floating(i64),
    /// A date-time in UTC or with a `TZID`, by its instant.
    Instant(i64),
}

/// The time zones of a calendar, its `VTIMEZONE`s read once, charged
/// their bytes first.
pub(super) struct Zones {
    zones: Timezones,
}

impl Zones {
    pub(super) fn of(
        calendar: &Component,
        budget: &mut EvalBudget,
    ) -> Result<Self, SchedulingError> {
        let bytes = calendar
            .components
            .iter()
            .filter(|c| c.name == "VTIMEZONE")
            .map(text_size)
            .fold(0, usize::saturating_add);
        charge(budget, bytes)?;
        Ok(Self {
            zones: Timezones::from_calendar(calendar).unwrap_or_default(),
        })
    }

    /// Whether the values of `a` and `b` name the same instance ([`When`]):
    /// `None` when one cannot be read or its zone is unknown.
    pub(super) fn same_instance(
        &self,
        a: &Property,
        b: &Property,
        budget: &mut EvalBudget,
    ) -> Result<Option<bool>, SchedulingError> {
        charge(budget, property_size(a).saturating_add(property_size(b)))?;
        let (Ok(a), Ok(b)) = (a.date_or_date_time(), b.date_or_date_time()) else {
            return Ok(None);
        };
        let mut tz = Converter::new(&self.zones, budget.remaining().max_steps);
        let a = when(&mut tz, &a)?;
        let b = when(&mut tz, &b)?;
        settle(budget, &tz)?;
        Ok(a.zip(b).map(|((x, _), (y, _))| x == y))
    }
}

/// Charges to `budget` the steps that `tz` spent.
fn settle(budget: &mut EvalBudget, tz: &Converter<'_>) -> Result<(), SchedulingError> {
    let spent = budget
        .remaining()
        .max_steps
        .saturating_sub(tz.meter.remaining());
    charge(budget, spent)
}

/// What names the instance of `value` ([`When`]) and its instant, a
/// floating time or a day read in UTC; `None` for a value whose zone is
/// unknown or that is out of range.
fn when(
    tz: &mut Converter<'_>,
    value: &DateOrDateTime,
) -> Result<Option<(When, i64)>, SchedulingError> {
    Ok(Some(match value {
        DateOrDateTime::Date(date) => {
            let at = LocalDateTime::midnight(*date).seconds();
            (When::Day(date.days()), at)
        }
        DateOrDateTime::DateTime(at) if at.zone == Zone::Floating => {
            let at = at.local.seconds();
            (When::Floating(at), at)
        }
        DateOrDateTime::DateTime(at) => match tz.local_to_utc(&at.zone, at.local) {
            Ok(at) => (When::Instant(at), at),
            Err(TzError::Exhausted) => return Err(SchedulingError::Exhausted),
            Err(TzError::UnknownTimeZone | TzError::OutOfRange) => return Ok(None),
        },
    }))
}

/// The instances that `master`, a component of `calendar`, generates
/// among the `candidates`: from `DTSTART`, `RRULE` and `RDATE`, but not
/// those that its `EXDATE`s exclude. Each candidate that is one maps,
/// by its key as written ([`value_key`]), to the instance's
/// `RECURRENCE-ID` as the master generates it, in the zone of its
/// `DTSTART` (or `RDATE`). Values match by [`When`], in the zones of the
/// `VTIMEZONE`s of `calendar`: `RECURRENCE-ID:20090602T190000Z` names
/// the instance `RECURRENCE-ID;TZID=America/Montreal:20090602T150000`.
///
/// The master is expanded alone, without its length, its `EXDATE`s
/// (applied after) and its other properties, over a window around each
/// candidate (those within a day of each other share one), so that the
/// work follows the candidates and not the time between them. A value
/// that cannot be read, or whose zone is unknown, is not an instance;
/// nor is any when the master cannot be expanded (an invalid value or an
/// unknown zone in it), which the callers refuse or ignore.
///
/// The `VTIMEZONE`s, the values and what each expansion reads of the
/// master are charged their bytes before they are read, the copy of the
/// master that is expanded before it is made, and the expansions their
/// steps and instances; an expansion that the budget cuts short fails
/// with [`SchedulingError::Exhausted`], as its instances are not all
/// known.
pub(super) fn instances_of(
    calendar: &Component,
    master: &Component,
    candidates: &[Candidate<'_>],
    budget: &mut EvalBudget,
) -> Result<BTreeMap<String, DateOrDateTime>, SchedulingError> {
    let mut found = BTreeMap::new();
    if candidates.is_empty() {
        return Ok(found);
    }
    let value_bytes = candidates
        .iter()
        .map(|(p, v)| property_size(p).min(v.len().saturating_add(64)))
        .fold(0, usize::saturating_add);
    charge(budget, value_bytes)?;
    let zones = Zones::of(calendar, budget)?;
    // The candidates by what names their instance, and their instants.
    let mut wanted: BTreeMap<When, Vec<String>> = BTreeMap::new();
    let mut points = Vec::new();
    let mut tz = Converter::new(&zones.zones, budget.remaining().max_steps);
    for (property, value) in candidates {
        let Ok(parsed) = recurrence_id(property, value).date_or_date_time() else {
            continue;
        };
        let Some((key, at)) = when(&mut tz, &parsed)? else {
            continue;
        };
        wanted
            .entry(key)
            .or_default()
            .push(value_key(property, value));
        points.push(at);
    }
    settle(budget, &tz)?;
    points.sort_unstable();
    points.dedup();
    let windows = windows(&points);
    let Some(excluded) = Excluded::of(master, &zones, budget)? else {
        return Ok(found);
    };
    let generator = generator(master, budget)?;
    let read = expansion_bytes(&generator);
    for (low, high) in windows {
        if wanted.is_empty() {
            break;
        }
        charge(budget, read)?;
        let available = budget.remaining().max_steps;
        let metered = expand_metered(
            &[&generator],
            &zones.zones,
            low..high.saturating_add(1),
            budget.remaining(),
        );
        charge(budget, metered.spent)?;
        let expansion = match metered.result {
            Ok(expansion) => expansion,
            Err(_) if metered.spent >= available => return Err(SchedulingError::Exhausted),
            // The master cannot be expanded: it names no instance.
            Err(_) => return Ok(BTreeMap::new()),
        };
        budget.charge_instances(expansion.instances.len())?;
        if expansion.truncated {
            return Err(SchedulingError::Exhausted);
        }
        charge(budget, expansion.instances.len().saturating_mul(32))?;
        let mut tz = Converter::new(&zones.zones, budget.remaining().max_steps);
        for instance in &expansion.instances {
            if instance.source != Source::Master {
                continue;
            }
            let id = &instance.recurrence_id;
            let Some((key, at)) = when(&mut tz, id)? else {
                continue;
            };
            if excluded.excludes(id, at) {
                continue;
            }
            for candidate in wanted.remove(&key).into_iter().flatten() {
                found.insert(candidate, id.clone());
            }
        }
        settle(budget, &tz)?;
    }
    Ok(found)
}

/// The windows of instants to expand around the sorted `points`: those
/// within a day of the previous one share its window.
fn windows(points: &[i64]) -> Vec<(i64, i64)> {
    let mut windows: Vec<(i64, i64)> = Vec::new();
    for &at in points {
        match windows.last_mut() {
            Some((_, high)) if at.saturating_sub(*high) <= DAY => *high = at,
            _ => windows.push((at, at)),
        }
    }
    windows
}

/// The `EXDATE`s of a master as its expansion applies them: by day for a
/// master of dates; otherwise by instant, and by the day of the master's
/// clock for a `DATE`.
struct Excluded {
    dates: bool,
    exact: BTreeSet<i64>,
    days: BTreeSet<i64>,
}

impl Excluded {
    /// The exclusions of `master`, charged the bytes of its `EXDATE`s
    /// and the conversions; `None` when one cannot be read, as the master
    /// then cannot be expanded.
    fn of(
        master: &Component,
        zones: &Zones,
        budget: &mut EvalBudget,
    ) -> Result<Option<Self>, SchedulingError> {
        let bytes = master
            .properties_named("EXDATE")
            .map(property_size)
            .fold(0, usize::saturating_add);
        // Read, then held as numbers in sets.
        charge(budget, bytes.saturating_mul(2))?;
        let start = master
            .property("DTSTART")
            .or_else(|| master.property("DUE"))
            .map(Property::date_or_date_time);
        let dates = matches!(start, Some(Ok(DateOrDateTime::Date(_))));
        let mut out = Self {
            dates,
            exact: BTreeSet::new(),
            days: BTreeSet::new(),
        };
        let mut tz = Converter::new(&zones.zones, budget.remaining().max_steps);
        let mut readable = true;
        'read: for property in master.properties_named("EXDATE") {
            let Ok(values) = property.date_list() else {
                readable = false;
                break;
            };
            for value in values {
                let value = match value {
                    DateOrPeriod::Date(value) => value,
                    DateOrPeriod::Period(period) => DateOrDateTime::DateTime(period.start),
                };
                match &value {
                    _ if dates => {
                        out.exact.insert(value.date().days());
                    }
                    DateOrDateTime::Date(date) => {
                        out.days.insert(date.days());
                    }
                    DateOrDateTime::DateTime(_) => match tz.instant(&value) {
                        Ok(at) => {
                            out.exact.insert(at);
                        }
                        Err(TzError::Exhausted) => return Err(SchedulingError::Exhausted),
                        Err(TzError::UnknownTimeZone | TzError::OutOfRange) => {
                            readable = false;
                            break 'read;
                        }
                    },
                }
            }
        }
        settle(budget, &tz)?;
        Ok(readable.then_some(out))
    }

    /// Whether the generated instance `id`, at the instant `at`, is
    /// excluded.
    fn excludes(&self, id: &DateOrDateTime, at: i64) -> bool {
        match id {
            DateOrDateTime::Date(date) => self.exact.contains(&date.days()),
            DateOrDateTime::DateTime(_) if self.dates => self.exact.contains(&id.date().days()),
            DateOrDateTime::DateTime(dt) => {
                self.exact.contains(&at) || self.days.contains(&dt.local.date.days())
            }
        }
    }
}

/// The copy of `master` that is expanded: its name, `DTSTART` (or `DUE`
/// without one), `RRULE`s and `RDATE`s, charged before it is made.
fn generator(master: &Component, budget: &mut EvalBudget) -> Result<Component, SchedulingError> {
    let start = if master.property("DTSTART").is_some() {
        "DTSTART"
    } else {
        "DUE"
    };
    let kept = |p: &&Property| p.name == start || p.name == "RRULE" || p.name == "RDATE";
    let bytes = master
        .properties
        .iter()
        .filter(kept)
        .map(property_memory)
        .fold(PROPERTY_OVERHEAD, usize::saturating_add);
    charge(budget, master.properties.len())?;
    charge_bytes(budget, bytes)?;
    let mut out = Component::new(&master.name);
    out.properties
        .extend(master.properties.iter().filter(kept).cloned());
    Ok(out)
}

/// What an expansion reads of `generator`, as CalDAV charges it.
fn expansion_bytes(generator: &Component) -> usize {
    generator
        .properties
        .iter()
        .map(property_size)
        .fold(1, usize::saturating_add)
}

/// The key ([`value_key`]) of a recurrence identifier as an expansion
/// gives it: its `TZID` and its value as written.
pub(super) fn key_of(id: &DateOrDateTime) -> String {
    let tzid = match id {
        DateOrDateTime::DateTime(at) => match &at.zone {
            Zone::Tzid(tzid) => tzid.as_ref(),
            Zone::Floating | Zone::Utc => "",
        },
        DateOrDateTime::Date(_) => "",
    };
    alloc::format!("{tzid}|{id}")
}

/// A `RECURRENCE-ID` of the value `id`, with its `TZID` or `VALUE=DATE`;
/// its key ([`instance_key`](super::object::instance_key)) is
/// [`key_of`]`(id)`.
pub(super) fn id_property(id: &DateOrDateTime) -> Property {
    let mut property = Property::new("RECURRENCE-ID", alloc::format!("{id}"));
    match id {
        DateOrDateTime::Date(_) => property.parameters.push(Parameter::new("VALUE", "DATE")),
        DateOrDateTime::DateTime(at) => {
            if let Zone::Tzid(tzid) = &at.zone {
                property.parameters.push(Parameter::new("TZID", &**tzid));
            }
        }
    }
    property
}

/// The `(property, value)` of each value of the properties `name` of
/// `component` (such as `EXDATE`) whose key is not in `known`, each once,
/// charged the bytes of the properties first.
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
    // Read, then their keys compared and held.
    charge(budget, bytes.saturating_mul(2))?;
    let mut seen = BTreeSet::new();
    Ok(component
        .properties_named(name)
        .flat_map(|p| p.value.split(',').map(move |v| (p, v)))
        .filter(|(p, v)| {
            let key = value_key(p, v);
            !known.contains(&key) && seen.insert(key)
        })
        .collect())
}
