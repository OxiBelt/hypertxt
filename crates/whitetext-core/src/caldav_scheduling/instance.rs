//! Whether the instances that a change or a message names are instances
//! of a master's recurrence set, matched as RFC 5545 §3.8.4.4 has it
//! ([`InstanceKey`]): expansions of the master around the values,
//! charged to the budget.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use super::itip::{
    ALLOCATION, PROPERTY_OVERHEAD, charge, charge_bytes, property_memory, property_size, release,
};
use super::key::{InstanceKey, Zones, start, values};
use super::scheduler::SchedulingError;
use crate::caldav::EvalBudget;
use crate::icalendar::instances::{Source, expand_metered};
use crate::icalendar::{Component, DateOrDateTime, Parameter, Property, Zone};

/// The seconds of a day: candidates closer than this share an expansion.
const DAY: i64 = 86_400;

/// The instances that `master`, a component of a calendar whose zones
/// are `zones`, generates among the `candidates`: from `DTSTART`,
/// `RRULE` and `RDATE`, but not those that its `EXDATE`s exclude. Each
/// candidate that is one maps to the instance's `RECURRENCE-ID` as the
/// master generates it, in the zone of its `DTSTART` (or `RDATE`):
/// `RECURRENCE-ID:20090602T190000Z` names the instance
/// `RECURRENCE-ID;TZID=America/Montreal:20090602T150000`.
///
/// The master's `DTSTART` and `RRULE`s are expanded alone, without its
/// length, its `EXDATE`s (applied after) and its other properties, over
/// a window around each candidate (those within a day of each other
/// share one), so that the work follows the candidates and not the time
/// between them; its `RDATE` values are read once, for all the windows.
/// An unresolved candidate is not an instance; nor is any when the
/// master cannot be expanded (an invalid value or an unknown zone in
/// it), which the callers refuse or ignore.
///
/// What each expansion reads of the master is charged its bytes before
/// it is read, the copy of the master that is expanded before it is
/// made, the `EXDATE`s and `RDATE`s their bytes and the memory of what
/// is held of them, and the expansions their steps and instances; an
/// expansion that the budget cuts short fails with
/// [`SchedulingError::Exhausted`], as its instances are not all known.
pub(super) fn instances_of(
    zones: &Zones,
    master: &Component,
    candidates: &[InstanceKey],
    budget: &mut EvalBudget,
) -> Result<BTreeMap<InstanceKey, DateOrDateTime>, SchedulingError> {
    let mut found = BTreeMap::new();
    if candidates.is_empty() {
        return Ok(found);
    }
    // The candidates, and the instants around which they are looked for.
    let held = candidates
        .len()
        .saturating_mul(2 * size_of::<i64>() + super::key::ENTRY)
        .saturating_add(ALLOCATION);
    charge_bytes(budget, held)?;
    let mut wanted: BTreeSet<InstanceKey> = BTreeSet::new();
    let mut points = Vec::with_capacity(candidates.len());
    for key in candidates {
        if let Some(at) = key.point() {
            wanted.insert(*key);
            points.push(at);
        }
    }
    points.sort_unstable();
    points.dedup();
    let windows = windows(&points);
    drop(points);
    let Some(excluded) = Excluded::of(master, zones, budget)? else {
        release(budget, held);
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
            zones.timezones(),
            low..high.saturating_add(1),
            budget.remaining(),
        );
        charge(budget, metered.spent)?;
        let expansion = match metered.result {
            Ok(expansion) => expansion,
            Err(_) if metered.spent >= available => return Err(SchedulingError::Exhausted),
            // The master cannot be expanded: it names no instance.
            Err(_) => {
                excluded.release(budget);
                release(budget, held);
                return Ok(BTreeMap::new());
            }
        };
        budget.charge_instances(expansion.instances.len())?;
        if expansion.truncated {
            return Err(SchedulingError::Exhausted);
        }
        charge(budget, expansion.instances.len().saturating_mul(32))?;
        let mut reader = zones.reader(budget);
        for instance in &expansion.instances {
            if instance.source != Source::Master {
                continue;
            }
            let id = &instance.recurrence_id;
            let (key, at) = reader.when(id)?;
            if excluded.excludes(id, at) {
                continue;
            }
            if wanted.remove(&key) {
                charge_bytes(budget, id_memory(id))?;
                found.insert(key, id.clone());
            }
        }
        reader.done(budget)?;
    }
    if !wanted.is_empty() {
        rdates(zones, master, &excluded, &mut wanted, &mut found, budget)?;
    }
    excluded.release(budget);
    release(budget, held);
    Ok(found)
}

/// About the memory of a recurrence identifier that is kept.
fn id_memory(id: &DateOrDateTime) -> usize {
    size_of::<DateOrDateTime>().saturating_add(super::key::ENTRY)
        + match id {
            DateOrDateTime::DateTime(at) => match &at.zone {
                Zone::Tzid(tzid) => tzid.len().saturating_add(ALLOCATION),
                _ => 0,
            },
            DateOrDateTime::Date(_) => 0,
        }
}

/// Finds among the `RDATE` values of `master`, read once, those of the
/// `wanted` instances that its `EXDATE`s do not exclude, into `found`.
fn rdates(
    zones: &Zones,
    master: &Component,
    excluded: &Excluded,
    wanted: &mut BTreeSet<InstanceKey>,
    found: &mut BTreeMap<InstanceKey, DateOrDateTime>,
    budget: &mut EvalBudget,
) -> Result<(), SchedulingError> {
    let bytes = master
        .properties_named("RDATE")
        .map(property_size)
        .fold(0, usize::saturating_add);
    charge(budget, master.properties.len().saturating_add(bytes))?;
    let mut reader = zones.reader(budget);
    for property in master.properties_named("RDATE") {
        for (_, value) in values(property) {
            if wanted.is_empty() {
                break;
            }
            let Some(value) = value else { continue };
            let id = start(value);
            let (key, at) = reader.when(&id)?;
            if excluded.excludes(&id, at) || !wanted.remove(&key) {
                continue;
            }
            charge_bytes(budget, id_memory(&id))?;
            found.insert(key, id);
        }
    }
    reader.done(budget)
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
/// clock for a `DATE`. Each set is sorted.
struct Excluded {
    dates: bool,
    exact: Vec<i64>,
    days: Vec<i64>,
    /// The memory charged for the sets.
    bytes: usize,
}

impl Excluded {
    /// The exclusions of `master`, charged the bytes of its `EXDATE`s,
    /// the conversions and the memory of the sets; `None` when one cannot
    /// be read, as the master then cannot be expanded.
    fn of(
        master: &Component,
        zones: &Zones,
        budget: &mut EvalBudget,
    ) -> Result<Option<Self>, SchedulingError> {
        let mut bytes = 0usize;
        let mut n = 0usize;
        charge(budget, master.properties.len())?;
        for property in master.properties_named("EXDATE") {
            bytes = bytes.saturating_add(property_size(property));
            n = n.saturating_add(property.value.bytes().filter(|&b| b == b',').count() + 1);
        }
        // Read, then sorted.
        charge(budget, bytes.saturating_mul(2))?;
        let held = n
            .saturating_mul(size_of::<i64>())
            .saturating_add(ALLOCATION);
        charge_bytes(budget, held)?;
        let first = master
            .property("DTSTART")
            .or_else(|| master.property("DUE"))
            .map(Property::date_or_date_time);
        let dates = matches!(first, Some(Ok(DateOrDateTime::Date(_))));
        let mut out = Self {
            dates,
            exact: Vec::with_capacity(n),
            days: Vec::new(),
            bytes: held,
        };
        let mut reader = zones.reader(budget);
        for property in master.properties_named("EXDATE") {
            for (_, value) in values(property) {
                let Some(value) = value else {
                    reader.done(budget)?;
                    release(budget, held);
                    return Ok(None);
                };
                let value = start(value);
                match &value {
                    _ if dates => out.exact.push(value.date().days()),
                    DateOrDateTime::Date(date) => out.days.push(date.days()),
                    DateOrDateTime::DateTime(_) => match reader.when(&value)? {
                        (InstanceKey::Instant(at), _) => out.exact.push(at),
                        (InstanceKey::Unresolved(_), _) => {
                            reader.done(budget)?;
                            release(budget, held);
                            return Ok(None);
                        }
                        // A floating time, read as the expansion does.
                        (_, at) => out.exact.push(at),
                    },
                }
            }
        }
        reader.done(budget)?;
        out.exact.sort_unstable();
        out.days.sort_unstable();
        Ok(Some(out))
    }

    /// Whether the generated instance `id`, at the instant `at`, is
    /// excluded.
    fn excludes(&self, id: &DateOrDateTime, at: i64) -> bool {
        let has = |set: &[i64], v: i64| set.binary_search(&v).is_ok();
        match id {
            DateOrDateTime::Date(date) => has(&self.exact, date.days()),
            DateOrDateTime::DateTime(_) if self.dates => has(&self.exact, id.date().days()),
            DateOrDateTime::DateTime(dt) => {
                has(&self.exact, at) || has(&self.days, dt.local.date.days())
            }
        }
    }

    /// Gives back the memory charged for the sets.
    fn release(self, budget: &mut EvalBudget) {
        release(budget, self.bytes);
    }
}

/// The copy of `master` that is expanded: its name, `DTSTART` (or `DUE`
/// without one) and `RRULE`s, charged before it is made.
fn generator(master: &Component, budget: &mut EvalBudget) -> Result<Component, SchedulingError> {
    let start = if master.property("DTSTART").is_some() {
        "DTSTART"
    } else {
        "DUE"
    };
    let kept = |p: &&Property| p.name == start || p.name == "RRULE";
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

/// A `RECURRENCE-ID` of the value `id`, with its `TZID` or `VALUE=DATE`.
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
