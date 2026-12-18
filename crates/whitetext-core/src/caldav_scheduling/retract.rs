//! The overrides that an attendee's change removes (RFC 6638 §3.2.2):
//! the instance takes the master's status again, and the organizer's
//! copy is told so.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use super::attendee::{Reply, refused};
use super::itip::{ALLOCATION, charge, charge_bytes, release, size};
use super::key::{ENTRY, InstanceKey};
use super::object::{Object, address_key};
use super::param::{partstat, set_parameter};
use super::scheduler::{Scheduler, SchedulingError};
use crate::caldav::EvalBudget;
use crate::caldav::condition::MAX_INSTANCES;
use crate::icalendar::{Component, unescape_text};

/// For each override of `old` that lists the attendee `owner` and that
/// the change to `new` removes, but for those whose instance an
/// `EXDATE` value `added` to the master declines
/// ([`declines`](super::attendee)):
///
/// - when the master of `new` lists the attendee, the instance takes the
///   master's `PARTSTAT` again (an attendee who declined one instance and
///   then accepts them all): a reply with it in `calendar` when the
///   override's differs, so that the organizer's copy, which keeps the
///   override, follows. The override is returned, to be stored back with
///   that `PARTSTAT`: it holds the organizer's times and revision of the
///   instance (an instance moved, a `RANGE`, a `SEQUENCE` other than the
///   master's), which the attendee's copy would otherwise lose, and the
///   later replies for the master answer it (an override of the
///   attendee's own made again would take the master's `SEQUENCE`, which
///   may be above the organizer's, and have the organizer's next
///   `REQUEST` ignored);
/// - otherwise (an object of overrides only, or a master that does not
///   list them), the attendee no longer sees the instance: a reply in
///   `calendar` that declines it, unless it is declined already.
///
/// A reply carries the override's `RECURRENCE-ID`, times and `SEQUENCE`.
/// More than [`Limits::max_instances_per_change`] replies are refused
/// (`CALDAV:allowed-attendee-scheduling-object-change`): an override
/// removed counts when it replies (its status is not the master's), not
/// when it is only stored back. The components of `new` and those
/// stored back are together at most [`Limits::max_components`], or the
/// change is refused (`CALDAV:max-instances`): the stored object stays
/// within the limit that its next change, delivery and removal index it
/// with. The walk, the replies and the copies are charged before they
/// are made.
///
/// [`Limits::max_instances_per_change`]: super::Limits::max_instances_per_change
/// [`Limits::max_components`]: super::Limits::max_components
pub(super) fn taken_back(
    s: &Scheduler<'_>,
    old: &Object<'_>,
    new: &Object<'_>,
    owner: &str,
    added: &[InstanceKey],
    calendar: &mut Component,
    budget: &mut EvalBudget,
) -> Result<Vec<Component>, SchedulingError> {
    let master = new
        .master()
        .and_then(|m| m.attendees.get(owner))
        .map(|(p, _)| partstat(p));
    let status = master.as_deref().unwrap_or("DECLINED");
    charge(budget, old.items.len())?;
    let mut restored = Vec::new();
    let mut replied = 0usize;
    for item in &old.items {
        let Some(key) = item.key else {
            continue;
        };
        if new.get(&item.key).is_some() {
            continue;
        }
        charge(budget, added.len())?;
        if added.contains(&key) {
            continue;
        }
        let Some((before, _)) = item.attendees.get(owner) else {
            continue;
        };
        if master.is_some() {
            if new.items.len().saturating_add(restored.len()) >= s.limits.max_components {
                return Err(SchedulingError::Precondition(MAX_INSTANCES));
            }
            let component = item.component;
            charge(budget, component.properties.len())?;
            charge_bytes(budget, size(component).saturating_add(status.len()))?;
            let mut component = component.clone();
            for property in component
                .properties
                .iter_mut()
                .filter(|p| p.name == "ATTENDEE" && address_key(&p.value) == owner)
            {
                set_parameter(property, "PARTSTAT", status);
            }
            restored.push(component);
        }
        if partstat(before) == status {
            continue;
        }
        replied += 1;
        if replied > s.limits.max_instances_per_change {
            return Err(refused());
        }
        let reply = Reply {
            source: item.component,
            sequence: item.component.property("SEQUENCE"),
            attendee: before,
            status,
        };
        calendar.components.push(reply.make(s, true, budget)?);
    }
    Ok(restored)
}

/// Copies into `stored`, the attendee's object to store, the
/// `VTIMEZONE`s of `old`, the stored copy, that the overrides `restored`
/// (stored back from `old`, [`taken_back`]) name in a `TZID` and that
/// `stored` lacks: a client that writes its copy in UTC may drop them,
/// and the override would name a zone that the object does not define
/// (RFC 5545 §3.6.5). The walks, the `TZID`s held and the copies are
/// charged before they are made.
pub(super) fn keep_zones(
    stored: &mut Component,
    old: &Component,
    restored: &[Component],
    budget: &mut EvalBudget,
) -> Result<(), SchedulingError> {
    let mut held = 0usize;
    let mut needed: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<&Component> = restored.iter().collect();
    while let Some(component) = stack.pop() {
        charge(budget, component.properties.len())?;
        for property in &component.properties {
            charge(budget, property.parameters.len())?;
            let Some(tzid) = property.parameter("TZID") else {
                continue;
            };
            for value in &tzid.values {
                charge(budget, value.len())?;
                if !needed.contains(value.as_str()) {
                    held = held.saturating_add(ENTRY);
                    charge_bytes(budget, ENTRY)?;
                    needed.insert(value);
                }
            }
        }
        charge(budget, component.components.len())?;
        stack.extend(&component.components);
    }
    if needed.is_empty() {
        return Ok(());
    }
    // A `TZID` is TEXT (RFC 5545 §3.8.3.1): decoded, it compares with
    // the parameter values, which parsing unquoted.
    let tzid_of = |zone: &Component, budget: &mut EvalBudget| {
        let tzid = zone.property("TZID")?;
        let bytes = tzid.value.len().saturating_add(ALLOCATION);
        Some(charge_bytes(budget, bytes).map(|()| (unescape_text(&tzid.value), bytes)))
    };
    charge(budget, stored.components.len())?;
    for zone in stored.components_named("VTIMEZONE") {
        charge(budget, zone.properties.len())?;
        if let Some(read) = tzid_of(zone, budget) {
            let (tzid, bytes) = read?;
            needed.remove(tzid.as_str());
            release(budget, bytes);
        }
    }
    let mut copies = Vec::new();
    charge(budget, old.components.len())?;
    for zone in old.components_named("VTIMEZONE") {
        if needed.is_empty() {
            break;
        }
        charge(budget, zone.properties.len())?;
        let Some(read) = tzid_of(zone, budget) else {
            continue;
        };
        let (tzid, bytes) = read?;
        if needed.remove(tzid.as_str()) {
            charge_bytes(budget, size(zone))?;
            copies.push(zone.clone());
        }
        release(budget, bytes);
    }
    release(budget, held);
    // The zones go first, as clients write them.
    charge(budget, stored.components.len())?;
    stored.components.splice(0..0, copies);
    Ok(())
}
