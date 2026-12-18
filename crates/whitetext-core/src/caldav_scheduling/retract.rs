//! The overrides that an attendee's change removes (RFC 6638 §3.2.2):
//! the instance takes the master's status again, and the organizer's
//! copy is told so.

use alloc::vec::Vec;

use super::attendee::{Reply, refused};
use super::itip::{charge, charge_bytes, size};
use super::key::InstanceKey;
use super::object::{Object, address_key};
use super::param::{partstat, set_parameter};
use super::scheduler::{Scheduler, SchedulingError};
use crate::caldav::EvalBudget;
use crate::icalendar::Component;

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
/// (`CALDAV:allowed-attendee-scheduling-object-change`). The walk, the
/// replies and the copies are charged before they are made.
///
/// [`Limits::max_instances_per_change`]: super::Limits::max_instances_per_change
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
