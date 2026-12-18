//! The organizer's side of implicit scheduling (RFC 6638 §3.2.1): the
//! `REQUEST`s and `CANCEL`s that a create, change or removal of an
//! organizer scheduling object resource sends, and the changes that the
//! server makes to the stored object.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::condition::ALLOWED_ORGANIZER_SCHEDULING_OBJECT_CHANGE;
use super::itip::{
    ALLOCATION, Ignore, PARAMETER_OVERHEAD, VALUE_OVERHEAD, charge, charge_bytes, date_change,
    property_size, release, same_content, sequence, set_property, size,
};
use super::key::{InstanceKey, Key, KeySet, Zones, instance_keys};
use super::message::{RequestCost, cancel_messages};
use super::object::{Item, Object, address_key};
use super::param::{
    ItipMethod, ItipStatus, SCHEDULE_FORCE_SEND, SCHEDULE_STATUS, SENT_SEQUENCE, ScheduleAgent,
    ScheduleForceSend, held_sequence, partstat, remove_parameter, set_parameter,
    set_schedule_status,
};
use super::scheduler::{Resolver, Scheduler, SchedulingError, SchedulingMessage};
use crate::caldav::EvalBudget;
use crate::icalendar::{Component, Parameter};

/// The object to store, if any, and the messages to send.
pub(super) type Change = (Option<Component>, Vec<SchedulingMessage>);

/// What an attendee is sent.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Action {
    /// A `REQUEST` with the components of these keys.
    Request(Vec<Key>),
    /// A `CANCEL` of the instances with these keys, which the master now
    /// excludes for the attendee.
    CancelInstances(Vec<InstanceKey>),
    /// A `CANCEL` of the components of these keys of the old object: the
    /// attendee is no longer invited, or the object is removed.
    CancelAll(Vec<Key>),
}

impl Action {
    fn method(&self) -> ItipMethod {
        match self {
            Self::Request(_) => ItipMethod::Request,
            Self::CancelInstances(_) | Self::CancelAll(_) => ItipMethod::Cancel,
        }
    }

    /// About the memory of the action, besides itself.
    fn memory(&self) -> usize {
        let keys = match self {
            Self::Request(keys) | Self::CancelAll(keys) => keys.len() * size_of::<Key>(),
            Self::CancelInstances(keys) => keys.len() * size_of::<InstanceKey>(),
        };
        keys.saturating_add(ALLOCATION)
    }
}

/// How a component changed.
#[derive(Clone, Copy, Debug, Default)]
struct Changed {
    /// Anything that attendees see.
    any: bool,
    /// Anything but added `EXDATE` values.
    beyond_exdates: bool,
    /// Its times (§3.2.8): `PARTSTAT`s go back to `NEEDS-ACTION`.
    rescheduled: bool,
    /// Its `SEQUENCE` goes up (RFC 5546 §2.1.4).
    significant: bool,
}

/// The components of an object that include an attendee, by position.
#[derive(Debug, Default)]
struct Inclusion {
    old: Vec<usize>,
    new: Vec<usize>,
}

/// Processes the change of an organizer's object from `old` to `new`
/// (either may be absent: a create or a removal). The plan is worked out
/// on `new` as the client sent it; the object stored is a copy, which is
/// indexed again for the messages, as they carry the server's changes.
pub(super) fn change(
    s: &Scheduler<'_>,
    old: Option<&Object<'_>>,
    new: Option<&Object<'_>>,
    resolver: &mut dyn Resolver,
    budget: &mut EvalBudget,
) -> Result<Change, SchedulingError> {
    // The server keeps no SCHEDULE-FORCE-SEND (§7.2).
    let mut forced = BTreeSet::new();
    let mut ignored = BTreeSet::new();
    if let Some(new) = new {
        for component in &new.calendar.components {
            charge(budget, component.properties.len())?;
            for property in component.properties_named("ATTENDEE") {
                match ScheduleForceSend::of(property) {
                    Some(ScheduleForceSend::Request) => forced.insert(address_key(&property.value)),
                    Some(ScheduleForceSend::Other(_)) => {
                        ignored.insert(address_key(&property.value))
                    }
                    _ => false,
                };
            }
        }
    }
    let plan = plan(s, old, new, &forced, budget)?;
    // Deliveries, once for each recipient.
    let mut statuses = BTreeMap::new();
    let mut sent: BTreeMap<&Action, Vec<(String, String)>> = BTreeMap::new();
    for (key, (action, address)) in &plan.actions {
        let delivery = resolver.delivery(address, action.method());
        statuses.insert(key.clone(), delivery.status());
        if delivery.is_sent() {
            sent.entry(action)
                .or_default()
                .push((address.clone(), key.clone()));
        }
    }
    let Some(new) = new else {
        let messages = cancel_messages(s, old, None, &plan.organizer, &sent, budget)?;
        return Ok((None, messages));
    };
    charge_bytes(budget, size(new.calendar))?;
    let mut stored = new.calendar.clone();
    for component in &mut stored.components {
        for property in &mut component.properties {
            remove_parameter(property, SCHEDULE_FORCE_SEND);
        }
    }
    // The attendees held at the new revision: those that the change
    // sends a REQUEST, which replaces their copy, whether or not it is
    // delivered. One not delivered leaves the attendee's copy at an
    // earlier revision, whose times the organizer's no longer has: its
    // replies are older than the component and ignored (RFC 5546
    // §2.1.5), not applied to the new times. A CANCEL of instances
    // leaves the others as they were, and the overrides that the
    // attendee made of them at the revision they held: their replies at
    // that revision still answer them.
    let current: BTreeSet<&str> = plan
        .actions
        .iter()
        .filter(|(_, (action, _))| matches!(action, Action::Request(_)))
        .map(|(key, _)| key.as_str())
        .collect();
    apply(&mut stored, &plan, &statuses, &ignored, &current, s);
    let object = Object::index(&stored, &s.limits, budget)?;
    let mut messages = Vec::new();
    let requests = RequestCost::of(s, &object, budget)?;
    for (action, recipients) in &sent {
        let Action::Request(keys) = action else {
            continue;
        };
        let calendar = requests.request(s, &object, keys, budget)?;
        messages.push(SchedulingMessage {
            method: ItipMethod::Request,
            originator: plan.organizer.clone(),
            recipients: recipients.iter().map(|r| r.0.clone()).collect(),
            calendar,
        });
    }
    messages.extend(cancel_messages(
        s,
        old,
        Some(&object),
        &plan.organizer,
        &sent,
        budget,
    )?);
    drop(object);
    Ok((Some(stored), messages))
}

/// What a change does, worked out on the objects before they change.
#[derive(Debug, Default)]
struct Plan {
    organizer: String,
    /// By attendee key: the action and the address as written.
    actions: BTreeMap<String, (Action, String)>,
    /// Component indices whose `PARTSTAT`s reset.
    resets: BTreeSet<usize>,
    /// Component indices and their new `SEQUENCE`.
    sequences: Vec<(usize, i64)>,
    /// The `SCHEDULE-STATUS` that the server keeps, by component index and
    /// attendee key, for the attendees not sent anything.
    kept: BTreeMap<(usize, String), Parameter>,
    /// The organizer's key: not an attendee to send to, nor are the
    /// owner's.
    skip: BTreeSet<String>,
    /// By component index and attendee key, the revision that the
    /// attendee holds of a component whose `SEQUENCE` is now above it
    /// ([`SENT_SEQUENCE`]), unless the messages bring it up.
    revisions: BTreeMap<(usize, String), i64>,
}

/// About the memory of an entry of [`Plan::revisions`] and of the
/// [`SENT_SEQUENCE`] parameter it makes, besides the attendee's key.
const REVISION_MEMORY: usize =
    2 * ALLOCATION + 2 * super::key::ENTRY + PARAMETER_OVERHEAD + VALUE_OVERHEAD + 48;

fn plan(
    s: &Scheduler<'_>,
    old: Option<&Object<'_>>,
    new: Option<&Object<'_>>,
    forced: &BTreeSet<String>,
    budget: &mut EvalBudget,
) -> Result<Plan, SchedulingError> {
    let mut plan = Plan::default();
    let Some((organizer, organizer_key)) = new.or(old).and_then(|o| o.organizer.as_ref()) else {
        return Ok(plan);
    };
    plan.organizer = organizer.value.clone();
    let skip = |key: &str| key == organizer_key || s.owner.contains_key(key);
    let mut inclusion: BTreeMap<String, Inclusion> = BTreeMap::new();
    for (key, positions) in attendees(old, &skip) {
        inclusion.entry(key).or_default().old = positions;
    }
    for (key, positions) in attendees(new, &skip) {
        inclusion.entry(key).or_default().new = positions;
    }
    let Some(new) = new else {
        let items = old.map_or(&[][..], |o| &o.items);
        for (key, inc) in inclusion {
            let action = Action::CancelAll(keys(items, &inc.old));
            charge_bytes(budget, action.memory())?;
            let address = address_of(items, &inc.old, &key);
            plan.actions.insert(key, (action, address));
        }
        return Ok(plan);
    };
    check_partstat(old, new, &skip)?;
    // The STATUS and SEQUENCE of the old master, read once for all the
    // new overrides, which compare with them.
    let old_master = old.and_then(Object::master).map(|m| m.component);
    if let Some(master) = old_master {
        charge(budget, master.properties.len().saturating_mul(2))?;
    }
    let master_status = old_master.map(status);
    let master_sequence = old_master.map(sequence);
    // How each component changed.
    let mut changes = Vec::with_capacity(new.items.len());
    for item in &new.items {
        let change = match old.and_then(|o| o.get(&item.key).map(|i| (o, i))) {
            Some((o, before)) => compare(before.component, &o.zones, item, &new.zones, budget)?,
            None if item.key.is_some() => {
                let master = old_master.map(|_| master_status.clone().flatten());
                new_override(item.component, master, &new.zones, budget)?
            }
            None => Changed {
                any: true,
                beyond_exdates: true,
                ..Changed::default()
            },
        };
        if change.rescheduled {
            plan.resets.insert(item.index);
        }
        changes.push(change);
    }
    // What each attendee is sent.
    let masters = MasterExdates::of(old, new, budget)?;
    let ranged = ranged(old, budget)? || ranged(Some(new), budget)?;
    let mut bump_master = false;
    let mut cancelled = i64::MIN;
    let mut bump = BTreeSet::new();
    for (key, inc) in &inclusion {
        let action = if inc.new.is_empty() {
            let items = old.map_or(&[][..], |o| &o.items);
            for i in &inc.old {
                if let Some(at) = items.get(*i).and_then(|item| new.by_key.get(&item.key)) {
                    bump.insert(*at);
                }
            }
            Some(Action::CancelAll(keys(items, &inc.old)))
        } else if inc.old.is_empty() || forced.contains(key) {
            Some(Action::Request(keys(&new.items, &inc.new)))
        } else {
            let old = old.map_or(&[][..], |o| &o.items);
            let action = decide(
                old,
                new,
                inc,
                &changes,
                &masters,
                s.limits.max_instances_per_change,
                budget,
            )?;
            match action {
                // An attendee whose last delivery failed may hold an
                // earlier revision than the one a CANCEL of instances
                // would raise their master to (it carries the master's
                // SEQUENCE): their next replies would then answer
                // components that they never got. A REQUEST brings them
                // up to date.
                // A RANGE=THISANDFUTURE override moves the instances
                // after it, which a CANCEL of instances does not carry,
                // nor take back: a REQUEST holds them all.
                Some(Action::CancelInstances(_))
                    if ranged || undelivered(old, &inc.old, key, budget)? =>
                {
                    Some(Action::Request(keys(&new.items, &inc.new)))
                }
                action => action,
            }
        };
        if let Some(action) = action {
            charge_bytes(budget, action.memory())?;
            if let Action::CancelInstances(ids) = &action {
                bump_master = true;
                // The master's SEQUENCE goes at least to that of the
                // overrides cancelled, so that the CANCEL, which carries
                // it, is not older than them, and an attendee's copy,
                // which takes it, does not order the organizer's next
                // REQUEST before the CANCEL (RFC 5546 §2.1.5).
                for id in ids {
                    if let Some(item) = old.and_then(|o| o.get(&Some(*id))) {
                        cancelled = cancelled.max(sequence(item.component));
                    }
                }
            }
            let address = if inc.new.is_empty() {
                address_of(old.map_or(&[][..], |o| &o.items), &inc.old, key)
            } else {
                address_of(&new.items, &inc.new, key)
            };
            plan.actions.insert(key.clone(), (action, address));
        }
    }
    // SEQUENCE (RFC 5546 §2.1.4, RFC 6638 §3.2.5): never below the one
    // stored, as attendees ignore an older revision (§2.1.5), and above
    // it for a significant change. A new override starts from the old
    // master's: attendees may hold an override of that instance of
    // their own, at the master's SEQUENCE (as their changes keep it).
    for (at, (item, change)) in new.items.iter().zip(&changes).enumerate() {
        let raise = change.significant || bump.contains(&at) || (bump_master && item.key.is_none());
        let stored = old.and_then(|o| match o.get(&item.key) {
            Some(before) => Some(sequence(before.component)),
            None if item.key.is_some() => master_sequence,
            None => None,
        });
        let Some(before) = stored else {
            continue;
        };
        let now = sequence(item.component);
        let mut value = if raise && now <= before {
            before.saturating_add(1)
        } else if now < before {
            before
        } else {
            now
        };
        if bump_master && item.key.is_none() {
            value = value.max(cancelled);
        }
        if value != now {
            plan.sequences.push((item.index, value));
        }
    }
    // The SCHEDULE-STATUS of the attendees not sent anything stays.
    for item in &new.items {
        let Some(before) = old.and_then(|o| o.get(&item.key)) else {
            continue;
        };
        for (key, (_, agent)) in &item.attendees {
            if !agent.is_server() || skip(key) || plan.actions.contains_key(key) {
                continue;
            }
            let kept = before
                .attendees
                .get(key)
                .and_then(|(p, _)| p.parameter(SCHEDULE_STATUS));
            if let Some(parameter) = kept {
                plan.kept
                    .insert((item.index, key.clone()), parameter.clone());
            }
        }
    }
    revisions(old, new, &mut plan, &skip, budget)?;
    plan.skip.insert(organizer_key.clone());
    charge(budget, inclusion.len())?;
    Ok(plan)
}

/// Notes in `plan` the revision that each attendee holds of each
/// component of `new` whose `SEQUENCE` is now above it: that of the
/// component of `old` (of its master for a new override), or the
/// [`SENT_SEQUENCE`] that the server kept there. The attendees that the
/// change sends a `REQUEST` lose it ([`apply`]); the others keep it, so
/// that their replies to the revision they hold are not taken for
/// replies to an earlier one (RFC 5546 §2.1.5). An attendee whose last
/// delivery failed (their `SCHEDULE-STATUS`) gets none: their copy may
/// lack the component. The walks and the entries are charged.
fn revisions(
    old: Option<&Object<'_>>,
    new: &Object<'_>,
    plan: &mut Plan,
    skip: &dyn Fn(&str) -> bool,
    budget: &mut EvalBudget,
) -> Result<(), SchedulingError> {
    let Some(old) = old else {
        return Ok(());
    };
    charge_bytes(
        budget,
        plan.sequences
            .len()
            .saturating_mul(size_of::<(usize, i64)>() + super::key::ENTRY),
    )?;
    let raised: BTreeMap<usize, i64> = plan.sequences.iter().copied().collect();
    for item in &new.items {
        let base = old.get(&item.key).or_else(|| item.key.and(old.master()));
        let Some(base) = base else {
            continue;
        };
        charge(
            budget,
            item.attendees
                .len()
                .saturating_add(item.component.properties.len())
                .saturating_add(base.component.properties.len()),
        )?;
        let now = raised
            .get(&item.index)
            .copied()
            .unwrap_or_else(|| sequence(item.component));
        for (key, (_, agent)) in &item.attendees {
            if !agent.is_server() || skip(key) {
                continue;
            }
            let Some((before, _)) = base.attendees.get(key) else {
                continue;
            };
            // An attendee whose last delivery failed may not hold the
            // component at all: they are held at its revision, so that
            // their replies to what they hold are ignored, not taken for
            // replies to it.
            if failed(before) {
                continue;
            }
            let held = held_sequence(before, base.component);
            if held < now {
                charge_bytes(budget, key.len().saturating_add(REVISION_MEMORY))?;
                plan.revisions.insert((item.index, key.clone()), held);
            }
        }
    }
    Ok(())
}

/// Whether an override of `object` has a `RECURRENCE-ID` with a `RANGE`
/// (RFC 5545 §3.2.13), read once, charged.
fn ranged(object: Option<&Object<'_>>, budget: &mut EvalBudget) -> Result<bool, SchedulingError> {
    for item in object.iter().flat_map(|o| &o.items) {
        if item.key.is_none() {
            continue;
        }
        charge(budget, item.component.properties.len())?;
        let id = item.component.property("RECURRENCE-ID");
        if id.is_some_and(|p| p.parameter("RANGE").is_some()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the server's `SCHEDULE-STATUS` of the attendee `key` in a
/// component of `items` at `positions` says that the last message was
/// not delivered (a class above 2). Each component's attendee is read
/// once, charged.
fn undelivered(
    items: &[Item<'_>],
    positions: &[usize],
    key: &str,
    budget: &mut EvalBudget,
) -> Result<bool, SchedulingError> {
    charge(budget, positions.len())?;
    for item in positions.iter().filter_map(|&i| items.get(i)) {
        let Some((attendee, _)) = item.attendees.get(key) else {
            continue;
        };
        charge(budget, attendee.parameters.len())?;
        if failed(attendee) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the `SCHEDULE-STATUS` of `attendee` holds a code above class 2:
/// the last message to them was not delivered.
fn failed(attendee: &crate::icalendar::Property) -> bool {
    ItipStatus::of(attendee).is_some_and(|codes| codes.iter().any(|c| c.class > 2))
}

/// The positions of the components that include each attendee handled
/// by the server (`SCHEDULE-AGENT=SERVER`), but those that `skip` names.
fn attendees(
    object: Option<&Object<'_>>,
    skip: &dyn Fn(&str) -> bool,
) -> BTreeMap<String, Vec<usize>> {
    let mut found: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (at, item) in object.iter().flat_map(|o| o.items.iter().enumerate()) {
        for (key, (_, agent)) in &item.attendees {
            if agent.is_server() && !skip(key) {
                found.entry(key.clone()).or_default().push(at);
            }
        }
    }
    found
}

/// The recurrence keys of the items at `positions`.
fn keys(items: &[Item<'_>], positions: &[usize]) -> Vec<Key> {
    positions
        .iter()
        .filter_map(|&i| items.get(i))
        .map(|i| i.key)
        .collect()
}

/// The address of the attendee `key` as the first of `positions` writes it.
fn address_of(items: &[Item<'_>], positions: &[usize], key: &str) -> String {
    positions
        .iter()
        .filter_map(|&i| items.get(i))
        .find_map(|i| i.attendees.get(key))
        .map_or_else(|| String::from(key), |(p, _)| p.value.clone())
}

/// Refuses a `PARTSTAT` other than `NEEDS-ACTION` that the organizer sets
/// for another calendar user handled by the server (§3.2.1, §3.2.4.3):
/// one that is not what the server holds for that attendee in that
/// component (or in the master, for a new override).
fn check_partstat(
    old: Option<&Object<'_>>,
    new: &Object<'_>,
    skip: &dyn Fn(&str) -> bool,
) -> Result<(), SchedulingError> {
    for item in &new.items {
        for (key, (property, agent)) in &item.attendees {
            if !agent.is_server() || skip(key) {
                continue;
            }
            let value = partstat(property);
            if value == "NEEDS-ACTION" {
                continue;
            }
            let before = old
                .and_then(|o| o.get(&item.key).or_else(|| o.master()))
                .and_then(|i| i.attendees.get(key))
                .map(|(p, _)| partstat(p));
            if before.as_deref() != Some(value.as_str()) {
                return Err(SchedulingError::Precondition(
                    ALLOWED_ORGANIZER_SCHEDULING_OBJECT_CHANGE,
                ));
            }
        }
    }
    Ok(())
}

/// How a new override, `component`, changes the instance it replaces:
/// rescheduled when it moves the instance (its `DTSTART` names another
/// instant than its `RECURRENCE-ID`, compared as instances are, so that a
/// `RECURRENCE-ID` in UTC names the instance of a `DTSTART` with a
/// `TZID`), and significant then or when its `STATUS` is not
/// `master_status`, that of the old master if there is one.
fn new_override(
    component: &Component,
    master_status: Option<Option<String>>,
    zones: &Zones,
    budget: &mut EvalBudget,
) -> Result<Changed, SchedulingError> {
    let moved = match (
        component.property("RECURRENCE-ID"),
        component.property("DTSTART"),
    ) {
        (Some(id), Some(start)) => {
            charge(
                budget,
                property_size(id).saturating_add(property_size(start)),
            )?;
            let mut reader = zones.reader(budget);
            let keys = (reader.key_of(id)?, reader.key_of(start)?);
            reader.done(budget)?;
            match keys {
                (Some(a), Some(b)) => a != b,
                // As written, when either cannot be read.
                _ => {
                    id.value.trim() != start.value.trim()
                        || id.parameter_value("TZID") != start.parameter_value("TZID")
                }
            }
        }
        _ => true,
    };
    charge(budget, component.properties.len())?;
    let status_changed = master_status.is_some_and(|m| m != status(component));
    Ok(Changed {
        any: true,
        beyond_exdates: true,
        rescheduled: moved,
        significant: moved || status_changed,
    })
}

/// How `new`, in the zones `new_zones`, changed `old`, in `old_zones`.
/// The `STATUS` of `component`, in upper case.
fn status(component: &Component) -> Option<String> {
    component
        .property("STATUS")
        .map(|p| p.value.to_ascii_uppercase())
}

fn compare(
    old: &Component,
    old_zones: &Zones,
    new: &Item<'_>,
    new_zones: &Zones,
    budget: &mut EvalBudget,
) -> Result<Changed, SchedulingError> {
    let new = new.component;
    let dates = date_change(old, old_zones, new, new_zones, budget)?;
    let beyond_exdates = !same_content(
        old,
        new,
        Ignore {
            exdate: true,
            ..Ignore::default()
        },
        budget,
    )? || !dates.exdates_kept;
    Ok(Changed {
        any: beyond_exdates || !dates.same_exdates,
        beyond_exdates,
        rescheduled: dates.rescheduled,
        significant: dates.significant,
    })
}

/// The `EXDATE` values of the masters of the old and the new object, by
/// the instance they name, and how they differ, worked out once for all
/// the attendees. The memory of the sets is charged before they are made.
#[derive(Debug, Default)]
struct MasterExdates {
    old: KeySet<InstanceKey>,
    new: KeySet<InstanceKey>,
    /// In `new` but not `old`, in order.
    added: Vec<InstanceKey>,
    /// In `old` but not `new`, in order.
    removed: Vec<InstanceKey>,
}

impl MasterExdates {
    fn of(
        old: Option<&Object<'_>>,
        new: &Object<'_>,
        budget: &mut EvalBudget,
    ) -> Result<Self, SchedulingError> {
        let old = match old.and_then(|o| o.master().map(|m| (o, m))) {
            Some((o, m)) => instance_keys(m.component, "EXDATE", &o.zones, budget)?,
            None => KeySet::default(),
        };
        let new = match new.master() {
            Some(m) => instance_keys(m.component, "EXDATE", &new.zones, budget)?,
            None => KeySet::default(),
        };
        let (a, b) = (old.as_slice(), new.as_slice());
        charge(budget, a.len().saturating_add(b.len()))?;
        // At most all of them, in either.
        charge_bytes(
            budget,
            a.len()
                .saturating_add(b.len())
                .saturating_mul(size_of::<InstanceKey>()),
        )?;
        let added = b.iter().filter(|k| !old.contains(k)).copied().collect();
        let removed = a.iter().filter(|k| !new.contains(k)).copied().collect();
        Ok(Self {
            old,
            new,
            added,
            removed,
        })
    }
}

/// What an attendee invited before and after the change is sent: a
/// `CANCEL` of instances for at most `limit` of them, a `REQUEST` for
/// more.
fn decide(
    old: &[Item<'_>],
    new: &Object<'_>,
    inc: &Inclusion,
    changes: &[Changed],
    masters: &MasterExdates,
    limit: usize,
    budget: &mut EvalBudget,
) -> Result<Option<Action>, SchedulingError> {
    let old_keys: BTreeSet<Key> = keys(old, &inc.old).into_iter().collect();
    let new_keys: BTreeSet<Key> = keys(&new.items, &inc.new).into_iter().collect();
    let unchanged = |k: &Key| {
        new.by_key
            .get(k)
            .and_then(|&i| changes.get(i))
            .is_some_and(|c| !c.any)
    };
    let has_master = old_keys.contains(&None) && new_keys.contains(&None);
    if !has_master {
        let same = old_keys == new_keys && new_keys.iter().all(unchanged);
        return Ok((!same).then(|| Action::Request(keys(&new.items, &inc.new))));
    }
    // The instances that the attendee's master excludes (§3.2.6) are the
    // master's EXDATEs and the overrides that do not include the
    // attendee: these are `a` before and `b` after.
    charge(budget, old.len().saturating_add(new.items.len()))?;
    // The sets of the attendee, given back once decided.
    let held = old
        .len()
        .saturating_add(new.items.len())
        .saturating_mul(2 * (size_of::<Key>() + super::key::ENTRY));
    charge_bytes(budget, held)?;
    let a = excluded(old, &old_keys);
    let b = excluded(&new.items, &new_keys);
    // The instances excluded now and not before, up to one past the
    // limit, and whether any excluded before no longer is; each set
    // operation is charged first.
    let most = limit.saturating_add(1);
    let reads = [
        masters.added.len().min(a.len().saturating_add(most)),
        b.len(),
        masters.removed.len().min(b.len().saturating_add(1)),
        a.len(),
    ];
    charge(
        budget,
        reads.iter().fold(0, |sum, n| sum.saturating_add(*n)),
    )?;
    let mut added: BTreeSet<InstanceKey> = BTreeSet::new();
    for key in &masters.added {
        if added.len() >= most {
            break;
        }
        if !a.contains(key) {
            added.insert(*key);
        }
    }
    for key in &b {
        if !masters.old.contains(key) && !a.contains(key) {
            added.insert(*key);
        }
    }
    // More removed master EXDATEs than `b` holds means one that is not.
    let removed = masters
        .removed
        .iter()
        .take(b.len().saturating_add(1))
        .any(|k| !b.contains(k))
        || a.iter().any(|k| !masters.new.contains(k) && !b.contains(k));
    let master_core = new
        .by_key
        .get(&None)
        .and_then(|&i| changes.get(i))
        .is_none_or(|c| !c.beyond_exdates);
    let overrides_unchanged = new_keys.iter().flatten().all(|k| unchanged(&Some(*k)));
    let old_overrides: BTreeSet<InstanceKey> = old_keys.iter().flatten().copied().collect();
    let new_overrides: BTreeSet<InstanceKey> = new_keys.iter().flatten().copied().collect();
    let action = if master_core
        && added.is_empty()
        && !removed
        && old_overrides == new_overrides
        && overrides_unchanged
    {
        None
    } else {
        let remaining: BTreeSet<InstanceKey> = old_overrides
            .iter()
            .filter(|k| !added.contains(*k))
            .copied()
            .collect();
        if master_core
            && !added.is_empty()
            && added.len() <= limit
            && !removed
            && remaining == new_overrides
            && overrides_unchanged
        {
            Some(Action::CancelInstances(added.into_iter().collect()))
        } else {
            Some(Action::Request(keys(&new.items, &inc.new)))
        }
    };
    release(budget, held);
    Ok(action)
}

/// The keys of the overrides among `items` that do not include an
/// attendee, whose components have the keys `own` (§3.2.6).
fn excluded(items: &[Item<'_>], own: &BTreeSet<Key>) -> BTreeSet<InstanceKey> {
    items
        .iter()
        .filter(|i| !own.contains(&i.key))
        .filter_map(|i| i.key)
        .collect()
}

/// Applies the plan to the object to store: `PARTSTAT`s reset,
/// `SEQUENCE`s raised, `SCHEDULE-STATUS` set for the attendees sent a
/// message (§3.2.9), 2.3 for an unknown `SCHEDULE-FORCE-SEND` (§7.2), and
/// kept for the others; [`SENT_SEQUENCE`] for the attendees that hold an
/// earlier revision than the component's and to whom the change sends
/// no `REQUEST`, delivered or not (`current`, [`change`]), and taken
/// away from the others.
fn apply(
    stored: &mut Component,
    plan: &Plan,
    statuses: &BTreeMap<String, ItipStatus>,
    ignored: &BTreeSet<String>,
    current: &BTreeSet<&str>,
    s: &Scheduler<'_>,
) {
    for &(index, value) in &plan.sequences {
        if let Some(component) = stored.components.get_mut(index) {
            set_property(component, "SEQUENCE", alloc::format!("{value}"));
        }
    }
    for (index, component) in stored.components.iter_mut().enumerate() {
        if component.name == "VTIMEZONE" {
            continue;
        }
        let now = sequence(component);
        for property in component
            .properties
            .iter_mut()
            .filter(|p| p.name == "ATTENDEE")
        {
            remove_parameter(property, SENT_SEQUENCE);
            let key = address_key(&property.value);
            if let Some(&held) = plan.revisions.get(&(index, key.clone()))
                && held < now
                && !current.contains(key.as_str())
            {
                set_parameter(property, SENT_SEQUENCE, alloc::format!("{held}"));
            }
            if !ScheduleAgent::of(property).is_server()
                || plan.skip.contains(&key)
                || s.owner.contains_key(&key)
            {
                continue;
            }
            if plan.resets.contains(&index) {
                set_parameter(property, "PARTSTAT", "NEEDS-ACTION");
            }
            if let Some(status) = statuses.get(&key) {
                set_schedule_status(property, &[*status]);
            } else if ignored.contains(&key) {
                set_schedule_status(property, &[ItipStatus::PARAMETER_IGNORED]);
            } else {
                // The server's value, or none: the client's goes (§7.3).
                remove_parameter(property, SCHEDULE_STATUS);
                if let Some(kept) = plan.kept.get(&(index, key)) {
                    property.parameters.push(kept.clone());
                }
            }
        }
    }
}
