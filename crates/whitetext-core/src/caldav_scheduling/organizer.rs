//! The organizer's side of implicit scheduling (RFC 6638 §3.2.1): the
//! `REQUEST`s and `CANCEL`s that a create, change or removal of an
//! organizer scheduling object resource sends, and the changes that the
//! server makes to the stored object.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::condition::ALLOWED_ORGANIZER_SCHEDULING_OBJECT_CHANGE;
use super::instance::Zones;
use super::itip::{
    COMPONENT_OVERHEAD, Ignore, PROPERTY_OVERHEAD, charge, charge_bytes, charged_date_keys, clean,
    date_change, message_calendar, message_calendar_size, property_memory, property_size,
    recurrence_id, same_content, sequence, set_property, size,
};
use super::object::{Item, Object, address_key, instance_key, value_key};
use super::param::{
    ItipMethod, ItipStatus, SCHEDULE_FORCE_SEND, SCHEDULE_STATUS, ScheduleAgent, ScheduleForceSend,
    partstat, remove_parameter, set_parameter, set_schedule_status, strip_schedule_parameters,
};
use super::scheduler::{Resolver, Scheduler, SchedulingError, SchedulingMessage};
use crate::caldav::EvalBudget;
use crate::icalendar::{Component, Parameter, Property};

/// The object to store, if any, and the messages to send.
pub(super) type Change = (Option<Component>, Vec<SchedulingMessage>);

/// A recurrence key: `None` for the master.
type Key = Option<String>;

/// What an attendee is sent.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Action {
    /// A `REQUEST` with the components of these keys.
    Request(Vec<Key>),
    /// A `CANCEL` of the instances with these keys, which the master now
    /// excludes for the attendee.
    CancelInstances(Vec<String>),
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
/// (either may be absent: a create or a removal).
pub(super) fn change(
    s: &Scheduler<'_>,
    old: Option<&Object<'_>>,
    new: Option<&Component>,
    resolver: &mut dyn Resolver,
    budget: &mut EvalBudget,
) -> Result<Change, SchedulingError> {
    // The server keeps no SCHEDULE-FORCE-SEND (§7.2).
    if let Some(new) = new {
        charge_bytes(budget, size(new))?;
    }
    let mut stored = new.cloned();
    let mut forced = BTreeSet::new();
    let mut ignored = BTreeSet::new();
    if let Some(stored) = &mut stored {
        for component in &mut stored.components {
            for property in &mut component.properties {
                let Some(force) = ScheduleForceSend::of(property) else {
                    continue;
                };
                remove_parameter(property, SCHEDULE_FORCE_SEND);
                if property.name == "ATTENDEE" {
                    match force {
                        ScheduleForceSend::Request => forced.insert(address_key(&property.value)),
                        ScheduleForceSend::Other(_) => ignored.insert(address_key(&property.value)),
                        ScheduleForceSend::Reply => false,
                    };
                }
            }
        }
    }
    let plan = {
        let new = stored
            .as_ref()
            .map(|c| Object::index(c, &s.limits))
            .transpose()?;
        plan(s, old, new.as_ref(), &forced, budget)?
    };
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
    let Some(mut stored) = stored else {
        let messages = cancel_messages(s, old, None, &plan.organizer, &sent, budget)?;
        return Ok((None, messages));
    };
    apply(&mut stored, &plan, &statuses, &ignored, s);
    let object = Object::index(&stored, &s.limits)?;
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
}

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
        for (key, inc) in inclusion {
            let old = old.map_or(&[][..], |o| &o.items);
            let keys = inc
                .old
                .iter()
                .filter_map(|&i| old.get(i))
                .map(|i| i.key.clone());
            let address = address_of(old, &inc.old, &key);
            plan.actions
                .insert(key, (Action::CancelAll(keys.collect()), address));
        }
        return Ok(plan);
    };
    check_partstat(old, new, &skip)?;
    // How each component changed.
    let mut changes = Vec::with_capacity(new.items.len());
    let mut zones = None;
    for item in &new.items {
        let change = match old.and_then(|o| o.get(&item.key)) {
            Some(before) => compare(before.component, item.component, budget)?,
            None if item.key.is_some() => {
                let zones = match &mut zones {
                    Some(zones) => zones,
                    None => zones.insert(Zones::of(new.calendar, budget)?),
                };
                let master = old.and_then(Object::master).map(|m| m.component);
                new_override(item.component, master, zones, budget)?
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
    let mut bump_master = false;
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
            decide(
                old,
                new,
                inc,
                &changes,
                &masters,
                s.limits.max_instances_per_change,
                budget,
            )?
        };
        if let Some(action) = action {
            bump_master |= matches!(action, Action::CancelInstances(_));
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
            Some(before) => Some(before),
            None if item.key.is_some() => o.master(),
            None => None,
        });
        let Some(before) = stored.map(|i| sequence(i.component)) else {
            continue;
        };
        let now = sequence(item.component);
        let value = if raise && now <= before {
            before.saturating_add(1)
        } else if now < before {
            before
        } else {
            continue;
        };
        plan.sequences.push((item.index, value));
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
    plan.skip.insert(organizer_key.clone());
    charge(budget, inclusion.len())?;
    Ok(plan)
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
        .map(|i| i.key.clone())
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
/// `TZID`), and significant then or when its `STATUS` is not that of
/// `master`, the old master.
fn new_override(
    component: &Component,
    master: Option<&Component>,
    zones: &Zones,
    budget: &mut EvalBudget,
) -> Result<Changed, SchedulingError> {
    let moved = match (
        component.property("RECURRENCE-ID"),
        component.property("DTSTART"),
    ) {
        (Some(id), Some(start)) => match zones.same_instance(id, start, budget)? {
            Some(same) => !same,
            None => value_key(start, &start.value) != value_key(id, &id.value),
        },
        _ => true,
    };
    let status = |c: &Component| c.property("STATUS").map(|p| p.value.to_ascii_uppercase());
    let status_changed = master.is_some_and(|m| status(m) != status(component));
    Ok(Changed {
        any: true,
        beyond_exdates: true,
        rescheduled: moved,
        significant: moved || status_changed,
    })
}

fn compare(
    old: &Component,
    new: &Component,
    budget: &mut EvalBudget,
) -> Result<Changed, SchedulingError> {
    let dates = date_change(old, new, budget)?;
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

/// The `EXDATE` values of the masters of the old and the new object, and
/// how they differ, worked out once for all the attendees.
#[derive(Debug, Default)]
struct MasterExdates {
    old: BTreeSet<String>,
    new: BTreeSet<String>,
    /// In `new` but not `old`, in order.
    added: Vec<String>,
    /// In `old` but not `new`, in order.
    removed: Vec<String>,
}

impl MasterExdates {
    fn of(
        old: Option<&Object<'_>>,
        new: &Object<'_>,
        budget: &mut EvalBudget,
    ) -> Result<Self, SchedulingError> {
        let mut keys = |item: Option<&Item<'_>>| match item {
            Some(item) => charged_date_keys(budget, item.component, "EXDATE"),
            None => Ok(BTreeSet::new()),
        };
        let old = keys(old.and_then(Object::master))?;
        let new = keys(new.master())?;
        charge(budget, old.len().saturating_add(new.len()))?;
        let added = new.difference(&old).cloned().collect();
        let removed = old.difference(&new).cloned().collect();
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
    let mut added: BTreeSet<&String> = BTreeSet::new();
    for key in &masters.added {
        if added.len() >= most {
            break;
        }
        if !a.contains(key) {
            added.insert(key);
        }
    }
    for key in &b {
        if !masters.old.contains(*key) && !a.contains(key) {
            added.insert(key);
        }
    }
    // More removed master EXDATEs than `b` holds means one that is not.
    let removed = masters
        .removed
        .iter()
        .take(b.len().saturating_add(1))
        .any(|k| !b.contains(k))
        || a.iter()
            .any(|k| !masters.new.contains(*k) && !b.contains(k));
    let master_core = new
        .by_key
        .get(&None)
        .and_then(|&i| changes.get(i))
        .is_none_or(|c| !c.beyond_exdates);
    let overrides_unchanged = new_keys
        .iter()
        .flatten()
        .all(|k| unchanged(&Some(k.clone())));
    let old_overrides: BTreeSet<&String> = old_keys.iter().flatten().collect();
    let new_overrides: BTreeSet<&String> = new_keys.iter().flatten().collect();
    if master_core
        && added.is_empty()
        && !removed
        && old_overrides == new_overrides
        && overrides_unchanged
    {
        return Ok(None);
    }
    let remaining: BTreeSet<&String> = old_overrides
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
        let added = added.into_iter().cloned().collect();
        return Ok(Some(Action::CancelInstances(added)));
    }
    Ok(Some(Action::Request(keys(&new.items, &inc.new))))
}

/// The keys of the overrides among `items` that do not include an
/// attendee, whose components have the keys `own` (§3.2.6).
fn excluded<'i>(items: &'i [Item<'_>], own: &BTreeSet<Key>) -> BTreeSet<&'i String> {
    items
        .iter()
        .filter(|i| !own.contains(&i.key))
        .filter_map(|i| i.key.as_ref())
        .collect()
}

/// Applies the plan to the object to store: `PARTSTAT`s reset,
/// `SEQUENCE`s raised, `SCHEDULE-STATUS` set for the attendees sent a
/// message (§3.2.9), 2.3 for an unknown `SCHEDULE-FORCE-SEND` (§7.2), and
/// kept for the others.
fn apply(
    stored: &mut Component,
    plan: &Plan,
    statuses: &BTreeMap<String, ItipStatus>,
    ignored: &BTreeSet<String>,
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
        for property in component
            .properties
            .iter_mut()
            .filter(|p| p.name == "ATTENDEE")
        {
            let key = address_key(&property.value);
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

/// What the `REQUEST`s of an object take in memory, worked out once
/// so that each is charged before it is made: the `VCALENDAR` around
/// them, and, for each component, its size and that of its
/// `RECURRENCE-ID` as the master's `EXDATE`.
pub(super) struct RequestCost {
    calendar: usize,
    items: Vec<(usize, usize)>,
    /// The sum of the second of `items`.
    ids: usize,
}

impl RequestCost {
    /// The costs of the `REQUEST`s of `object`, charged a step for each
    /// property that it walks.
    pub(super) fn of(
        s: &Scheduler<'_>,
        object: &Object<'_>,
        budget: &mut EvalBudget,
    ) -> Result<Self, SchedulingError> {
        charge(budget, object.items.len())?;
        let calendar = message_calendar_size(object.calendar, s.prodid);
        let items: Vec<(usize, usize)> = object
            .items
            .iter()
            .map(|i| {
                let id = i.component.property("RECURRENCE-ID");
                (size(i.component), id.map_or(0, property_memory))
            })
            .collect();
        let walked = items
            .iter()
            .map(|i| i.0)
            .fold(calendar, usize::saturating_add);
        charge(budget, walked / PROPERTY_OVERHEAD)?;
        let ids = items.iter().map(|i| i.1).fold(0, usize::saturating_add);
        Ok(Self {
            calendar,
            items,
            ids,
        })
    }

    /// The `REQUEST` with the components of `keys` ([`request`]),
    /// charged before it is made: the steps of the keys, and of the
    /// components when it has the master.
    pub(super) fn request(
        &self,
        s: &Scheduler<'_>,
        object: &Object<'_>,
        keys: &[Key],
        budget: &mut EvalBudget,
    ) -> Result<Component, SchedulingError> {
        charge(budget, keys.len())?;
        let wanted: BTreeSet<&Key> = keys.iter().collect();
        if wanted.contains(&None) {
            charge(budget, object.items.len())?;
        }
        // Each component gets a DTSTAMP (clean); the master an EXDATE for
        // each override that the attendee does not see.
        let stamp = PROPERTY_OVERHEAD.saturating_add(32);
        let mut bytes = self.calendar;
        let mut exdates = self.ids;
        for &key in &wanted {
            let Some(&(size, id)) = object.by_key.get(key).and_then(|&i| self.items.get(i)) else {
                continue;
            };
            bytes = bytes.saturating_add(size).saturating_add(stamp);
            exdates = exdates.saturating_sub(id);
        }
        if wanted.contains(&None) {
            bytes = bytes.saturating_add(exdates);
        }
        charge_bytes(budget, bytes)?;
        Ok(request(s, object, keys))
    }
}

/// The `REQUEST` with the components of `keys` (§3.2.6), in their order,
/// each once: when it has the master, an `EXDATE` excludes the
/// overrides it lacks.
fn request(s: &Scheduler<'_>, object: &Object<'_>, keys: &[Key]) -> Component {
    let wanted: BTreeSet<&Key> = keys.iter().collect();
    let mut calendar = message_calendar(object.calendar, ItipMethod::Request, s.prodid);
    let mut seen = BTreeSet::new();
    for item in keys.iter().filter_map(|k| object.get(k)) {
        if !seen.insert(&item.key) {
            continue;
        }
        let mut component = clean(item.component, s.now);
        if item.key.is_none() {
            for other in object.items.iter().filter(|i| !wanted.contains(&i.key)) {
                if let Some(id) = other.component.property("RECURRENCE-ID") {
                    let mut exdate = id.clone();
                    exdate.name = String::from("EXDATE");
                    exdate
                        .parameters
                        .retain(|p| p.name == "TZID" || p.name == "VALUE");
                    component.properties.push(exdate);
                }
            }
        }
        calendar.components.push(component);
    }
    calendar
}

/// The `CANCEL` messages of `sent`: of instances, from the new master,
/// and of whole components, from the old object (`STATUS:CANCELLED` when
/// the object is removed). Each component is charged before it is made:
/// it holds the recipients' `ATTENDEE`s.
fn cancel_messages(
    s: &Scheduler<'_>,
    old: Option<&Object<'_>>,
    new: Option<&Object<'_>>,
    organizer: &str,
    sent: &BTreeMap<&Action, Vec<(String, String)>>,
    budget: &mut EvalBudget,
) -> Result<Vec<SchedulingMessage>, SchedulingError> {
    let wanted: BTreeSet<&String> = sent
        .keys()
        .filter_map(|action| match action {
            Action::CancelInstances(ids) => Some(ids),
            _ => None,
        })
        .flatten()
        .collect();
    let ids_by_key = match new {
        Some(new) if !wanted.is_empty() => instance_ids(new, &wanted, budget)?,
        _ => BTreeMap::new(),
    };
    let mut messages = Vec::new();
    for (action, recipients) in sent {
        let source = match action {
            Action::Request(_) => continue,
            Action::CancelInstances(_) => new,
            Action::CancelAll(_) => old,
        };
        let Some(source) = source else { continue };
        charge_bytes(budget, message_calendar_size(source.calendar, s.prodid))?;
        let mut calendar = message_calendar(source.calendar, ItipMethod::Cancel, s.prodid);
        let recipient_keys: BTreeSet<&String> = recipients.iter().map(|r| &r.1).collect();
        match action {
            Action::Request(_) => {}
            Action::CancelInstances(ids) => {
                let Some(master) = source.master() else {
                    continue;
                };
                let seq = sequence(master.component);
                charge_cancel(master, &recipient_keys, budget)?;
                let template = cancel(s, master, seq, None, &recipient_keys, false);
                let template_size = size(&template);
                for (key, id) in ids.iter().filter_map(|k| Some((k, ids_by_key.get(k)?))) {
                    charge_bytes(budget, template_size.saturating_add(property_memory(id)))?;
                    let mut component = template.clone();
                    // Not below the override it cancels, if there was one.
                    let before = old
                        .and_then(|o| o.get(&Some(key.clone())))
                        .map(|i| sequence(i.component));
                    if let Some(before) = before.filter(|&b| b > seq) {
                        set_property(&mut component, "SEQUENCE", alloc::format!("{before}"));
                    }
                    component.properties.push(id.clone());
                    calendar.components.push(component);
                }
            }
            Action::CancelAll(keys) => {
                for item in keys.iter().filter_map(|k| source.get(k)) {
                    charge_cancel(item, &recipient_keys, budget)?;
                    let after = new
                        .and_then(|n| n.get(&item.key))
                        .map(|i| sequence(i.component));
                    let seq = after.unwrap_or_else(|| sequence(item.component).saturating_add(1));
                    let id = item.component.property("RECURRENCE-ID").cloned();
                    let mut component = cancel(s, item, seq, id, &recipient_keys, new.is_none());
                    for name in ["DTSTART", "DTEND", "DURATION", "DUE"] {
                        component
                            .properties
                            .extend(item.component.properties_named(name).cloned());
                    }
                    calendar.components.push(component);
                }
            }
        }
        messages.push(SchedulingMessage {
            method: ItipMethod::Cancel,
            originator: String::from(organizer),
            recipients: recipients.iter().map(|r| r.0.clone()).collect(),
            calendar,
        });
    }
    Ok(messages)
}

/// Charges a `CANCEL` component that [`cancel`] makes of `item` for
/// `recipients`, with its times: about its bytes, and first the steps of
/// counting them.
fn charge_cancel(
    item: &Item<'_>,
    recipients: &BTreeSet<&String>,
    budget: &mut EvalBudget,
) -> Result<(), SchedulingError> {
    charge(budget, item.attendees.len())?;
    let attendees = item
        .attendees
        .iter()
        .filter(|(k, _)| recipients.contains(k))
        .map(|(_, (p, _))| property_memory(p))
        .fold(0, usize::saturating_add);
    const OWN: [&str; 8] = [
        "UID",
        "ORGANIZER",
        "SUMMARY",
        "RECURRENCE-ID",
        "DTSTART",
        "DTEND",
        "DURATION",
        "DUE",
    ];
    let own = OWN
        .iter()
        .flat_map(|name| item.component.properties_named(name))
        .map(property_memory)
        .fold(0, usize::saturating_add);
    // SEQUENCE, DTSTAMP, STATUS and the component.
    let rest = PROPERTY_OVERHEAD
        .saturating_add(32)
        .saturating_mul(3)
        .saturating_add(COMPONENT_OVERHEAD);
    charge_bytes(budget, attendees.saturating_add(own).saturating_add(rest))
}

/// The `RECURRENCE-ID`s of the instances with the keys `wanted` that
/// `object`'s master excludes or overrides, by key. The values read are
/// charged.
fn instance_ids(
    object: &Object<'_>,
    wanted: &BTreeSet<&String>,
    budget: &mut EvalBudget,
) -> Result<BTreeMap<String, Property>, SchedulingError> {
    let mut ids = BTreeMap::new();
    if let Some(master) = object.master() {
        for exdate in master.component.properties_named("EXDATE") {
            charge(budget, property_size(exdate))?;
            for value in exdate.value.split(',') {
                let key = value_key(exdate, value);
                if wanted.contains(&key) {
                    ids.insert(key, recurrence_id(exdate, value));
                }
            }
        }
    }
    charge(budget, object.items.len())?;
    for item in &object.items {
        if let (Some(id), Some(key)) = (item.component.property("RECURRENCE-ID"), &item.key)
            && wanted.contains(key)
        {
            let mut id = id.clone();
            id.parameters
                .retain(|p| p.name == "TZID" || p.name == "VALUE");
            ids.insert(instance_key(&id), id);
        }
    }
    Ok(ids)
}

/// A `CANCEL` component for `item` (RFC 5546 §3.2.5): its `UID`,
/// `SEQUENCE`, `ORGANIZER` and `SUMMARY`, the `RECURRENCE-ID` `id` of an
/// instance, and the attendees whose keys are `recipients`.
fn cancel(
    s: &Scheduler<'_>,
    item: &Item<'_>,
    seq: i64,
    id: Option<Property>,
    recipients: &BTreeSet<&String>,
    whole: bool,
) -> Component {
    let source = item.component;
    let mut out = Component::new(&source.name);
    out.properties.extend(source.property("UID").cloned());
    out.properties
        .push(Property::new("SEQUENCE", alloc::format!("{seq}")));
    out.properties
        .push(Property::new("DTSTAMP", super::itip::utc_text(s.now)));
    if let Some(mut organizer) = source.property("ORGANIZER").cloned() {
        strip_schedule_parameters(&mut organizer);
        out.properties.push(organizer);
    }
    for (_, (attendee, _)) in item
        .attendees
        .iter()
        .filter(|(k, _)| recipients.contains(k))
    {
        let mut attendee = Property::clone(attendee);
        strip_schedule_parameters(&mut attendee);
        out.properties.push(attendee);
    }
    out.properties.extend(id);
    out.properties.extend(source.property("SUMMARY").cloned());
    if whole {
        out.properties.push(Property::new("STATUS", "CANCELLED"));
    }
    out
}
