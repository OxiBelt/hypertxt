//! The organizer's side of implicit scheduling (RFC 6638 §3.2.1): the
//! `REQUEST`s and `CANCEL`s that a create, change or removal of an
//! organizer scheduling object resource sends, and the changes that the
//! server makes to the stored object.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::condition::ALLOWED_ORGANIZER_SCHEDULING_OBJECT_CHANGE;
use super::itip::{
    Ignore, charge, charge_message, clean, message_calendar, recurrence_id, rescheduled,
    same_content, sequence, set_property, significant,
};
use super::object::{Item, Object, address_key, date_keys, instance_key, value_key};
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
    for (action, recipients) in &sent {
        let Action::Request(keys) = action else {
            continue;
        };
        let calendar = request(s, &object, keys);
        charge_message(budget, &calendar)?;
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
    for item in &new.items {
        let change = match old.and_then(|o| o.get(&item.key)) {
            Some(before) => compare(before.component, item.component, budget)?,
            None => {
                // A new component: rescheduled when it moves its instance.
                let moved = item.key.as_ref().is_some_and(|key| {
                    item.component
                        .property("DTSTART")
                        .is_none_or(|start| value_key(start, &start.value) != *key)
                });
                Changed {
                    any: true,
                    beyond_exdates: true,
                    rescheduled: moved,
                    significant: moved,
                }
            }
        };
        if change.rescheduled {
            plan.resets.insert(item.index);
        }
        changes.push(change);
    }
    // What each attendee is sent.
    let empty = BTreeSet::new();
    let old_master_exdates = old
        .and_then(Object::master)
        .map_or(empty.clone(), |m| date_keys(m.component, "EXDATE"));
    let new_master_exdates = new
        .master()
        .map_or(empty, |m| date_keys(m.component, "EXDATE"));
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
                (&old_master_exdates, &new_master_exdates),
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
    // SEQUENCE (RFC 5546 §2.1.4, RFC 6638 §3.2.5).
    for (at, (item, change)) in new.items.iter().zip(&changes).enumerate() {
        let raise = change.significant || bump.contains(&at) || (bump_master && item.key.is_none());
        let before = old
            .and_then(|o| o.get(&item.key))
            .map(|i| sequence(i.component));
        if let Some(before) = before
            && raise
            && sequence(item.component) <= before
        {
            plan.sequences.push((item.index, before.saturating_add(1)));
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

fn compare(
    old: &Component,
    new: &Component,
    budget: &mut EvalBudget,
) -> Result<Changed, SchedulingError> {
    let beyond_exdates = !same_content(
        old,
        new,
        Ignore {
            exdate: true,
            ..Ignore::default()
        },
        budget,
    )? || !date_keys(old, "EXDATE").is_subset(&date_keys(new, "EXDATE"));
    let any = beyond_exdates || date_keys(old, "EXDATE") != date_keys(new, "EXDATE");
    Ok(Changed {
        any,
        beyond_exdates,
        rescheduled: rescheduled(old, new),
        significant: significant(old, new),
    })
}

/// What an attendee invited before and after the change is sent.
fn decide(
    old: &[Item<'_>],
    new: &Object<'_>,
    inc: &Inclusion,
    changes: &[Changed],
    (old_master_ex, new_master_ex): (&BTreeSet<String>, &BTreeSet<String>),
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
    // The instances that the attendee's master excludes: its EXDATEs and
    // the overrides that do not include the attendee (§3.2.6).
    charge(budget, old.len().saturating_add(new.items.len()))?;
    let ex_old = excluded(old.iter().map(|i| &i.key), &old_keys, old_master_ex);
    let ex_new = excluded(new.items.iter().map(|i| &i.key), &new_keys, new_master_ex);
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
    if master_core && ex_old == ex_new && old_overrides == new_overrides && overrides_unchanged {
        return Ok(None);
    }
    let added: Vec<String> = ex_new.difference(&ex_old).cloned().collect();
    let removed = ex_old.difference(&ex_new).next().is_some();
    let remaining: BTreeSet<&String> = old_overrides
        .iter()
        .filter(|k| !added.contains(k))
        .copied()
        .collect();
    if master_core
        && !added.is_empty()
        && !removed
        && remaining == new_overrides
        && overrides_unchanged
    {
        return Ok(Some(Action::CancelInstances(added)));
    }
    Ok(Some(Action::Request(keys(&new.items, &inc.new))))
}

/// The instances that an attendee's master excludes: the master's
/// `EXDATE`s, `base`, and the overrides that do not include the attendee
/// (§3.2.6), those whose keys are not in `own`.
fn excluded<'k>(
    keys: impl Iterator<Item = &'k Key>,
    own: &BTreeSet<Key>,
    base: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut set = base.clone();
    set.extend(keys.filter(|k| !own.contains(*k)).flatten().cloned());
    set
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
            } else if let Some(kept) = plan.kept.get(&(index, key)) {
                remove_parameter(property, SCHEDULE_STATUS);
                property.parameters.push(kept.clone());
            }
        }
    }
}

/// The `REQUEST` with the components of `keys` (§3.2.6): when it has the
/// master, an `EXDATE` excludes the overrides it lacks.
pub(super) fn request(s: &Scheduler<'_>, object: &Object<'_>, keys: &[Key]) -> Component {
    let wanted: BTreeSet<&Key> = keys.iter().collect();
    let mut calendar = message_calendar(object.calendar, ItipMethod::Request, s.prodid);
    for item in &object.items {
        if !wanted.contains(&item.key) {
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
/// the object is removed).
fn cancel_messages(
    s: &Scheduler<'_>,
    old: Option<&Object<'_>>,
    new: Option<&Object<'_>>,
    organizer: &str,
    sent: &BTreeMap<&Action, Vec<(String, String)>>,
    budget: &mut EvalBudget,
) -> Result<Vec<SchedulingMessage>, SchedulingError> {
    let mut messages = Vec::new();
    for (action, recipients) in sent {
        let source = match action {
            Action::Request(_) => continue,
            Action::CancelInstances(_) => new,
            Action::CancelAll(_) => old,
        };
        let Some(source) = source else { continue };
        let mut calendar = message_calendar(source.calendar, ItipMethod::Cancel, s.prodid);
        let recipient_keys: BTreeSet<&String> = recipients.iter().map(|r| &r.1).collect();
        match action {
            Action::Request(_) => {}
            Action::CancelInstances(ids) => {
                let Some(master) = source.master() else {
                    continue;
                };
                let ids_by_key = instance_ids(source);
                for id in ids.iter().filter_map(|k| ids_by_key.get(k)) {
                    let component = cancel(
                        s,
                        master,
                        sequence(master.component),
                        Some(id.clone()),
                        &recipient_keys,
                        false,
                    );
                    calendar.components.push(component);
                }
            }
            Action::CancelAll(keys) => {
                for item in keys.iter().filter_map(|k| source.get(k)) {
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
        charge_message(budget, &calendar)?;
        messages.push(SchedulingMessage {
            method: ItipMethod::Cancel,
            originator: String::from(organizer),
            recipients: recipients.iter().map(|r| r.0.clone()).collect(),
            calendar,
        });
    }
    Ok(messages)
}

/// The `RECURRENCE-ID`s of the instances that `object`'s master excludes
/// or overrides, by key.
fn instance_ids(object: &Object<'_>) -> BTreeMap<String, Property> {
    let mut ids = BTreeMap::new();
    if let Some(master) = object.master() {
        for exdate in master.component.properties_named("EXDATE") {
            for value in exdate.value.split(',') {
                ids.insert(value_key(exdate, value), recurrence_id(exdate, value));
            }
        }
    }
    for item in &object.items {
        if let Some(id) = item.component.property("RECURRENCE-ID") {
            let mut id = id.clone();
            id.parameters
                .retain(|p| p.name == "TZID" || p.name == "VALUE");
            ids.insert(instance_key(&id), id);
        }
    }
    ids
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
