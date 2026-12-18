//! The processing of the scheduling messages that reach a calendar
//! user's Inbox (RFC 6638 §4): a `REQUEST` or `CANCEL` into the
//! attendee's copy, a `REPLY` into the organizer's.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::condition::VALID_SCHEDULING_MESSAGE;
use super::instance::{id_property, instances_of};
use super::itip::{
    ALLOCATION, Ignore, Stamps, Times, charge, charge_bytes, date_change, older, property_memory,
    property_size, release, same_content, sequence, set_property, size,
};
use super::key::{ENTRY, InstanceKey, Key, Zones, start, values};
use super::message::RequestCost;
use super::object::{Item, Object, Role, address_key};
use super::param::{
    ItipMethod, ItipStatus, SCHEDULE_STATUS, SENT_SEQUENCE, ScheduleAgent, held_sequence, partstat,
    remove_parameter, set_parameter, set_schedule_status,
};
use super::scheduler::{Outcome, Resolver, Scheduler, SchedulingError, SchedulingMessage, Store};
use crate::caldav::EvalBudget;
use crate::icalendar::{Component, Property};

fn invalid() -> SchedulingError {
    SchedulingError::Precondition(VALID_SCHEDULING_MESSAGE)
}

fn keep() -> Outcome {
    Outcome {
        store: Store::Keep,
        schedule_tag_changes: false,
        messages: Vec::new(),
    }
}

pub(super) fn deliver(
    s: &Scheduler<'_>,
    copy: Option<&Component>,
    message: &Component,
    resolver: &mut dyn Resolver,
    budget: &mut EvalBudget,
) -> Result<Outcome, SchedulingError> {
    if message.name != "VCALENDAR" {
        return Err(invalid());
    }
    let method = message
        .property("METHOD")
        .and_then(|m| ItipMethod::parse(&m.value))
        .ok_or_else(invalid)?;
    let mut incoming = Object::index(message, &s.limits, budget)?;
    incoming.check_forms(budget)?;
    let copy = copy
        .map(|c| Object::index(c, &s.limits, budget))
        .transpose()?;
    // Overrides without their master answer the copy's: those of a
    // master that starts on a date name days.
    if copy.as_ref().is_some_and(|c| c.dated) && incoming.master().is_none() {
        incoming.key_by_days(budget)?;
    }
    // A reply's instances are read in the organizer's zones ([`reply_key`]).
    if method == ItipMethod::Reply
        && let Some(copy) = &copy
    {
        incoming.key_in(&copy.zones, budget)?;
    }
    let Some((_, organizer)) = &incoming.organizer else {
        return Err(invalid());
    };
    if let Some(copy) = &copy {
        let same_uid = copy.items.first().and_then(|i| i.component.property("UID"))
            == incoming
                .items
                .first()
                .and_then(|i| i.component.property("UID"));
        // A message about another organizer's object is refused (§11.2
        // item 5).
        if copy.organizer.as_ref().map(|o| &o.1) != Some(organizer) || !same_uid {
            return Err(invalid());
        }
    }
    match method {
        ItipMethod::Request => request_into(s, copy.as_ref(), &incoming, budget),
        ItipMethod::Cancel => cancel_into(s, copy.as_ref(), &incoming, budget),
        ItipMethod::Reply => reply_into(s, copy.as_ref(), &incoming, resolver, budget),
        _ => Err(invalid()),
    }
}

/// A `REQUEST` into the attendee's copy (§4.1): the message's components
/// replace the copy's; the copy keeps, per component, its `VALARM`s, its
/// `TRANSP`, and the owner's `PARTSTAT` when the message has
/// `NEEDS-ACTION` without a reschedule. A message older than the copy (a
/// component with a lower `SEQUENCE`, or the same and an earlier
/// `DTSTAMP`, RFC 5546 §2.1.5) is ignored. The schedule tag changes
/// unless only `PARTSTAT`s changed (§3.2.10).
fn request_into(
    s: &Scheduler<'_>,
    copy: Option<&Object<'_>>,
    incoming: &Object<'_>,
    budget: &mut EvalBudget,
) -> Result<Outcome, SchedulingError> {
    let info = incoming.classify(s.owner);
    if info.as_ref().is_some_and(|i| i.role == Role::Organizer) {
        return Err(invalid());
    }
    let owner = match info.map(|i| i.role) {
        Some(Role::Attendee(address)) => Some(address_key(&address)),
        _ => None,
    };
    charge_bytes(budget, size(incoming.calendar))?;
    let mut out = incoming.calendar.clone();
    out.properties.retain(|p| p.name != "METHOD");
    if let Some(copy) = copy {
        for item in &incoming.items {
            let Some(before) = copy.get(&item.key) else {
                continue;
            };
            charge(
                budget,
                before
                    .component
                    .properties
                    .len()
                    .saturating_add(item.component.properties.len()),
            )?;
            if older(item.component, before.component) {
                return Ok(keep());
            }
            let Some(component) = out.components.get_mut(item.index) else {
                continue;
            };
            let zones = (&copy.zones, &incoming.zones);
            keep_attendee_state(component, before.component, zones, owner.as_deref(), budget)?;
        }
    }
    // The components of `out` are those of `incoming`, at its positions.
    let consequential = match copy {
        None => true,
        Some(copy) => {
            let mut differ = copy.items.len() != incoming.items.len();
            for item in &incoming.items {
                if differ {
                    break;
                }
                let Some(component) = out.components.get(item.index) else {
                    continue;
                };
                differ = match copy.get(&item.key) {
                    Some(before) => !same_content(
                        before.component,
                        component,
                        Ignore {
                            partstat: true,
                            ..Ignore::default()
                        },
                        budget,
                    )?,
                    None => true,
                };
            }
            differ
        }
    };
    Ok(Outcome {
        store: Store::Write(out),
        schedule_tag_changes: consequential,
        messages: Vec::new(),
    })
}

/// Keeps in `component`, an update of `before`, the state of the
/// attendee whose key is `owner`; `zones` are those of `before` and of
/// `component`.
fn keep_attendee_state(
    component: &mut Component,
    before: &Component,
    zones: (&Zones, &Zones),
    owner: Option<&str>,
    budget: &mut EvalBudget,
) -> Result<(), SchedulingError> {
    let moved = date_change(before, zones.0, component, zones.1, budget)?.rescheduled;
    if let Some(owner) = owner
        && !moved
        && let Some(old) = before
            .properties_named("ATTENDEE")
            .find(|p| address_key(&p.value) == owner)
    {
        let old_status = partstat(old);
        for property in component
            .properties
            .iter_mut()
            .filter(|p| p.name == "ATTENDEE" && address_key(&p.value) == owner)
        {
            if partstat(property) == "NEEDS-ACTION" {
                set_parameter(property, "PARTSTAT", old_status.as_str());
            }
        }
    }
    // What the copy keeps is charged before it is copied.
    let kept = before
        .properties_named("TRANSP")
        .map(property_memory)
        .chain(
            before
                .components
                .iter()
                .filter(|c| c.name == "VALARM")
                .map(size),
        )
        .fold(0, usize::saturating_add);
    charge_bytes(budget, kept)?;
    component.properties.retain(|p| p.name != "TRANSP");
    component
        .properties
        .extend(before.properties_named("TRANSP").cloned());
    component.components.retain(|c| c.name != "VALARM");
    component.components.extend(
        before
            .components
            .iter()
            .filter(|c| c.name == "VALARM")
            .cloned(),
    );
    Ok(())
}

/// A `CANCEL` into the attendee's copy (§4.1): without `RECURRENCE-ID`,
/// the copy is deleted; with one, the instance is: its override removed
/// (whatever the form of its `RECURRENCE-ID`) and an `EXDATE` added to
/// the master, unless one names the instance already. The master's
/// `SEQUENCE` goes up to the `CANCEL`'s, so that an older `REQUEST`
/// delivered after it is ignored rather than bring the instance back
/// (RFC 5546 §2.1.5). A copy left without components is deleted. A
/// `CANCEL` without a copy changes nothing; one that is older than the
/// copy (RFC 5546 §2.1.5) is ignored, for the instances whose component
/// (or, without one, the master) it is older than. A `CANCEL` from the
/// owner as organizer is refused, as a `REQUEST` is.
fn cancel_into(
    s: &Scheduler<'_>,
    copy: Option<&Object<'_>>,
    incoming: &Object<'_>,
    budget: &mut EvalBudget,
) -> Result<Outcome, SchedulingError> {
    if incoming
        .classify(s.owner)
        .is_some_and(|i| i.role == Role::Organizer)
    {
        return Err(invalid());
    }
    let Some(copy) = copy else {
        return Ok(keep());
    };
    let delete = Outcome {
        store: Store::Delete,
        schedule_tag_changes: true,
        messages: Vec::new(),
    };
    let master = copy.master();
    // Each component of the copy is compared once, a step for each of its
    // properties and of the message's component; the master's stamps for
    // the instances without an override are read once.
    let master_stamps = match master {
        Some(m) => {
            charge(budget, m.component.properties.len())?;
            Some(Stamps::of(m.component))
        }
        None => None,
    };
    let current = |item: &Item<'_>, budget: &mut EvalBudget| {
        charge(budget, item.component.properties.len())?;
        let stamps = match copy.get(&item.key) {
            Some(before) => {
                charge(budget, before.component.properties.len())?;
                Some(Stamps::of(before.component))
            }
            None => master_stamps,
        };
        Ok::<bool, SchedulingError>(stamps.is_none_or(|b| !Stamps::of(item.component).older(b)))
    };
    if let Some(whole) = incoming.items.iter().find(|i| i.key.is_none()) {
        return Ok(if current(whole, budget)? {
            delete
        } else {
            keep()
        });
    }
    // The instances cancelled, each with its RECURRENCE-ID and SEQUENCE.
    let mut removed = BTreeSet::new();
    let mut cancelled: BTreeMap<InstanceKey, (&Property, i64)> = BTreeMap::new();
    for item in &incoming.items {
        if !current(item, budget)? {
            continue;
        }
        let (Some(key), Some(id)) = (item.key, item.component.property("RECURRENCE-ID")) else {
            continue;
        };
        if let Some(found) = copy.get(&item.key) {
            removed.insert(found.index);
        }
        cancelled.insert(key, (id, sequence(item.component)));
    }
    if cancelled.is_empty() {
        return Ok(keep());
    }
    charge_bytes(budget, size(copy.calendar))?;
    let mut out = copy.calendar.clone();
    if let Some(master) = master {
        let known = excluded_among(master.component, &copy.zones, &cancelled, budget)?;
        let added: Vec<&(&Property, i64)> = cancelled
            .iter()
            .filter(|(k, _)| !known.contains(*k))
            .map(|(_, v)| v)
            .collect();
        let bytes = added
            .iter()
            .map(|(id, _)| property_memory(id))
            .fold(0, usize::saturating_add);
        charge_bytes(budget, bytes)?;
        if let Some(component) = out.components.get_mut(master.index) {
            charge(budget, component.properties.len().saturating_mul(2))?;
            for (id, _) in added {
                let mut exdate = Property::clone(id);
                exdate.name = String::from("EXDATE");
                exdate
                    .parameters
                    .retain(|p| p.name == "TZID" || p.name == "VALUE");
                component.properties.push(exdate);
            }
            let raised = cancelled.values().map(|v| v.1).max();
            if let Some(raised) = raised.filter(|&r| r > sequence(component)) {
                set_property(component, "SEQUENCE", alloc::format!("{raised}"));
            }
        }
    }
    let mut index = 0;
    out.components.retain(|_| {
        index += 1;
        !removed.contains(&(index - 1))
    });
    if out.components.iter().all(|c| c.name == "VTIMEZONE") {
        return Ok(delete);
    }
    Ok(Outcome {
        store: Store::Write(out),
        schedule_tag_changes: true,
        messages: Vec::new(),
    })
}

/// The keys among `wanted` that an `EXDATE` value of `master` (in
/// `zones`) names, its values read once, charged their bytes.
fn excluded_among<T>(
    master: &Component,
    zones: &Zones,
    wanted: &BTreeMap<InstanceKey, T>,
    budget: &mut EvalBudget,
) -> Result<BTreeSet<InstanceKey>, SchedulingError> {
    let bytes = master
        .properties_named("EXDATE")
        .map(property_size)
        .fold(0, usize::saturating_add);
    charge(budget, master.properties.len().saturating_add(bytes))?;
    charge_bytes(
        budget,
        wanted
            .len()
            .saturating_mul(size_of::<InstanceKey>() + ENTRY),
    )?;
    let mut found = BTreeSet::new();
    let mut reader = zones.reader(budget);
    for property in master.properties_named("EXDATE") {
        for (_, value) in values(property) {
            let Some(value) = value else { continue };
            let key = reader.key(&start(value))?;
            if wanted.contains_key(&key) {
                found.insert(key);
            }
        }
    }
    reader.done(budget)?;
    Ok(found)
}

/// A `REPLY` into the organizer's copy (§4.2): the `PARTSTAT` of the
/// attendee in each component that the reply names (the override of the
/// instance, whatever the form of its `RECURRENCE-ID`, or one made from
/// the master, in the master's form, when the attendee replies for an
/// instance that has none), and its `SCHEDULE-STATUS`, the codes of the
/// reply's `REQUEST-STATUS`es or 2.0. The other attendees of the changed
/// components get a `REQUEST` with the new status (§4.2), without a
/// change of their `SCHEDULE-STATUS` or of the schedule tag (§3.2.10),
/// and then hold the current revision (their [`SENT_SEQUENCE`] goes).
/// The override made takes the master's form, as every override of the
/// copy does ([`Object::index`]), so that it never names, for an
/// expansion, the instance of another.
///
/// A reply without a copy changes nothing; nor does a component of it:
///
/// - for an attendee that the copy's component does not list, or lists
///   with a `SCHEDULE-AGENT` other than `SERVER`, whose replies the
///   organizer's client handles (§7.1);
/// - with a `SEQUENCE` lower than the revision that the attendee holds of
///   the copy's component (or, for an instance without one, of the
///   master): a reply to an earlier revision (RFC 5546 §2.1.5). That is
///   the component's `SEQUENCE`, or the lower one that its
///   [`SENT_SEQUENCE`] notes when the server raised it without sending
///   the attendee anything, so that their replies to what they hold
///   still apply. Replies with the same `SEQUENCE` apply in the order
///   delivered, as the copy keeps no `DTSTAMP` of replies;
/// - for an instance without an override that is not one of the
///   master's ([`instances_of`]): it would add one.
fn reply_into(
    s: &Scheduler<'_>,
    copy: Option<&Object<'_>>,
    incoming: &Object<'_>,
    resolver: &mut dyn Resolver,
    budget: &mut EvalBudget,
) -> Result<Outcome, SchedulingError> {
    let Some(copy) = copy else {
        return Ok(keep());
    };
    if copy.classify(s.owner).map(|i| i.role) != Some(Role::Organizer) {
        return Err(invalid());
    }
    // One attendee replies, the same in every component.
    let mut replier: Option<String> = None;
    for item in &incoming.items {
        let mut attendees = item.component.properties_named("ATTENDEE");
        let (Some(attendee), None) = (attendees.next(), attendees.next()) else {
            return Err(invalid());
        };
        let key = address_key(&attendee.value);
        if *replier.get_or_insert_with(|| key.clone()) != key {
            return Err(invalid());
        }
    }
    let Some(replier) = replier else {
        return Err(invalid());
    };
    let handled = |item: &Item<'_>| {
        item.attendees
            .get(&replier)
            .is_some_and(|(_, agent)| agent.is_server())
    };
    // The instances, without an override, that the master generates; its
    // SEQUENCE read once.
    let master = copy.master().filter(|m| handled(m));
    let master_sequence = match master {
        Some(m) => {
            charge(budget, m.component.properties.len())?;
            revision(m, &replier)
        }
        None => 0,
    };
    charge(budget, incoming.items.len())?;
    let fresh: Vec<InstanceKey> = incoming
        .items
        .iter()
        .filter_map(|i| i.key)
        .filter(|k| copy.get(&Some(*k)).is_none())
        .collect();
    let held = fresh
        .len()
        .saturating_mul(size_of::<InstanceKey>())
        .saturating_add(ALLOCATION);
    charge_bytes(budget, held)?;
    let generated = match master {
        Some(master) if !fresh.is_empty() => {
            instances_of(&copy.zones, master.component, &fresh, budget)?
        }
        _ => BTreeMap::new(),
    };
    drop(fresh);
    release(budget, held);
    charge_bytes(budget, size(copy.calendar))?;
    let mut out = copy.calendar.clone();
    let mut changed: BTreeSet<Key> = BTreeSet::new();
    let mut times: Option<Times<'_>> = None;
    for item in &incoming.items {
        let target = match (copy.get(&item.key), item.key, master) {
            (Some(existing), _, _) => {
                charge(budget, existing.component.properties.len())?;
                let answers = handled(existing)
                    && sequence(item.component) >= revision(existing, &replier)
                    && same_times(existing.component, copy, item.component, incoming, budget)?;
                answers.then_some(existing.index)
            }
            (None, Some(key), Some(master)) if sequence(item.component) >= master_sequence => {
                match generated.get(&key) {
                    Some(_) if !starts_at(item.component, key, copy, incoming, budget)? => None,
                    Some(canonical) => {
                        charge_bytes(budget, size(master.component))?;
                        let times = match &mut times {
                            Some(times) => times,
                            None => times.insert(Times::of(master.component, budget)?),
                        };
                        out.components.push(instance(
                            master.component,
                            times,
                            id_property(canonical),
                        ));
                        Some(out.components.len() - 1)
                    }
                    None => None,
                }
            }
            _ => None,
        };
        let Some(component) = target.and_then(|i| out.components.get_mut(i)) else {
            continue;
        };
        let Some(attendee) = item.component.property("ATTENDEE") else {
            continue;
        };
        let codes: Option<Vec<ItipStatus>> = item
            .component
            .properties_named("REQUEST-STATUS")
            .map(|p| ItipStatus::of_request_status(&p.value))
            .collect();
        let codes = match codes {
            Some(codes) if !codes.is_empty() => codes,
            _ => alloc::vec![ItipStatus::SUCCESS],
        };
        let status = partstat(attendee);
        let mut found = false;
        charge(budget, component.properties.len())?;
        for property in component.properties.iter_mut().filter(|p| {
            p.name == "ATTENDEE"
                && address_key(&p.value) == replier
                && ScheduleAgent::of(p).is_server()
        }) {
            found = true;
            set_parameter(property, "PARTSTAT", status.as_str());
            set_schedule_status(property, &codes);
        }
        if found {
            changed.insert(item.key);
        }
    }
    if changed.is_empty() {
        return Ok(keep());
    }
    let (messages, sent) = forward(s, &out, &changed, &replier, resolver, budget)?;
    // The attendees sent a REQUEST hold the current revision.
    if !sent.is_empty() {
        for component in &mut out.components {
            charge(budget, component.properties.len())?;
            for property in &mut component.properties {
                if property.name == "ATTENDEE"
                    && property.parameter(SENT_SEQUENCE).is_some()
                    && sent.contains(&address_key(&property.value))
                {
                    remove_parameter(property, SENT_SEQUENCE);
                }
            }
        }
    }
    Ok(Outcome {
        store: Store::Write(out),
        schedule_tag_changes: false,
        messages,
    })
}

/// Whether `reply`, a component of a `REPLY` (its values read as
/// [`reply_key`] has it), answers the times of `component` (in the zones
/// of `copy`): its `DTSTART` and `DTEND` name the same instants or days,
/// when both write them and they can be read (with a `TZID` that the
/// zones resolve: an attendee's client may write back a `VTIMEZONE` that
/// cannot be read). A reply to other times answers a revision that the
/// attendee holds and the organizer no longer has (a `REQUEST` that moved
/// the instance and was not delivered), whatever its `SEQUENCE` (an
/// override that the attendee made takes their master's). Each value
/// read is charged.
fn same_times(
    component: &Component,
    copy: &Object<'_>,
    reply: &Component,
    incoming: &Object<'_>,
    budget: &mut EvalBudget,
) -> Result<bool, SchedulingError> {
    for name in ["DTSTART", "DTEND"] {
        let (Some(a), Some(b)) = (component.property(name), reply.property(name)) else {
            continue;
        };
        charge(budget, property_size(a))?;
        let mut reader = copy.zones.reader(budget);
        let x = reader.key_of(a)?;
        reader.done(budget)?;
        let y = reply_key(b, copy, incoming, budget)?;
        if let (Some(x), Some(y)) = (resolved(x), resolved(y))
            && x != y
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether `reply`, a component of a `REPLY` (its values read as
/// [`reply_key`] has it) for an instance that the copy's master
/// generates, starts at it, as the master's instances do: its
/// `DTSTART`, if it writes one that can be read in a known zone, names
/// the instance `key`. One that starts elsewhere answers an override
/// that the organizer has since removed (in a `REQUEST` that was not
/// delivered). The value read is charged.
fn starts_at(
    reply: &Component,
    key: InstanceKey,
    copy: &Object<'_>,
    incoming: &Object<'_>,
    budget: &mut EvalBudget,
) -> Result<bool, SchedulingError> {
    let Some(start) = reply.property("DTSTART") else {
        return Ok(true);
    };
    let at = reply_key(start, copy, incoming, budget)?;
    Ok(resolved(at).is_none_or(|at| at == key))
}

/// The key of `property`, a value of a component of a `REPLY`: read in
/// the zones of `copy`, the organizer's, when they define its `TZID`
/// (the attendee's client writes back the organizer's zones, in a form
/// that this crate may not read), else in those of `incoming`. Each
/// reading is charged.
fn reply_key(
    property: &Property,
    copy: &Object<'_>,
    incoming: &Object<'_>,
    budget: &mut EvalBudget,
) -> Result<Key, SchedulingError> {
    charge(budget, property_size(property))?;
    let mut reader = copy.zones.reader(budget);
    let key = reader.key_of(property)?;
    reader.done(budget)?;
    if !matches!(key, Some(InstanceKey::Unresolved(_))) {
        return Ok(key);
    }
    charge(budget, property_size(property))?;
    let mut reader = incoming.zones.reader(budget);
    let key = reader.key_of(property)?;
    reader.done(budget)?;
    Ok(key)
}

/// `key` unless it is unresolved (a `TZID` that the zones do not
/// resolve), which compares with no other.
fn resolved(key: Key) -> Key {
    key.filter(|k| !matches!(k, InstanceKey::Unresolved(_)))
}

/// The revision of the component of `item` that the attendee `replier`
/// holds ([`held_sequence`]): a reply with a lower `SEQUENCE` answers an
/// earlier one (RFC 5546 §2.1.5).
fn revision(item: &Item<'_>, replier: &str) -> i64 {
    match item.attendees.get(replier) {
        Some((attendee, _)) => held_sequence(attendee, item.component),
        None => sequence(item.component),
    }
}

/// An override of the instance `id` of `master`, whose `times` they
/// are: a copy without its recurrence, at the instance's times.
fn instance(master: &Component, times: &Times<'_>, id: Property) -> Component {
    let mut out = master.clone();
    out.properties.retain(|p| {
        !matches!(
            p.name.as_str(),
            "RRULE"
                | "RDATE"
                | "EXDATE"
                | "RECURRENCE-ID"
                | "DTSTART"
                | "DTEND"
                | "DURATION"
                | "DUE"
        )
    });
    out.properties.extend(times.of_instance(&id));
    out.properties.push(id);
    for property in out.properties.iter_mut().filter(|p| p.name == "ATTENDEE") {
        remove_parameter(property, SCHEDULE_STATUS);
    }
    out
}

/// The `REQUEST`s that tell the other attendees of the components with
/// the keys `changed` of the organizer's object `calendar` about a reply,
/// and the keys of the attendees they go to.
fn forward(
    s: &Scheduler<'_>,
    calendar: &Component,
    changed: &BTreeSet<Key>,
    replier: &str,
    resolver: &mut dyn Resolver,
    budget: &mut EvalBudget,
) -> Result<(Vec<SchedulingMessage>, BTreeSet<String>), SchedulingError> {
    let object = Object::index(calendar, &s.limits, budget)?;
    let Some((organizer, organizer_key)) = &object.organizer else {
        return Ok((Vec::new(), BTreeSet::new()));
    };
    // Each attendee's components, for those who see a changed one,
    // charged first: a key for each attendee of each component.
    let listed = object
        .items
        .iter()
        .map(|i| i.attendees.len())
        .fold(0, usize::saturating_add);
    charge(budget, listed)?;
    charge_bytes(budget, listed.saturating_mul(size_of::<Key>() + ENTRY))?;
    let mut views: BTreeMap<&str, (Vec<Key>, bool, &str)> = BTreeMap::new();
    for item in &object.items {
        for (key, (property, agent)) in &item.attendees {
            if !agent.is_server()
                || key == replier
                || key == organizer_key
                || s.owner.contains_key(key)
            {
                continue;
            }
            let view =
                views
                    .entry(key.as_str())
                    .or_insert((Vec::new(), false, property.value.as_str()));
            view.0.push(item.key);
            view.1 |= changed.contains(&item.key);
        }
    }
    let mut groups: BTreeMap<Vec<Key>, Vec<String>> = BTreeMap::new();
    let mut sent = BTreeSet::new();
    for (key, (keys, _, address)) in views.into_iter().filter(|v| v.1.1) {
        if resolver.delivery(address, ItipMethod::Request).is_sent() {
            charge_bytes(budget, key.len().saturating_add(ALLOCATION + ENTRY))?;
            sent.insert(String::from(key));
            groups.entry(keys).or_default().push(String::from(address));
        }
    }
    let mut messages = Vec::new();
    let requests = RequestCost::of(s, &object, budget)?;
    for (keys, recipients) in groups {
        charge(budget, recipients.len())?;
        let calendar = requests.request(s, &object, &keys, budget)?;
        messages.push(SchedulingMessage {
            method: ItipMethod::Request,
            originator: organizer.value.clone(),
            recipients,
            calendar,
        });
    }
    Ok((messages, sent))
}
