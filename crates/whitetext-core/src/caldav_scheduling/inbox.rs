//! The processing of the scheduling messages that reach a calendar
//! user's Inbox (RFC 6638 §4): a `REQUEST` or `CANCEL` into the
//! attendee's copy, a `REPLY` into the organizer's.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::condition::VALID_SCHEDULING_MESSAGE;
use super::instance::{Candidate, id_property, instances_of, key_of};
use super::itip::{
    Ignore, charge, charge_bytes, charged_date_keys, date_change, instance_times, older,
    property_memory, same_content, sequence, size,
};
use super::object::{Object, Role, address_key, instance_key, value_key};
use super::organizer::RequestCost;
use super::param::{
    ItipMethod, ItipStatus, SCHEDULE_STATUS, ScheduleAgent, partstat, remove_parameter,
    set_parameter, set_schedule_status,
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
    let incoming = Object::index(message, &s.limits)?;
    let Some((_, organizer)) = &incoming.organizer else {
        return Err(invalid());
    };
    let copy = copy.map(|c| Object::index(c, &s.limits)).transpose()?;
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
            if older(item.component, before.component) {
                return Ok(keep());
            }
            let Some(component) = out.components.get_mut(item.index) else {
                continue;
            };
            keep_attendee_state(component, before.component, owner.as_deref(), budget)?;
        }
    }
    let consequential = match copy {
        None => true,
        Some(copy) => {
            let after = Object::index(&out, &s.limits)?;
            let mut differ = copy.items.len() != after.items.len();
            for item in &after.items {
                if differ {
                    break;
                }
                differ = match copy.get(&item.key) {
                    Some(before) => !same_content(
                        before.component,
                        item.component,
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
/// attendee whose key is `owner`.
fn keep_attendee_state(
    component: &mut Component,
    before: &Component,
    owner: Option<&str>,
    budget: &mut EvalBudget,
) -> Result<(), SchedulingError> {
    let moved = date_change(before, component, budget)?.rescheduled;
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
/// and an `EXDATE` added to the master. A copy left without components
/// is deleted. A `CANCEL` without a copy changes nothing; one that is
/// older than the copy (RFC 5546 §2.1.5) is ignored, for the instances
/// whose component (or, without one, the master) it is older than. A
/// `CANCEL` from the owner as organizer is refused, as a `REQUEST` is.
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
    let current = |item: &super::object::Item<'_>| {
        copy.get(&item.key)
            .or(master)
            .is_none_or(|before| !older(item.component, before.component))
    };
    if let Some(whole) = incoming.items.iter().find(|i| i.key.is_none()) {
        return Ok(if current(whole) { delete } else { keep() });
    }
    let mut removed = BTreeSet::new();
    let mut exdates = Vec::new();
    for item in incoming.items.iter().filter(|i| current(i)) {
        let Some(id) = item.component.property("RECURRENCE-ID") else {
            continue;
        };
        if let Some(found) = copy.get(&item.key) {
            removed.insert(found.index);
        }
        let mut exdate = id.clone();
        exdate.name = String::from("EXDATE");
        exdate
            .parameters
            .retain(|p| p.name == "TZID" || p.name == "VALUE");
        exdates.push(exdate);
    }
    if exdates.is_empty() {
        return Ok(keep());
    }
    charge_bytes(budget, size(copy.calendar))?;
    let mut out = copy.calendar.clone();
    if let Some(master) = master.and_then(|m| out.components.get_mut(m.index)) {
        let known = charged_date_keys(budget, master, "EXDATE")?;
        for exdate in exdates {
            if !known.contains(&instance_key(&exdate)) {
                master.properties.push(exdate);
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

/// A `REPLY` into the organizer's copy (§4.2): the `PARTSTAT` of the
/// attendee in each component that the reply names (an override made
/// from the master when the attendee replies for an instance that has
/// none), and its `SCHEDULE-STATUS`, the codes of the reply's
/// `REQUEST-STATUS`es or 2.0. The other attendees of the changed
/// components get a `REQUEST` with the new status (§4.2), without a
/// change of their `SCHEDULE-STATUS` or of the schedule tag (§3.2.10).
///
/// A reply without a copy changes nothing; nor does a component of it:
///
/// - for an attendee that the copy's component does not list, or lists
///   with a `SCHEDULE-AGENT` other than `SERVER`, whose replies the
///   organizer's client handles (§7.1);
/// - with a `SEQUENCE` lower than that of the copy's component (or, for
///   an instance without one, the master): a reply to an earlier
///   revision (RFC 5546 §2.1.5). Replies with the same `SEQUENCE` apply
///   in the order delivered, as the copy keeps no `DTSTAMP` of replies;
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
    let handled = |item: &super::object::Item<'_>| {
        item.attendees
            .get(&replier)
            .is_some_and(|(_, agent)| agent.is_server())
    };
    // The instances, without an override, that the master generates.
    let master = copy.master().filter(|m| handled(m));
    let fresh: Vec<Candidate<'_>> = incoming
        .items
        .iter()
        .filter(|i| i.key.is_some() && copy.get(&i.key).is_none())
        .filter_map(|i| i.component.property("RECURRENCE-ID"))
        .map(|p| (p, p.value.as_str()))
        .collect();
    let generated = match master {
        Some(master) if !fresh.is_empty() => {
            instances_of(copy.calendar, master.component, &fresh, budget)?
        }
        _ => BTreeMap::new(),
    };
    charge_bytes(budget, size(copy.calendar))?;
    let mut out = copy.calendar.clone();
    let mut changed: BTreeSet<Option<String>> = BTreeSet::new();
    // The overrides made, by key: a reply may name an instance twice, in
    // two forms.
    let mut made: BTreeMap<String, usize> = BTreeMap::new();
    for item in &incoming.items {
        // The instance as the master generates it, if it has no override
        // with the key as written.
        let canonical = match copy.get(&item.key) {
            Some(_) => None,
            None => item
                .component
                .property("RECURRENCE-ID")
                .and_then(|id| generated.get(&value_key(id, &id.value))),
        };
        let existing = match canonical {
            None => copy.get(&item.key),
            Some(canonical) => copy.get(&Some(key_of(canonical))),
        };
        let target = match (existing, canonical, master) {
            (Some(existing), _, _) => (handled(existing)
                && !older_reply(item.component, existing.component))
            .then_some(existing.index),
            (None, Some(canonical), Some(master))
                if !older_reply(item.component, master.component) =>
            {
                match made.get(&key_of(canonical)) {
                    Some(&at) => Some(at),
                    None => {
                        charge_bytes(budget, size(master.component))?;
                        out.components
                            .push(instance(master.component, id_property(canonical)));
                        made.insert(key_of(canonical), out.components.len() - 1);
                        Some(out.components.len() - 1)
                    }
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
            let key = match canonical {
                Some(canonical) => Some(key_of(canonical)),
                None => item.key.clone(),
            };
            changed.insert(key);
        }
    }
    if changed.is_empty() {
        return Ok(keep());
    }
    let messages = forward(s, &out, &changed, &replier, resolver, budget)?;
    Ok(Outcome {
        store: Store::Write(out),
        schedule_tag_changes: false,
        messages,
    })
}

/// Whether a reply's component answers an earlier revision than
/// `current`: a lower `SEQUENCE` (RFC 5546 §2.1.5).
fn older_reply(reply: &Component, current: &Component) -> bool {
    sequence(reply) < sequence(current)
}

/// An override of the instance `id` of `master`: a copy without its
/// recurrence, at the instance's times.
fn instance(master: &Component, id: Property) -> Component {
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
    out.properties.extend(instance_times(master, &id));
    out.properties.push(id);
    for property in out.properties.iter_mut().filter(|p| p.name == "ATTENDEE") {
        remove_parameter(property, SCHEDULE_STATUS);
    }
    out
}

/// The `REQUEST`s that tell the other attendees of the components with
/// the keys `changed` of the organizer's object `calendar` about a reply.
fn forward(
    s: &Scheduler<'_>,
    calendar: &Component,
    changed: &BTreeSet<Option<String>>,
    replier: &str,
    resolver: &mut dyn Resolver,
    budget: &mut EvalBudget,
) -> Result<Vec<SchedulingMessage>, SchedulingError> {
    let object = Object::index(calendar, &s.limits)?;
    let Some((organizer, organizer_key)) = &object.organizer else {
        return Ok(Vec::new());
    };
    // Each attendee's components, for those who see a changed one.
    let mut views: BTreeMap<&str, (Vec<Option<String>>, bool, &str)> = BTreeMap::new();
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
            view.0.push(item.key.clone());
            view.1 |= changed.contains(&item.key);
        }
    }
    let mut groups: BTreeMap<Vec<Option<String>>, Vec<String>> = BTreeMap::new();
    for (keys, _, address) in views.into_values().filter(|v| v.1) {
        if resolver.delivery(address, ItipMethod::Request).is_sent() {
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
    Ok(messages)
}
