//! The processing of the scheduling messages that reach a calendar
//! user's Inbox (RFC 6638 §4): a `REQUEST` or `CANCEL` into the
//! attendee's copy, a `REPLY` into the organizer's.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::condition::VALID_SCHEDULING_MESSAGE;
use super::itip::{
    Ignore, charge, charge_message, instance_times, rescheduled, same_content, sequence,
};
use super::object::{Object, Role, address_key, instance_key};
use super::organizer::request;
use super::param::{
    ItipMethod, ItipStatus, SCHEDULE_STATUS, partstat, remove_parameter, set_parameter,
    set_schedule_status,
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
        ItipMethod::Cancel => cancel_into(copy.as_ref(), &incoming),
        ItipMethod::Reply => reply_into(s, copy.as_ref(), &incoming, resolver, budget),
        _ => Err(invalid()),
    }
}

/// A `REQUEST` into the attendee's copy (§4.1): the message's components
/// replace the copy's; the copy keeps, per component, its `VALARM`s, its
/// `TRANSP`, and the owner's `PARTSTAT` when the message has
/// `NEEDS-ACTION` without a reschedule. A message older than the copy (a
/// lower `SEQUENCE` for a component) is ignored. The schedule tag changes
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
    let mut out = incoming.calendar.clone();
    out.properties.retain(|p| p.name != "METHOD");
    if let Some(copy) = copy {
        for item in &incoming.items {
            let Some(before) = copy.get(&item.key) else {
                continue;
            };
            if sequence(item.component) < sequence(before.component) {
                return Ok(keep());
            }
            let Some(component) = out.components.get_mut(item.index) else {
                continue;
            };
            keep_attendee_state(component, before.component, owner.as_deref());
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
    charge_message(budget, &out)?;
    Ok(Outcome {
        store: Store::Write(out),
        schedule_tag_changes: consequential,
        messages: Vec::new(),
    })
}

/// Keeps in `component`, an update of `before`, the state of the
/// attendee whose key is `owner`.
fn keep_attendee_state(component: &mut Component, before: &Component, owner: Option<&str>) {
    let moved = rescheduled(before, component);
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
}

/// A `CANCEL` into the attendee's copy (§4.1): without `RECURRENCE-ID`,
/// the copy is deleted; with one, the instance is: its override removed
/// and an `EXDATE` added to the master. A copy left without components
/// is deleted. A `CANCEL` without a copy changes nothing.
fn cancel_into(
    copy: Option<&Object<'_>>,
    incoming: &Object<'_>,
) -> Result<Outcome, SchedulingError> {
    let Some(copy) = copy else {
        return Ok(keep());
    };
    let delete = Outcome {
        store: Store::Delete,
        schedule_tag_changes: true,
        messages: Vec::new(),
    };
    if incoming.items.iter().any(|i| i.key.is_none()) {
        return Ok(delete);
    }
    let mut removed = BTreeSet::new();
    let mut exdates = Vec::new();
    for item in &incoming.items {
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
    let mut out = copy.calendar.clone();
    if let Some(master) = copy.master().and_then(|m| out.components.get_mut(m.index)) {
        let known = super::object::date_keys(master, "EXDATE");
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
/// `REQUEST-STATUS`es or 2.0. A reply without a copy, or from an attendee
/// that a component does not list, changes nothing there. The other
/// attendees of the changed components get a `REQUEST` with the new
/// status (§4.2), without a change of their `SCHEDULE-STATUS` or of the
/// schedule tag (§3.2.10).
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
    let mut out = copy.calendar.clone();
    let mut changed: BTreeSet<Option<String>> = BTreeSet::new();
    for item in &incoming.items {
        let target = match copy.get(&item.key) {
            Some(found) => Some(found.index),
            None => match (copy.master(), item.component.property("RECURRENCE-ID")) {
                (Some(master), Some(id)) if master.attendees.contains_key(&replier) => {
                    charge(budget, master.component.properties.len())?;
                    out.components.push(instance(master.component, id));
                    Some(out.components.len() - 1)
                }
                _ => None,
            },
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
        for property in component
            .properties
            .iter_mut()
            .filter(|p| p.name == "ATTENDEE" && address_key(&p.value) == replier)
        {
            found = true;
            set_parameter(property, "PARTSTAT", status.as_str());
            set_schedule_status(property, &codes);
        }
        if found {
            changed.insert(item.key.clone());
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

/// An override of the instance `id` of `master`: a copy without its
/// recurrence, at the instance's times.
fn instance(master: &Component, id: &Property) -> Component {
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
    let mut id = id.clone();
    id.parameters
        .retain(|p| p.name == "TZID" || p.name == "VALUE");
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
    for (keys, recipients) in groups {
        let calendar = request(s, &object, &keys);
        charge_message(budget, &calendar)?;
        messages.push(SchedulingMessage {
            method: ItipMethod::Request,
            originator: organizer.value.clone(),
            recipients,
            calendar,
        });
    }
    Ok(messages)
}
