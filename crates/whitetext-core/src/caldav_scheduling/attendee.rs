//! The attendee's side of implicit scheduling (RFC 6638 §3.2.2): the
//! `REPLY`s that a change or removal of an attendee scheduling object
//! resource sends, the changes an attendee may make (§3.2.2.1), and the
//! merge of `If-Schedule-Tag-Match` (§3.2.10.1).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use super::condition::ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE;
use super::itip::{
    Ignore, charge_message, instance_times, message_calendar, recurrence_id, same_content, utc_text,
};
use super::object::{Addresses, Object, Role, address_key, date_keys, instance_key, value_key};
use super::organizer::Change;
use super::param::{
    ItipMethod, ItipStatus, SCHEDULE_FORCE_SEND, ScheduleForceSend, partstat, remove_parameter,
    set_parameter, set_schedule_status, strip_schedule_parameters,
};
use super::scheduler::{Resolver, Scheduler, SchedulingError, SchedulingMessage};
use crate::caldav::EvalBudget;
use crate::icalendar::{Component, Property};

/// Processes the change of an attendee's object from `old` to `new`
/// (either may be absent); a removal replies only if `schedule_reply`.
pub(super) fn change(
    s: &Scheduler<'_>,
    old: Option<&Object<'_>>,
    new: Option<&Component>,
    schedule_reply: bool,
    resolver: &mut dyn Resolver,
    budget: &mut EvalBudget,
) -> Result<Change, SchedulingError> {
    // The server keeps no SCHEDULE-FORCE-SEND (§7.2).
    let mut stored = new.cloned();
    let mut forced = false;
    let mut ignored = false;
    if let Some(stored) = &mut stored {
        for component in &mut stored.components {
            for property in &mut component.properties {
                let Some(force) = ScheduleForceSend::of(property) else {
                    continue;
                };
                remove_parameter(property, SCHEDULE_FORCE_SEND);
                if property.name == "ORGANIZER" {
                    match force {
                        ScheduleForceSend::Reply => forced = true,
                        ScheduleForceSend::Other(_) => ignored = true,
                        ScheduleForceSend::Request => {}
                    }
                }
            }
        }
    }
    let reply = {
        let new = stored
            .as_ref()
            .map(|c| Object::index(c, &s.limits))
            .transpose()?;
        replies(s, old, new.as_ref(), forced, schedule_reply)?
    };
    let Some((organizer, calendar)) = reply else {
        if ignored && let Some(stored) = &mut stored {
            set_organizer_status(stored, ItipStatus::PARAMETER_IGNORED);
        }
        return Ok((stored, Vec::new()));
    };
    let delivery = resolver.delivery(&organizer, ItipMethod::Reply);
    if let Some(stored) = &mut stored {
        set_organizer_status(stored, delivery.status());
    }
    let mut messages = Vec::new();
    if delivery.is_sent() {
        charge_message(budget, &calendar)?;
        let originator = calendar
            .components
            .iter()
            .find_map(|c| c.property("ATTENDEE"))
            .map_or_else(String::new, |p| p.value.clone());
        messages.push(SchedulingMessage {
            method: ItipMethod::Reply,
            originator,
            recipients: alloc::vec![organizer],
            calendar,
        });
    }
    Ok((stored, messages))
}

/// Sets the `SCHEDULE-STATUS` of every `ORGANIZER` of `calendar`.
fn set_organizer_status(calendar: &mut Component, status: ItipStatus) {
    for component in &mut calendar.components {
        for property in component
            .properties
            .iter_mut()
            .filter(|p| p.name == "ORGANIZER")
        {
            set_schedule_status(property, &[status]);
        }
    }
}

/// The organizer's address and the `REPLY` to send, if any.
fn replies(
    s: &Scheduler<'_>,
    old: Option<&Object<'_>>,
    new: Option<&Object<'_>>,
    forced: bool,
    schedule_reply: bool,
) -> Result<Option<(String, Component)>, SchedulingError> {
    let Some(source) = new.or(old) else {
        return Ok(None);
    };
    let Some(info) = source.classify(s.owner) else {
        return Ok(None);
    };
    let Role::Attendee(address) = info.role else {
        return Ok(None);
    };
    if !info.organizer_agent.is_server() {
        return Ok(None);
    }
    if let (Some(old), Some(new)) = (old, new)
        && old.organizer.as_ref().map(|o| &o.1) != new.organizer.as_ref().map(|o| &o.1)
    {
        return Err(SchedulingError::Precondition(
            ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE,
        ));
    }
    let owner = address_key(&address);
    let mut calendar = message_calendar(source.calendar, ItipMethod::Reply, s.prodid);
    match new {
        Some(new) => {
            for item in &new.items {
                let Some((attendee, _)) = item.attendees.get(&owner) else {
                    continue;
                };
                let now = partstat(attendee);
                let before = match old {
                    None => Some(String::from("NEEDS-ACTION")),
                    Some(old) => old
                        .get(&item.key)
                        .or_else(|| item.key.as_ref().and(old.master()))
                        .and_then(|i| i.attendees.get(&owner))
                        .map(|(p, _)| partstat(p)),
                };
                if forced || before.as_deref() != Some(now.as_str()) {
                    let component = reply(s, item.component, attendee, &now, None);
                    calendar.components.push(component);
                }
            }
            // An EXDATE added declines the instance (§3.2.2.3).
            if let (Some(master), Some(before)) = (new.master(), old.and_then(Object::master))
                && let Some((attendee, _)) = master.attendees.get(&owner)
            {
                let known = date_keys(before.component, "EXDATE");
                for exdate in master.component.properties_named("EXDATE") {
                    for value in exdate.value.split(',') {
                        if known.contains(&value_key(exdate, value)) {
                            continue;
                        }
                        let id = recurrence_id(exdate, value);
                        let component = reply(s, master.component, attendee, "DECLINED", Some(id));
                        calendar.components.push(component);
                    }
                }
            }
        }
        None if schedule_reply => {
            for item in old.iter().flat_map(|o| &o.items) {
                if let Some((attendee, _)) = item.attendees.get(&owner)
                    && partstat(attendee) != "DECLINED"
                {
                    let component = reply(s, item.component, attendee, "DECLINED", None);
                    calendar.components.push(component);
                }
            }
        }
        None => {}
    }
    let replying = calendar.components.iter().any(|c| c.name != "VTIMEZONE");
    Ok(replying.then_some((info.organizer, calendar)))
}

/// A `REPLY` component (RFC 5546 §3.2.3) from `source` for `attendee` at
/// `status`, for the instance `id` of a master when given: `UID`,
/// `SEQUENCE`, `DTSTAMP`, `RECURRENCE-ID`, the times, `SUMMARY`,
/// `ORGANIZER`, the attendee (without `CUTYPE`, `ROLE`, `RSVP` and the
/// scheduling parameters) and `REQUEST-STATUS:2.0;Success`, as in RFC 6638
/// Appendix B.4.
pub(super) fn reply(
    s: &Scheduler<'_>,
    source: &Component,
    attendee: &Property,
    status: &str,
    id: Option<Property>,
) -> Component {
    let mut out = Component::new(&source.name);
    out.properties.extend(source.property("UID").cloned());
    out.properties.extend(source.property("SEQUENCE").cloned());
    out.properties
        .push(Property::new("DTSTAMP", utc_text(s.now)));
    match id {
        Some(id) => {
            let times = instance_times(source, &id);
            out.properties.push(id);
            out.properties.extend(times);
        }
        None => {
            for name in ["RECURRENCE-ID", "DTSTART", "DTEND", "DURATION", "DUE"] {
                out.properties
                    .extend(source.properties_named(name).cloned());
            }
        }
    }
    out.properties.extend(source.property("SUMMARY").cloned());
    if let Some(mut organizer) = source.property("ORGANIZER").cloned() {
        strip_schedule_parameters(&mut organizer);
        out.properties.push(organizer);
    }
    let mut attendee = attendee.clone();
    strip_schedule_parameters(&mut attendee);
    for name in ["CUTYPE", "ROLE", "RSVP"] {
        remove_parameter(&mut attendee, name);
    }
    set_parameter(&mut attendee, "PARTSTAT", status);
    out.properties.push(attendee);
    out.properties.push(Property::new(
        "REQUEST-STATUS",
        ItipStatus::SUCCESS.request_status(),
    ));
    out
}

/// Checks the change of an attendee's object from `old` to `new` against
/// the changes that RFC 6638 §3.2.2.1 allows the attendee `owner`: its own
/// `PARTSTAT`; `TRANSP`, `PERCENT-COMPLETE`, `COMPLETED`, `VALARM`s,
/// `CREATED`, `DTSTAMP`, `LAST-MODIFIED` and the scheduling parameters;
/// `EXDATE` values added and overrides removed; new overrides that differ
/// from the master only so (and in their times). `X-` properties may
/// change too, as clients keep their own state in them, and so may
/// `SEQUENCE`, which the organizer's next message sets again. Fails with
/// `CALDAV:allowed-attendee-scheduling-object-change` (§3.2.4.4), which
/// a server MAY report; [`Scheduler::put`] does not call it.
pub fn attendee_change_allowed(
    old: &Component,
    new: &Component,
    owner: &Addresses,
    budget: &mut EvalBudget,
) -> Result<(), SchedulingError> {
    let refuse = Err(SchedulingError::Precondition(
        ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE,
    ));
    let before = by_key(old);
    let after = by_key(new);
    // The master cannot go.
    if before.contains_key(&None) && !after.contains_key(&None) {
        return refuse;
    }
    for (key, component) in &after {
        let (base, fresh) = match (before.get(key), before.get(&None)) {
            (Some(base), _) => (*base, false),
            (None, Some(master)) if key.is_some() => (*master, true),
            _ => return refuse,
        };
        if !date_keys(base, "EXDATE").is_subset(&date_keys(component, "EXDATE")) && !fresh {
            return refuse;
        }
        let ignore = Ignore {
            exdate: true,
            partstat: false,
        };
        let a = allowed_view(base, owner, fresh);
        let b = allowed_view(component, owner, fresh);
        if !same_content(&a, &b, ignore, budget)? {
            return refuse;
        }
    }
    Ok(())
}

/// The components other than `VTIMEZONE` of `calendar` by recurrence key.
fn by_key(calendar: &Component) -> BTreeMap<Option<String>, &Component> {
    calendar
        .components
        .iter()
        .filter(|c| c.name != "VTIMEZONE")
        .map(|c| (c.property("RECURRENCE-ID").map(instance_key), c))
        .collect()
}

/// `component` without what an attendee may change; without its times
/// and recurrence too when it is compared as a new override with its
/// master.
fn allowed_view(component: &Component, owner: &Addresses, times: bool) -> Component {
    const FREE: [&str; 3] = ["TRANSP", "PERCENT-COMPLETE", "COMPLETED"];
    const TIMES: [&str; 7] = [
        "DTSTART",
        "DTEND",
        "DURATION",
        "DUE",
        "RRULE",
        "RDATE",
        "RECURRENCE-ID",
    ];
    let mut out = Component::new(&component.name);
    for property in &component.properties {
        let name = property.name.as_str();
        if FREE.contains(&name) || name.starts_with("X-") || (times && TIMES.contains(&name)) {
            continue;
        }
        let mut property = property.clone();
        if name == "ATTENDEE" && owner.contains(&property.value) {
            remove_parameter(&mut property, "PARTSTAT");
        }
        out.properties.push(property);
    }
    out.components.extend(
        component
            .components
            .iter()
            .filter(|c| c.name != "VALARM")
            .cloned(),
    );
    out
}

/// Merges into `new`, the body of a `PUT` whose `If-Schedule-Tag-Match`
/// matched, the `ATTENDEE`s that the server changed in `stored` since
/// (RFC 6638 §3.2.10.1): each `ATTENDEE` of `new` other than the owner's
/// (`owner`) takes the value of the same attendee in the component with
/// the same `RECURRENCE-ID` of `stored`, if it has one. The participation
/// status that other attendees sent thus survives a client's stale copy.
pub fn merge_attendee_changes(stored: &Component, new: &Component, owner: &Addresses) -> Component {
    let before: BTreeMap<Option<String>, BTreeMap<String, &Property>> = by_key(stored)
        .into_iter()
        .map(|(key, component)| {
            let attendees = component
                .properties_named("ATTENDEE")
                .map(|p| (address_key(&p.value), p))
                .collect();
            (key, attendees)
        })
        .collect();
    let mut out = new.clone();
    for component in out.components.iter_mut().filter(|c| c.name != "VTIMEZONE") {
        let key = component.property("RECURRENCE-ID").map(instance_key);
        let Some(attendees) = before.get(&key) else {
            continue;
        };
        for property in component
            .properties
            .iter_mut()
            .filter(|p| p.name == "ATTENDEE")
        {
            let address = address_key(&property.value);
            if owner.contains_key(&address) {
                continue;
            }
            if let Some(stored) = attendees.get(&address) {
                *property = Property::clone(stored);
            }
        }
    }
    out
}
