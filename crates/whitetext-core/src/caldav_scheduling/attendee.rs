//! The attendee's side of implicit scheduling (RFC 6638 §3.2.2): the
//! `REPLY`s that a change or removal of an attendee scheduling object
//! resource sends, the changes an attendee may make (§3.2.2.1), and the
//! merge of `If-Schedule-Tag-Match` (§3.2.10.1).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::condition::ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE;
use super::instance::{Candidate, id_property, instances_of, key_of, values_not_in};
use super::itip::{
    COMPONENT_OVERHEAD, Ignore, PROPERTY_OVERHEAD, charge, charge_bytes, charged_date_keys,
    instance_times, message_calendar, message_calendar_size, property_memory, same_content,
    set_property, size, utc_text,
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
    if let Some(new) = new {
        charge_bytes(budget, size(new))?;
    }
    let mut stored = new.cloned();
    let mut forced = false;
    let mut ignored = false;
    if let (Some(stored), Some(old)) = (&mut stored, old) {
        keep_stamps(stored, old, budget)?;
    }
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
        replies(s, old, new.as_ref(), forced, schedule_reply, budget)?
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

/// Keeps in `calendar`, an attendee's change of `old`, the `SEQUENCE`
/// and `DTSTAMP` of `old`: of the component with the same
/// `RECURRENCE-ID`, or of the master for a new override. The organizer's
/// messages set them (RFC 5546 §2.1.4, §2.1.5), and an incoming message
/// is ordered against them ([`older`](super::itip::older)): those that
/// the attendee's client writes (a later `DTSTAMP` from a fast clock, a
/// raised `SEQUENCE`) would have the organizer's next updates ignored.
/// The change is not refused for them (§3.2.2.1 lets attendees change
/// `DTSTAMP`); the server stores its own, as it may (§3.2.10).
fn keep_stamps(
    calendar: &mut Component,
    old: &Object<'_>,
    budget: &mut EvalBudget,
) -> Result<(), SchedulingError> {
    charge(budget, calendar.components.len())?;
    for component in &mut calendar.components {
        if component.name == "VTIMEZONE" {
            continue;
        }
        let key = component.property("RECURRENCE-ID").map(instance_key);
        let base = match old.get(&key) {
            Some(base) => base,
            None if key.is_some() => match old.master() {
                Some(master) => master,
                None => continue,
            },
            None => continue,
        };
        charge(budget, component.properties.len())?;
        for name in ["SEQUENCE", "DTSTAMP"] {
            match base.component.property(name) {
                Some(kept) => set_property(component, name, kept.value.clone()),
                None if name == "SEQUENCE" => component.properties.retain(|p| p.name != name),
                None => {}
            }
        }
    }
    Ok(())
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

/// The organizer's address and the `REPLY` to send, if any. Each
/// component is charged before it is made.
fn replies(
    s: &Scheduler<'_>,
    old: Option<&Object<'_>>,
    new: Option<&Object<'_>>,
    forced: bool,
    schedule_reply: bool,
    budget: &mut EvalBudget,
) -> Result<Option<(String, Component)>, SchedulingError> {
    let Some(source) = new.or(old) else {
        return Ok(None);
    };
    // An attendee does not change the ORGANIZER (§3.2.2.1), whatever its
    // SCHEDULE-AGENT.
    if let (Some(old), Some(new)) = (old, new)
        && old.organizer.as_ref().map(|o| &o.1) != new.organizer.as_ref().map(|o| &o.1)
    {
        return Err(refused());
    }
    let Some(info) = source.classify(s.owner) else {
        return Ok(None);
    };
    let Role::Attendee(address) = info.role else {
        return Ok(None);
    };
    if !info.organizer_agent.is_server() {
        return Ok(None);
    }
    let owner = address_key(&address);
    charge_bytes(budget, message_calendar_size(source.calendar, s.prodid))?;
    let mut calendar = message_calendar(source.calendar, ItipMethod::Reply, s.prodid);
    match new {
        Some(new) => {
            check_new_overrides(old, new, budget)?;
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
                    charge_bytes(budget, reply_size(item.component, attendee, None))?;
                    let component = reply(s, item.component, attendee, &now, None);
                    calendar.components.push(component);
                }
            }
            if let Some(old) = old {
                declines(s, old, new, &owner, &mut calendar, budget)?;
            }
        }
        None if schedule_reply => {
            for item in old.iter().flat_map(|o| &o.items) {
                if let Some((attendee, _)) = item.attendees.get(&owner)
                    && partstat(attendee) != "DECLINED"
                {
                    charge_bytes(budget, reply_size(item.component, attendee, None))?;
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

fn refused() -> SchedulingError {
    SchedulingError::Precondition(ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE)
}

/// Refuses a new override of `new` whose `RECURRENCE-ID` is not an
/// instance of the master of `old` (of `new` when there is no `old`):
/// it would add, rather than override, an instance (§3.2.2.1 item 11),
/// and its `REPLY` would make the organizer's copy grow one. Instances
/// match as [`instances_of`] has it: a `RECURRENCE-ID` in UTC overrides
/// the instance of a `DTSTART` with a `TZID` at the same instant. One
/// that names the instance of another override of `new`, written in
/// another form, is refused too: the instance would have two.
fn check_new_overrides(
    old: Option<&Object<'_>>,
    new: &Object<'_>,
    budget: &mut EvalBudget,
) -> Result<(), SchedulingError> {
    let base = old.unwrap_or(new);
    let Some(master) = base.master() else {
        return Ok(());
    };
    let fresh: Vec<Candidate<'_>> = new
        .items
        .iter()
        .filter(|i| i.key.is_some() && old.is_none_or(|o| o.get(&i.key).is_none()))
        .filter_map(|i| i.component.property("RECURRENCE-ID"))
        .map(|p| (p, p.value.as_str()))
        .collect();
    let found = instances_of(base.calendar, master.component, &fresh, budget)?;
    for (property, value) in &fresh {
        let key = value_key(property, value);
        match found.get(&key) {
            Some(id) if key_of(id) == key || new.get(&Some(key_of(id))).is_none() => {}
            _ => return Err(refused()),
        }
    }
    Ok(())
}

/// Declines, in `calendar`, each instance that an `EXDATE` value added
/// to the master excludes (§3.2.2.3): as the override of `old` that the
/// change removes, if any (with the value's key as written, or the
/// instance's as the master generates it), or from the master, with
/// the instance's `RECURRENCE-ID` as the master generates it. A value
/// that is neither such an override nor an instance of the master of
/// `old` declines nothing; more than
/// [`Limits::max_instances_per_change`] distinct values are refused.
///
/// [`Limits::max_instances_per_change`]: super::Limits::max_instances_per_change
fn declines(
    s: &Scheduler<'_>,
    old: &Object<'_>,
    new: &Object<'_>,
    owner: &str,
    calendar: &mut Component,
    budget: &mut EvalBudget,
) -> Result<(), SchedulingError> {
    let (Some(master), Some(before)) = (new.master(), old.master()) else {
        return Ok(());
    };
    let Some((attendee, _)) = master.attendees.get(owner) else {
        return Ok(());
    };
    let known = charged_date_keys(budget, before.component, "EXDATE")?;
    let added = values_not_in(master.component, "EXDATE", &known, budget)?;
    if added.len() > s.limits.max_instances_per_change {
        return Err(refused());
    }
    let generated: Vec<Candidate<'_>> = added
        .iter()
        .filter(|(p, v)| old.get(&Some(value_key(p, v))).is_none())
        .copied()
        .collect();
    let instances = instances_of(old.calendar, before.component, &generated, budget)?;
    // Each instance once, whatever the forms that name it.
    let mut seen = BTreeSet::new();
    for (exdate, value) in added {
        let key = value_key(exdate, value);
        let canonical = instances.get(&key);
        let instance = canonical.map_or_else(|| key.clone(), key_of);
        if !seen.insert(instance.clone()) {
            continue;
        }
        let overridden = old
            .get(&Some(key))
            .or_else(|| canonical.and_then(|_| old.get(&Some(instance))));
        if let Some(overridden) = overridden {
            if let Some((attendee, _)) = overridden.attendees.get(owner) {
                let source = overridden.component;
                charge_bytes(budget, reply_size(source, attendee, None))?;
                let component = reply(s, source, attendee, "DECLINED", None);
                calendar.components.push(component);
            }
        } else if let Some(canonical) = canonical {
            let id = id_property(canonical);
            charge_bytes(budget, reply_size(master.component, attendee, Some(&id)))?;
            let component = reply(s, master.component, attendee, "DECLINED", Some(id));
            calendar.components.push(component);
        }
    }
    Ok(())
}

/// About the bytes of the component that [`reply`] makes.
fn reply_size(source: &Component, attendee: &Property, id: Option<&Property>) -> usize {
    const OWN: [&str; 9] = [
        "UID",
        "SEQUENCE",
        "RECURRENCE-ID",
        "DTSTART",
        "DTEND",
        "DURATION",
        "DUE",
        "SUMMARY",
        "ORGANIZER",
    ];
    let own = OWN
        .iter()
        .flat_map(|name| source.properties_named(name))
        .map(property_memory)
        .fold(0, usize::saturating_add);
    // An instance's RECURRENCE-ID, DTSTART and DTEND are about the size
    // of its id; DTSTAMP, REQUEST-STATUS and the component take the rest.
    let id = id.map_or(0, |id| property_memory(id).saturating_mul(3));
    let rest = PROPERTY_OVERHEAD
        .saturating_add(48)
        .saturating_mul(2)
        .saturating_add(COMPONENT_OVERHEAD);
    own.saturating_add(property_memory(attendee))
        .saturating_add(id)
        .saturating_add(rest)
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
/// `SEQUENCE`, which [`Scheduler::put`] does not store (it keeps the
/// stored copy's, as it does `DTSTAMP`). Fails with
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
/// matched, the `ATTENDEE` parameters that the server changed in `stored`
/// since (RFC 6638 §3.2.10.1): each `ATTENDEE` of `new` other than the
/// owner's (`owner`) takes the `PARTSTAT` and `SCHEDULE-STATUS` (or their
/// absence) of the same attendee in the component with the same
/// `RECURRENCE-ID` of `stored`, if it has one; its other parameters and
/// its value stay as the client wrote them. The participation status
/// that other attendees sent thus survives a client's stale copy.
///
/// Only the attendees of components that both hold are merged: an
/// override that the server made in `stored` from a `REPLY` for an
/// instance without one, which the client has not fetched, is not added
/// back, so that the `PUT` removes it with the replies it held (the
/// master's then apply to the instance).
pub fn merge_attendee_changes(stored: &Component, new: &Component, owner: &Addresses) -> Component {
    const MERGED: [&str; 2] = ["PARTSTAT", super::param::SCHEDULE_STATUS];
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
            let Some(stored) = attendees.get(&address) else {
                continue;
            };
            for name in MERGED {
                remove_parameter(property, name);
                if let Some(parameter) = stored.parameter(name) {
                    property.parameters.push(parameter.clone());
                }
            }
        }
    }
    out
}
