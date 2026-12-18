//! The attendee's side of implicit scheduling (RFC 6638 §3.2.2): the
//! `REPLY`s that a change or removal of an attendee scheduling object
//! resource sends, the changes an attendee may make (§3.2.2.1), and the
//! merge of `If-Schedule-Tag-Match` (§3.2.10.1).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::condition::ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE;
use super::instance::{id_property, instances_of};
use super::itip::{
    ALLOCATION, COMPONENT_OVERHEAD, Canonical, Ignore, PARAMETER_OVERHEAD, PROPERTY_OVERHEAD,
    Times, VALUE_OVERHEAD, charge, charge_bytes, message_calendar, message_calendar_size,
    property_memory, property_size, release, set_property, size, utc_text,
};
use super::key::{
    ENTRY, InstanceKey, Key, KeySet, Zones, by_key, instance_keys, keyed, start, values,
};
use super::object::{Addresses, Item, Object, Role, address_key};
use super::organizer::Change;
use super::param::{
    ItipMethod, ItipStatus, SCHEDULE_FORCE_SEND, ScheduleForceSend, partstat, remove_parameter,
    set_parameter, set_schedule_status, strip_schedule_parameters,
};
use super::retract::{keep_zones, taken_back};
use super::scheduler::{Resolver, Scheduler, SchedulingError, SchedulingMessage};
use crate::caldav::EvalBudget;
use crate::icalendar::{Component, Parameter, Property};

/// The `SEQUENCE` and `DTSTAMP` that a component of an attendee's change
/// keeps of the stored copy, and the `RANGE` of an override's
/// `RECURRENCE-ID` ([`stamps`]).
#[derive(Clone, Copy)]
struct Stamp<'o> {
    sequence: Option<&'o Property>,
    dtstamp: Option<&'o Property>,
    /// The `RANGE` of the override's `RECURRENCE-ID`, the organizer's.
    range: Option<&'o Parameter>,
}

/// Processes the change of an attendee's object from `old` to `new`
/// (either may be absent); a removal replies only if `schedule_reply`.
/// The replies are worked out on `new` as the client sent it, with the
/// stamps that the stored copy keeps; the object stored is a copy.
pub(super) fn change(
    s: &Scheduler<'_>,
    old: Option<&Object<'_>>,
    new: Option<&Object<'_>>,
    schedule_reply: bool,
    resolver: &mut dyn Resolver,
    budget: &mut EvalBudget,
) -> Result<Change, SchedulingError> {
    let stamps = match (new, old) {
        (Some(new), Some(old)) => stamps(new, old, budget)?,
        _ => Vec::new(),
    };
    // The server keeps no SCHEDULE-FORCE-SEND (§7.2).
    let mut forced = false;
    let mut ignored = false;
    if let Some(new) = new {
        for component in &new.calendar.components {
            charge(budget, component.properties.len())?;
            for property in component.properties_named("ORGANIZER") {
                match ScheduleForceSend::of(property) {
                    Some(ScheduleForceSend::Reply) => forced = true,
                    Some(ScheduleForceSend::Other(_)) => ignored = true,
                    _ => {}
                }
            }
        }
    }
    let (reply, restored) = replies(s, old, new, &stamps, forced, schedule_reply, budget)?;
    let mut stored = match new {
        Some(new) => {
            charge_bytes(budget, size(new.calendar))?;
            let mut stored = new.calendar.clone();
            keep_stamps(&mut stored, new, &stamps, budget)?;
            // The overrides removed that the master generates again, as
            // the organizer's copy holds them ([`taken_back`]), with the
            // zones they name.
            if let Some(old) = old {
                keep_zones(&mut stored, old.calendar, &restored, budget)?;
            }
            stored.components.extend(restored);
            for component in &mut stored.components {
                for property in &mut component.properties {
                    remove_parameter(property, SCHEDULE_FORCE_SEND);
                }
            }
            Some(stored)
        }
        None => None,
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

/// The `SEQUENCE` and `DTSTAMP` that each item of `new`, an attendee's
/// change of `old`, keeps: those of the component of `old` for the same
/// instance (whatever form its `RECURRENCE-ID` takes), or of the master
/// for a new override; `None` for an item without either. The
/// organizer's messages set them (RFC 5546 §2.1.4, §2.1.5), and an
/// incoming message is ordered against them
/// ([`older`](super::itip::older)): those that the attendee's client
/// writes (a later `DTSTAMP` from a fast clock, a raised `SEQUENCE`)
/// would have the organizer's next updates ignored. The change is not
/// refused for them (§3.2.2.1 lets attendees change `DTSTAMP`); the
/// server stores its own, as it may (§3.2.10). An override keeps the
/// `RANGE` of the stored one's `RECURRENCE-ID` too, the organizer's,
/// which a client that does not know it may leave out. Each component
/// of `old` is walked once, charged a step for each property.
fn stamps<'o>(
    new: &Object<'_>,
    old: &Object<'o>,
    budget: &mut EvalBudget,
) -> Result<Vec<Option<Stamp<'o>>>, SchedulingError> {
    let of = |item: &Item<'o>, budget: &mut EvalBudget| -> Result<Stamp<'o>, SchedulingError> {
        charge(budget, item.component.properties.len())?;
        let mut stamp = Stamp {
            sequence: None,
            dtstamp: None,
            range: None,
        };
        for property in &item.component.properties {
            match property.name.as_str() {
                "SEQUENCE" => stamp.sequence = stamp.sequence.or(Some(property)),
                "DTSTAMP" => stamp.dtstamp = stamp.dtstamp.or(Some(property)),
                "RECURRENCE-ID" => stamp.range = stamp.range.or(property.parameter("RANGE")),
                _ => {}
            }
        }
        Ok(stamp)
    };
    charge_bytes(
        budget,
        new.items
            .len()
            .saturating_mul(size_of::<Option<Stamp<'_>>>()),
    )?;
    let mut master: Option<Stamp<'o>> = None;
    let mut out = Vec::with_capacity(new.items.len());
    for item in &new.items {
        let stamp = match old.get(&item.key) {
            Some(base) if base.key.is_some() => Some(of(base, budget)?),
            Some(_) | None => match (item.key, old.master()) {
                (Some(_), None) => None,
                (None, None) => None,
                (_, Some(base)) => Some(match master {
                    Some(stamp) => stamp,
                    None => *master.insert(of(base, budget)?),
                }),
            },
        };
        out.push(stamp);
    }
    Ok(out)
}

/// Sets in `calendar`, the copy of `new` to store, the `stamps` that its
/// items keep ([`stamps`]).
fn keep_stamps(
    calendar: &mut Component,
    new: &Object<'_>,
    stamps: &[Option<Stamp<'_>>],
    budget: &mut EvalBudget,
) -> Result<(), SchedulingError> {
    for (item, stamp) in new.items.iter().zip(stamps) {
        let (Some(stamp), Some(component)) = (stamp, calendar.components.get_mut(item.index))
        else {
            continue;
        };
        charge(budget, component.properties.len().saturating_mul(2))?;
        match stamp.sequence {
            Some(kept) => set_property(component, "SEQUENCE", kept.value.clone()),
            None => component.properties.retain(|p| p.name != "SEQUENCE"),
        }
        if let Some(kept) = stamp.dtstamp {
            set_property(component, "DTSTAMP", kept.value.clone());
        }
        // The organizer's RANGE stays, as a client that does not know it
        // may write the RECURRENCE-ID without it.
        if let Some(range) = stamp.range.filter(|_| item.key.is_some()) {
            let bytes = range.values.iter().map(String::len).sum::<usize>();
            charge_bytes(
                budget,
                bytes.saturating_add(PARAMETER_OVERHEAD + VALUE_OVERHEAD),
            )?;
            for id in component
                .properties
                .iter_mut()
                .filter(|p| p.name == "RECURRENCE-ID" && p.parameter("RANGE").is_none())
            {
                id.parameters.push(range.clone());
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

/// The organizer's address and the `REPLY` to send, if any, and the
/// overrides of `old` to store back.
type Replies = (Option<(String, Component)>, Vec<Component>);

/// The organizer's address and the `REPLY` to send, if any, and the
/// overrides of `old` to store back ([`taken_back`]). Each component is
/// charged before it is made; a component of `new` carries the
/// `SEQUENCE` that the stored copy keeps (`stamps`).
fn replies(
    s: &Scheduler<'_>,
    old: Option<&Object<'_>>,
    new: Option<&Object<'_>>,
    stamps: &[Option<Stamp<'_>>],
    forced: bool,
    schedule_reply: bool,
    budget: &mut EvalBudget,
) -> Result<Replies, SchedulingError> {
    let mut restored = Vec::new();
    let Some(source) = new.or(old) else {
        return Ok((None, restored));
    };
    // An attendee does not change the ORGANIZER (§3.2.2.1), whatever its
    // SCHEDULE-AGENT.
    if let (Some(old), Some(new)) = (old, new)
        && old.organizer.as_ref().map(|o| &o.1) != new.organizer.as_ref().map(|o| &o.1)
    {
        return Err(refused());
    }
    let Some(info) = source.classify(s.owner) else {
        return Ok((None, restored));
    };
    let Role::Attendee(address) = info.role else {
        return Ok((None, restored));
    };
    if !info.organizer_agent.is_server() {
        return Ok((None, restored));
    }
    let owner = address_key(&address);
    charge_bytes(budget, message_calendar_size(source.calendar, s.prodid))?;
    let mut calendar = message_calendar(source.calendar, ItipMethod::Reply, s.prodid);
    match new {
        Some(new) => {
            check_new_overrides(old, new, budget)?;
            let before = |item: &Item<'_>| match old {
                None => Some(String::from("NEEDS-ACTION")),
                Some(old) => old
                    .get(&item.key)
                    .or_else(|| item.key.and(old.master()))
                    .and_then(|i| i.attendees.get(&owner))
                    .map(|(p, _)| partstat(p)),
            };
            // The master's status when it changed: the overrides that
            // differ from it reply too, as the organizer's copy may hold
            // the old one for them (one equal to the old master's was
            // not replied).
            let master = new
                .master()
                .and_then(|m| Some((m, m.attendees.get(&owner)?)))
                .map(|(m, (p, _))| (before(m), partstat(p)))
                .and_then(|(was, now)| (was.as_deref() != Some(now.as_str())).then_some(now));
            let mut differing = 0usize;
            for (at, item) in new.items.iter().enumerate() {
                let Some((attendee, _)) = item.attendees.get(&owner) else {
                    continue;
                };
                let now = partstat(attendee);
                let changed = forced || before(item).as_deref() != Some(now.as_str());
                let differs = item.key.is_some() && master.as_ref().is_some_and(|m| *m != now);
                if differs && !changed {
                    differing += 1;
                    if differing > s.limits.max_instances_per_change {
                        return Err(refused());
                    }
                }
                if changed || differs {
                    let sequence = match stamps.get(at).copied().flatten() {
                        Some(stamp) => stamp.sequence,
                        None => item.component.property("SEQUENCE"),
                    };
                    let reply = Reply {
                        source: item.component,
                        sequence,
                        attendee,
                        status: &now,
                    };
                    calendar.components.push(reply.make(s, true, budget)?);
                }
            }
            if let Some(old) = old {
                let master_stamp = new
                    .items
                    .iter()
                    .position(|i| i.key.is_none())
                    .and_then(|at| stamps.get(at).copied().flatten());
                let added = declines(s, old, new, master_stamp, &owner, &mut calendar, budget)?;
                restored = taken_back(s, old, new, &owner, &added, &mut calendar, budget)?;
            }
        }
        None if schedule_reply => {
            for item in old.iter().flat_map(|o| &o.items) {
                if let Some((attendee, _)) = item.attendees.get(&owner)
                    && partstat(attendee) != "DECLINED"
                {
                    let reply = Reply {
                        source: item.component,
                        sequence: item.component.property("SEQUENCE"),
                        attendee,
                        status: "DECLINED",
                    };
                    calendar.components.push(reply.make(s, true, budget)?);
                }
            }
        }
        None => {}
    }
    let replying = calendar.components.iter().any(|c| c.name != "VTIMEZONE");
    Ok((replying.then_some((info.organizer, calendar)), restored))
}

pub(super) fn refused() -> SchedulingError {
    SchedulingError::Precondition(ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE)
}

/// Whether the `RECURRENCE-ID` of `component` has a `RANGE`.
fn ranged(component: &Component) -> bool {
    component
        .property("RECURRENCE-ID")
        .is_some_and(|p| p.parameter("RANGE").is_some())
}

/// Refuses an override of `new` whose `RECURRENCE-ID` has a `RANGE`
/// that the component of `old` for its instance does not have (an
/// attendee does not move the instances after one, §3.2.2.1), and a new
/// override whose `RECURRENCE-ID` is not an
/// instance of the master of `old` (of `new` when there is no `old`):
/// it would add, rather than override, an instance (§3.2.2.1 item 11),
/// and its `REPLY` would make the organizer's copy grow one. Instances
/// match as [`instances_of`] has it: a `RECURRENCE-ID` in UTC overrides
/// the instance of a `DTSTART` with a `TZID`. An override of an
/// instance that `old` overrides, in whatever form, is not new; one that
/// names the instance of another override of `new` was refused when
/// `new` was indexed ([`Object::index`]).
fn check_new_overrides(
    old: Option<&Object<'_>>,
    new: &Object<'_>,
    budget: &mut EvalBudget,
) -> Result<(), SchedulingError> {
    // A RANGE=THISANDFUTURE override would move the instances after it
    // in the attendee's copy alone: only the organizer's are kept.
    for item in new.items.iter().filter(|i| i.key.is_some()) {
        charge(budget, item.component.properties.len())?;
        if ranged(item.component) {
            let before = old.and_then(|o| o.get(&item.key));
            if let Some(before) = before {
                charge(budget, before.component.properties.len())?;
            }
            if !before.is_some_and(|b| ranged(b.component)) {
                return Err(refused());
            }
        }
    }
    let base = old.unwrap_or(new);
    let Some(master) = base.master() else {
        return Ok(());
    };
    charge(budget, new.items.len())?;
    let fresh: Vec<InstanceKey> = new
        .items
        .iter()
        .filter_map(|i| i.key)
        .filter(|k| old.is_none_or(|o| o.get(&Some(*k)).is_none()))
        .collect();
    let held = fresh
        .len()
        .saturating_mul(size_of::<InstanceKey>())
        .saturating_add(ALLOCATION);
    charge_bytes(budget, held)?;
    let found = instances_of(&base.zones, master.component, &fresh, budget)?;
    let all = fresh.iter().all(|k| found.contains_key(k));
    release(budget, held);
    if all { Ok(()) } else { Err(refused()) }
}

/// The distinct values of the `EXDATE`s of `master` (in `zones`) that
/// `known` lacks, by instance, in the order written; refused past
/// `limit` of them, as soon as they are read, before more are. Values
/// that cannot be read name no instance and are left out.
fn added_exdates(
    master: &Component,
    zones: &Zones,
    known: &KeySet<InstanceKey>,
    limit: usize,
    budget: &mut EvalBudget,
) -> Result<Vec<InstanceKey>, SchedulingError> {
    let bytes = master
        .properties_named("EXDATE")
        .map(property_size)
        .fold(0, usize::saturating_add);
    charge(budget, master.properties.len().saturating_add(bytes))?;
    let mut added = Vec::new();
    let mut seen = BTreeSet::new();
    let mut reader = zones.reader(budget);
    for property in master.properties_named("EXDATE") {
        for (_, value) in values(property) {
            let Some(value) = value else { continue };
            let key = reader.key(&start(value))?;
            if known.contains(&key) || !seen.insert(key) {
                continue;
            }
            if seen.len() > limit {
                reader.done(budget)?;
                return Err(refused());
            }
            added.push(key);
        }
    }
    reader.done(budget)?;
    charge_bytes(
        budget,
        added
            .len()
            .saturating_mul(size_of::<InstanceKey>() * 2 + ENTRY),
    )?;
    Ok(added)
}

/// Declines, in `calendar`, each instance that an `EXDATE` value added
/// to the master excludes (§3.2.2.3): as the override of `old` that the
/// change removes, if any (whatever the form of its `RECURRENCE-ID`;
/// refused for one with a `RANGE`, whose instances after it the
/// attendee's copy would lose), or from the master, with the
/// instance's `RECURRENCE-ID` as the master generates it and the
/// `SEQUENCE` that the master keeps (`master_stamp`). A value that is
/// neither such an override nor an instance of the master of `old`
/// declines nothing; more than
/// [`Limits::max_instances_per_change`] distinct values are refused.
/// The component that declines an instance of the master is made once
/// and copied for each, its times added. The keys of the values added
/// are returned.
///
/// [`Limits::max_instances_per_change`]: super::Limits::max_instances_per_change
fn declines(
    s: &Scheduler<'_>,
    old: &Object<'_>,
    new: &Object<'_>,
    master_stamp: Option<Stamp<'_>>,
    owner: &str,
    calendar: &mut Component,
    budget: &mut EvalBudget,
) -> Result<Vec<InstanceKey>, SchedulingError> {
    let (Some(master), Some(before)) = (new.master(), old.master()) else {
        return Ok(Vec::new());
    };
    let Some((attendee, _)) = master.attendees.get(owner) else {
        return Ok(Vec::new());
    };
    let known = instance_keys(before.component, "EXDATE", &old.zones, budget)?;
    let added = added_exdates(
        master.component,
        &new.zones,
        &known,
        s.limits.max_instances_per_change,
        budget,
    );
    known.release(budget);
    let added = added?;
    let generated: Vec<InstanceKey> = added
        .iter()
        .filter(|k| old.get(&Some(**k)).is_none())
        .copied()
        .collect();
    let instances = instances_of(&old.zones, before.component, &generated, budget)?;
    // The reply for the instances of the master, made once.
    let mut template: Option<(Component, usize, Times<'_>)> = None;
    for &key in &added {
        if let Some(overridden) = old.get(&Some(key)) {
            // Its instances after it would lose the organizer's times.
            if ranged(overridden.component) {
                return Err(refused());
            }
            if let Some((attendee, _)) = overridden.attendees.get(owner) {
                let reply = Reply {
                    source: overridden.component,
                    sequence: overridden.component.property("SEQUENCE"),
                    attendee,
                    status: "DECLINED",
                };
                calendar.components.push(reply.make(s, true, budget)?);
            }
        } else if let Some(canonical) = instances.get(&key) {
            let (template, template_size, times) = match &mut template {
                Some(made) => made,
                None => {
                    let sequence = match master_stamp {
                        Some(stamp) => stamp.sequence,
                        None => master.component.property("SEQUENCE"),
                    };
                    let reply = Reply {
                        source: master.component,
                        sequence,
                        attendee,
                        status: "DECLINED",
                    };
                    let made = reply.make(s, false, budget)?;
                    let made_size = size(&made);
                    let times = Times::of(master.component, budget)?;
                    template.insert((made, made_size, times))
                }
            };
            let id = id_property(canonical);
            let id_size = property_memory(&id);
            charge_bytes(
                budget,
                template_size
                    .saturating_add(id_size)
                    .saturating_add(times.memory(id_size)),
            )?;
            let mut component = template.clone();
            let at = times_position(&component);
            let mut own = times.of_instance(&id);
            own.insert(0, id);
            component.properties.splice(at..at, own);
            calendar.components.push(component);
        }
    }
    Ok(added)
}

/// Where the times of an instance go in a reply that [`Reply::make`]
/// made without them: after its `DTSTAMP`.
fn times_position(reply: &Component) -> usize {
    reply
        .properties
        .iter()
        .position(|p| p.name == "DTSTAMP")
        .map_or(0, |at| at + 1)
}

/// A `REPLY` component (RFC 5546 §3.2.3) to make from `source` for
/// `attendee` at `status`.
pub(super) struct Reply<'a> {
    pub(super) source: &'a Component,
    /// The `SEQUENCE` to carry: that of the stored copy.
    pub(super) sequence: Option<&'a Property>,
    pub(super) attendee: &'a Property,
    pub(super) status: &'a str,
}

impl Reply<'_> {
    /// The component, charged before it is made (a step for each property
    /// of the source walked, and its memory): `UID`, `SEQUENCE`,
    /// `DTSTAMP`, with `times` the `RECURRENCE-ID` and the times of the
    /// source, `SUMMARY`, `ORGANIZER`, the attendee (without `CUTYPE`,
    /// `ROLE`, `RSVP` and the scheduling parameters) and
    /// `REQUEST-STATUS:2.0;Success`, as in RFC 6638 Appendix B.4.
    pub(super) fn make(
        &self,
        s: &Scheduler<'_>,
        times: bool,
        budget: &mut EvalBudget,
    ) -> Result<Component, SchedulingError> {
        const OWN: [&str; 3] = ["UID", "SUMMARY", "ORGANIZER"];
        const TIMES: [&str; 5] = ["RECURRENCE-ID", "DTSTART", "DTEND", "DURATION", "DUE"];
        let source = self.source;
        charge(budget, source.properties.len().saturating_mul(2))?;
        let taken = |p: &&Property| {
            let name = p.name.as_str();
            OWN.contains(&name) || (times && TIMES.contains(&name))
        };
        // DTSTAMP and REQUEST-STATUS, and the component.
        let rest = PROPERTY_OVERHEAD
            .saturating_add(48)
            .saturating_mul(2)
            .saturating_add(COMPONENT_OVERHEAD);
        let bytes = source
            .properties
            .iter()
            .filter(taken)
            .map(property_memory)
            .chain(self.sequence.map(property_memory))
            .fold(property_memory(self.attendee), usize::saturating_add)
            .saturating_add(rest);
        charge_bytes(budget, bytes)?;
        let mut out = Component::new(&source.name);
        out.properties.extend(source.property("UID").cloned());
        out.properties.extend(self.sequence.cloned());
        out.properties
            .push(Property::new("DTSTAMP", utc_text(s.now)));
        if times {
            for name in TIMES {
                out.properties
                    .extend(source.properties_named(name).cloned());
            }
        }
        out.properties.extend(source.property("SUMMARY").cloned());
        if let Some(mut organizer) = source.property("ORGANIZER").cloned() {
            strip_schedule_parameters(&mut organizer);
            out.properties.push(organizer);
        }
        let mut attendee = self.attendee.clone();
        strip_schedule_parameters(&mut attendee);
        for name in ["CUTYPE", "ROLE", "RSVP"] {
            remove_parameter(&mut attendee, name);
        }
        set_parameter(&mut attendee, "PARTSTAT", self.status);
        out.properties.push(attendee);
        out.properties.push(Property::new(
            "REQUEST-STATUS",
            ItipStatus::SUCCESS.request_status(),
        ));
        Ok(out)
    }
}

/// Checks the change of an attendee's object from `old` to `new` against
/// the changes that RFC 6638 §3.2.2.1 allows the attendee `owner`: its own
/// `PARTSTAT`; `TRANSP`, `PERCENT-COMPLETE`, `COMPLETED`, `VALARM`s,
/// `CREATED`, `DTSTAMP`, `LAST-MODIFIED` and the scheduling parameters;
/// `EXDATE` values added and overrides removed; new overrides that differ
/// from the master only so (and in their times). `X-` properties may
/// change too, as clients keep their own state in them, and so may
/// `SEQUENCE`, which [`Scheduler::put`] does not store (it keeps the
/// stored copy's, as it does `DTSTAMP`). Components are matched by the
/// instance that they name, however their `RECURRENCE-ID` is written.
/// Fails with `CALDAV:allowed-attendee-scheduling-object-change`
/// (§3.2.4.4), which a server MAY report; [`Scheduler::put`] does not
/// call it. Either object is first refused as [`Scheduler::put`] refuses
/// it when a `RECURRENCE-ID` cannot be read (`CALDAV:valid-calendar-data`)
/// or two components name one instance, or their `RECURRENCE-ID`s are not
/// of the form of the master's `DTSTART`
/// (`CALDAV:valid-calendar-object-resource`, see [`classify`]).
///
/// [`classify`]: super::classify
///
/// The work is charged to `budget` before it is done, and the memory of
/// what it compares; the master is read once for all the new overrides.
pub fn attendee_change_allowed(
    old: &Component,
    new: &Component,
    owner: &Addresses,
    budget: &mut EvalBudget,
) -> Result<(), SchedulingError> {
    let refuse = Err(SchedulingError::Precondition(
        ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE,
    ));
    let old_zones = Zones::of(old, budget)?;
    let new_zones = Zones::of(new, budget)?;
    let before = by_key(old, &old_zones, false, budget)?;
    let after = by_key(new, &new_zones, true, budget)?;
    // The master cannot go.
    if before.contains_key(&None) && !after.contains_key(&None) {
        return refuse;
    }
    let ignore = |times| Ignore {
        exdate: true,
        attendee: Some(owner),
        times,
        ..Ignore::default()
    };
    // The master as new overrides compare with it, made once.
    let mut master_view: Option<Canonical> = None;
    let mut allowed = true;
    for (key, component) in &after {
        let (base, fresh) = match (before.get(key), before.get(&None)) {
            (Some(base), _) => (*base, false),
            (None, Some(master)) if key.is_some() => (*master, true),
            _ => {
                allowed = false;
                break;
            }
        };
        if !fresh {
            let kept = instance_keys(base, "EXDATE", &old_zones, budget)?;
            let now = instance_keys(component, "EXDATE", &new_zones, budget)?;
            let subset = kept.is_subset(&now);
            kept.release(budget);
            now.release(budget);
            if !subset {
                allowed = false;
                break;
            }
        }
        let b = Canonical::of(component, ignore(fresh), budget)?;
        let same = if fresh {
            let a = match &master_view {
                Some(a) => a,
                None => master_view.insert(Canonical::of(base, ignore(true), budget)?),
            };
            a.same(&b)
        } else {
            let a = Canonical::of(base, ignore(false), budget)?;
            let same = a.same(&b);
            a.release(budget);
            same
        };
        b.release(budget);
        if !same {
            allowed = false;
            break;
        }
    }
    if let Some(view) = master_view {
        view.release(budget);
    }
    if allowed { Ok(()) } else { refuse }
}

/// Merges into `new`, the body of a `PUT` whose `If-Schedule-Tag-Match`
/// matched, the `ATTENDEE` parameters that the server changed in `stored`
/// since (RFC 6638 §3.2.10.1): each `ATTENDEE` of `new` other than the
/// owner's (`owner`) takes the `PARTSTAT` and `SCHEDULE-STATUS` (or their
/// absence) of the same attendee in the component of `stored` for the
/// same instance (whatever the form of its `RECURRENCE-ID`), if it has
/// one; its other parameters and its value stay as the client wrote
/// them. The participation status that other attendees sent thus
/// survives a client's stale copy.
///
/// Only the attendees of components that both hold are merged: an
/// override that the server made in `stored` from a `REPLY` for an
/// instance without one, which the client has not fetched, is not added
/// back, so that the `PUT` removes it with the replies it held (the
/// master's then apply to the instance).
///
/// Either object is refused as [`attendee_change_allowed`] refuses it
/// when its `RECURRENCE-ID`s cannot be read, name one instance twice or
/// differ in form from the master's `DTSTART`. The work and the copy are
/// charged to `budget` before they are done.
pub fn merge_attendee_changes(
    stored: &Component,
    new: &Component,
    owner: &Addresses,
    budget: &mut EvalBudget,
) -> Result<Component, SchedulingError> {
    const MERGED: [&str; 2] = ["PARTSTAT", super::param::SCHEDULE_STATUS];
    let stored_zones = Zones::of(stored, budget)?;
    let mut before: BTreeMap<Key, BTreeMap<String, &Property>> = BTreeMap::new();
    for (key, component) in by_key(stored, &stored_zones, false, budget)? {
        charge(budget, component.properties.len())?;
        let mut attendees = BTreeMap::new();
        for p in component.properties_named("ATTENDEE") {
            charge_bytes(budget, p.value.len().saturating_add(ALLOCATION + ENTRY))?;
            attendees.insert(address_key(&p.value), p);
        }
        before.insert(key, attendees);
    }
    // The key of each component of `new`, by position.
    let new_zones = Zones::of(new, budget)?;
    let positions = keyed(new, &new_zones, true, budget)?;
    charge_bytes(budget, size(new))?;
    let mut out = new.clone();
    for (at, _, key) in positions {
        let (Some(attendees), Some(component)) = (before.get(&key), out.components.get_mut(at))
        else {
            continue;
        };
        charge(budget, component.properties.len())?;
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
    Ok(out)
}
