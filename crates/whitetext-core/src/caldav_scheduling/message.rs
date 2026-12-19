//! The messages of an organizer's object (RFC 6638 §3.2.1, §3.2.6): the
//! `REQUEST` of the components that an attendee sees, and the `CANCEL`s
//! of instances or of whole components, each charged before it is made.

use alloc::collections::btree_map::Entry;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::itip::{
    COMPONENT_OVERHEAD, PROPERTY_OVERHEAD, charge, charge_bytes, clean, message_calendar,
    message_calendar_size, property_memory, property_size, recurrence_id, set_property, size,
};
use super::key::{InstanceKey, Key, start, values};
use super::object::{Item, Object};
use super::organizer::Action;
use super::param::{ItipMethod, strip_schedule_parameters};
use super::scheduler::{Scheduler, SchedulingError, SchedulingMessage};
use crate::caldav::EvalBudget;
use crate::icalendar::{Component, Property};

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
/// it holds the recipients' `ATTENDEE`s. What a component takes of its
/// source is found once for each source ([`Parts`]), however many
/// groups of recipients it goes to.
pub(super) fn cancel_messages(
    s: &Scheduler<'_>,
    old: Option<&Object<'_>>,
    new: Option<&Object<'_>>,
    organizer: &str,
    sent: &BTreeMap<&Action, Vec<(String, String)>>,
    budget: &mut EvalBudget,
) -> Result<Vec<SchedulingMessage>, SchedulingError> {
    let wanted: BTreeSet<InstanceKey> = sent
        .keys()
        .filter_map(|action| match action {
            Action::CancelInstances(ids) => Some(ids),
            _ => None,
        })
        .flatten()
        .copied()
        .collect();
    let ids_by_key = match new {
        Some(new) if !wanted.is_empty() => instance_ids(new, &wanted, budget)?,
        _ => BTreeMap::new(),
    };
    // The parts of the components, by source (new or old) and position.
    let mut parts: BTreeMap<(bool, usize), Parts<'_>> = BTreeMap::new();
    let mut messages = Vec::new();
    for (action, recipients) in sent {
        let (source, from_new) = match action {
            Action::Request(_) => continue,
            Action::CancelInstances(_) => (new, true),
            Action::CancelAll(_) => (old, false),
        };
        let Some(source) = source else { continue };
        charge_bytes(budget, message_calendar_size(source.calendar, s.prodid))?;
        let mut calendar = message_calendar(source.calendar, ItipMethod::Cancel, s.prodid);
        charge(budget, recipients.len())?;
        let recipient_keys: BTreeSet<&str> = recipients.iter().map(|r| r.1.as_str()).collect();
        match action {
            Action::Request(_) => {}
            Action::CancelInstances(ids) => {
                let Some(at) = source.by_key.get(&None).copied() else {
                    continue;
                };
                let Some(master) = source.items.get(at) else {
                    continue;
                };
                // The SEQUENCE of the override that each cancels, if any.
                charge(budget, ids.len())?;
                let mut before = Vec::new();
                for key in ids {
                    let found = old.and_then(|o| {
                        let at = *o.by_key.get(&Some(*key))?;
                        Some((at, o.items.get(at)?))
                    });
                    before.push(match found {
                        Some((at, item)) => {
                            Some(parts_of(&mut parts, (false, at), item, budget)?.sequence)
                        }
                        None => None,
                    });
                }
                let part = parts_of(&mut parts, (from_new, at), master, budget)?;
                let seq = part.sequence;
                charge_bytes(budget, part.cancel_memory(master, &recipient_keys))?;
                let template = cancel(s, master, part, seq, None, &recipient_keys, false);
                let template_size = size(&template);
                for (key, before) in ids.iter().zip(before) {
                    let Some(id) = ids_by_key.get(key) else {
                        continue;
                    };
                    charge_bytes(budget, template_size.saturating_add(property_memory(id)))?;
                    let mut component = template.clone();
                    // Not below the override it cancels, if there was one.
                    if let Some(before) = before.filter(|&b| b > seq) {
                        set_property(&mut component, "SEQUENCE", alloc::format!("{before}"));
                    }
                    component.properties.push(id.clone());
                    calendar.components.push(component);
                }
            }
            Action::CancelAll(keys) => {
                charge(budget, keys.len())?;
                for key in keys {
                    let Some(at) = source.by_key.get(key).copied() else {
                        continue;
                    };
                    let Some(item) = source.items.get(at) else {
                        continue;
                    };
                    let now = new.and_then(|n| {
                        let at = *n.by_key.get(&item.key)?;
                        Some((at, n.items.get(at)?))
                    });
                    let after = match now {
                        Some((at, now)) => {
                            Some(parts_of(&mut parts, (true, at), now, budget)?.sequence)
                        }
                        None => None,
                    };
                    let part = parts_of(&mut parts, (from_new, at), item, budget)?;
                    charge_bytes(budget, part.cancel_memory(item, &recipient_keys))?;
                    let seq = after.unwrap_or_else(|| part.sequence.saturating_add(1));
                    let id = part.id.cloned();
                    let whole = new.is_none();
                    let mut component = cancel(s, item, part, seq, id, &recipient_keys, whole);
                    component
                        .properties
                        .extend(part.times.iter().map(|p| Property::clone(p)));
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

/// What a `CANCEL` component takes of the component it cancels, found in
/// one walk of its properties: its `UID`, `ORGANIZER`, `SUMMARY`,
/// `RECURRENCE-ID`, and times (`DTSTART`, `DTEND`, `DURATION`, `DUE`),
/// and the memory they take.
struct Parts<'c> {
    uid: Option<&'c Property>,
    organizer: Option<&'c Property>,
    summary: Option<&'c Property>,
    id: Option<&'c Property>,
    times: Vec<&'c Property>,
    /// Its `SEQUENCE`, as [`sequence`](super::itip::sequence) reads it.
    sequence: i64,
    memory: usize,
}

/// The parts of `item` ([`Parts`]), found once for each `slot` and
/// charged a step for each property walked and the memory held.
fn parts_of<'p, 'c>(
    parts: &'p mut BTreeMap<(bool, usize), Parts<'c>>,
    slot: (bool, usize),
    item: &Item<'c>,
    budget: &mut EvalBudget,
) -> Result<&'p Parts<'c>, SchedulingError> {
    let entry = match parts.entry(slot) {
        Entry::Occupied(entry) => return Ok(entry.into_mut()),
        Entry::Vacant(entry) => entry,
    };
    let component = item.component;
    charge(budget, component.properties.len())?;
    let mut part = Parts {
        uid: None,
        organizer: None,
        summary: None,
        id: None,
        times: Vec::new(),
        sequence: 0,
        memory: 0,
    };
    let mut first_sequence: Option<&Property> = None;
    for property in &component.properties {
        let slot = match property.name.as_str() {
            "UID" => &mut part.uid,
            "ORGANIZER" => &mut part.organizer,
            "SUMMARY" => &mut part.summary,
            "RECURRENCE-ID" => &mut part.id,
            "SEQUENCE" => {
                if first_sequence.is_none() {
                    first_sequence = Some(property);
                }
                continue;
            }
            "DTSTART" | "DTEND" | "DURATION" | "DUE" => {
                charge_bytes(budget, size_of::<&Property>())?;
                part.times.push(property);
                part.memory = part.memory.saturating_add(property_memory(property));
                continue;
            }
            _ => continue,
        };
        if slot.is_none() {
            *slot = Some(property);
            part.memory = part.memory.saturating_add(property_memory(property));
        }
    }
    charge_bytes(
        budget,
        size_of::<Parts<'_>>().saturating_add(super::key::ENTRY),
    )?;
    // As `sequence` reads it.
    part.sequence = first_sequence
        .and_then(|p| p.value.trim().parse().ok())
        .unwrap_or(0);
    Ok(entry.insert(part))
}

impl Parts<'_> {
    /// About the memory of a `CANCEL` component that [`cancel`] makes of
    /// `item` with these parts for `recipients`, with its times; the
    /// recipients are looked up, a step each.
    fn cancel_memory(&self, item: &Item<'_>, recipients: &BTreeSet<&str>) -> usize {
        let attendees = recipients
            .iter()
            .filter_map(|k| item.attendees.get(*k))
            .map(|(p, _)| property_memory(p))
            .fold(0, usize::saturating_add);
        // SEQUENCE, DTSTAMP, STATUS and the component.
        let rest = PROPERTY_OVERHEAD
            .saturating_add(32)
            .saturating_mul(3)
            .saturating_add(COMPONENT_OVERHEAD);
        attendees.saturating_add(self.memory).saturating_add(rest)
    }
}

/// The `RECURRENCE-ID`s of the instances with the keys `wanted` that
/// `object`'s master excludes or overrides, by key. The values read are
/// charged.
fn instance_ids(
    object: &Object<'_>,
    wanted: &BTreeSet<InstanceKey>,
    budget: &mut EvalBudget,
) -> Result<BTreeMap<InstanceKey, Property>, SchedulingError> {
    let mut ids = BTreeMap::new();
    if let Some(master) = object.master() {
        charge(budget, master.component.properties.len())?;
        for exdate in master.component.properties_named("EXDATE") {
            charge(budget, property_size(exdate))?;
            // Each wanted key once: at most as many as wanted.
            let mut reader = object.zones.reader(budget);
            let mut memory = 0usize;
            for (text, value) in values(exdate) {
                let Some(value) = value else { continue };
                let key = reader.key(&start(value))?;
                if wanted.contains(&key) && !ids.contains_key(&key) {
                    let id = recurrence_id(exdate, text);
                    memory = memory.saturating_add(property_memory(&id));
                    ids.insert(key, id);
                }
            }
            reader.done(budget)?;
            charge_bytes(budget, memory)?;
        }
    }
    charge(budget, object.items.len())?;
    for item in &object.items {
        if let (Some(id), Some(key)) = (item.component.property("RECURRENCE-ID"), item.key)
            && wanted.contains(&key)
        {
            charge_bytes(budget, property_memory(id))?;
            let mut id = id.clone();
            id.parameters
                .retain(|p| p.name == "TZID" || p.name == "VALUE");
            ids.insert(key, id);
        }
    }
    Ok(ids)
}

/// A `CANCEL` component for `item` (RFC 5546 §3.2.5) from its `parts`:
/// its `UID`, `SEQUENCE`, `ORGANIZER` and `SUMMARY`, the `RECURRENCE-ID`
/// `id` of an instance, and the attendees whose keys are `recipients`.
fn cancel(
    s: &Scheduler<'_>,
    item: &Item<'_>,
    parts: &Parts<'_>,
    seq: i64,
    id: Option<Property>,
    recipients: &BTreeSet<&str>,
    whole: bool,
) -> Component {
    let mut out = Component::new(&item.component.name);
    out.properties.extend(parts.uid.cloned());
    out.properties
        .push(Property::new("SEQUENCE", alloc::format!("{seq}")));
    out.properties
        .push(Property::new("DTSTAMP", super::itip::utc_text(s.now)));
    if let Some(mut organizer) = parts.organizer.cloned() {
        strip_schedule_parameters(&mut organizer);
        out.properties.push(organizer);
    }
    for (attendee, _) in recipients.iter().filter_map(|k| item.attendees.get(*k)) {
        let mut attendee = Property::clone(attendee);
        strip_schedule_parameters(&mut attendee);
        out.properties.push(attendee);
    }
    out.properties.extend(id);
    out.properties.extend(parts.summary.cloned());
    if whole {
        out.properties.push(Property::new("STATUS", "CANCELLED"));
    }
    out
}
