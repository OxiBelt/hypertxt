//! Calendar user addresses and the scheduling object resources of RFC
//! 6638 §3.1: who organizes a calendar object, and whether its owner is
//! the organizer or an attendee.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::condition::SAME_ORGANIZER_IN_ALL_COMPONENTS;
use super::itip::{ALLOCATION, charge, charge_bytes, property_size};
use super::key::{ENTRY, InstanceKey, Key, Zones, check_forms, dated};
use super::param::ScheduleAgent;
use super::scheduler::{Limits, SchedulingError};
use crate::caldav::EvalBudget;
use crate::caldav::condition::{
    MAX_ATTENDEES_PER_INSTANCE, MAX_INSTANCES, VALID_CALENDAR_DATA, VALID_CALENDAR_OBJECT_RESOURCE,
};
use crate::icalendar::{Component, Property};

/// The form of a calendar user address in which two addresses that
/// designate the same user are equal: without the whitespace around it,
/// its scheme in lower case and, for `mailto:`, the rest in lower case
/// too. RFC 6638 does not say how addresses compare; mail addresses are
/// compared without regard to case, as servers and clients do, and other
/// URIs (such as the `http:` URL of a principal) exactly after the scheme.
pub fn address_key(address: &str) -> String {
    let address = address.trim();
    let scheme_end = address.find(':').filter(|&end| {
        let scheme = &address[..end];
        scheme
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    });
    match scheme_end {
        Some(end) => {
            let scheme = address[..end].to_ascii_lowercase();
            let rest = &address[end..];
            if scheme == "mailto" {
                alloc::format!("{scheme}{}", rest.to_ascii_lowercase())
            } else {
                alloc::format!("{scheme}{rest}")
            }
        }
        None => String::from(address),
    }
}

/// Whether two calendar user addresses designate the same user
/// ([`address_key`]).
pub fn same_address(a: &str, b: &str) -> bool {
    address_key(a) == address_key(b)
}

/// The calendar user addresses of a principal, its
/// `CALDAV:calendar-user-address-set` (RFC 6638 §2.4.1): those of the
/// owner of a calendar collection, or of a scheduling Outbox.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Addresses {
    addresses: Vec<String>,
    keys: BTreeSet<String>,
}

impl Addresses {
    /// The addresses, such as `mailto:cyrus@example.com`.
    pub fn new<S: Into<String>>(addresses: impl IntoIterator<Item = S>) -> Self {
        let addresses: Vec<String> = addresses.into_iter().map(Into::into).collect();
        let keys = addresses.iter().map(|a| address_key(a)).collect();
        Self { addresses, keys }
    }

    /// Whether `address` is one of them ([`same_address`]).
    pub fn contains(&self, address: &str) -> bool {
        self.keys.contains(&address_key(address))
    }

    /// The addresses, as given.
    pub fn as_slice(&self) -> &[String] {
        &self.addresses
    }

    /// Whether `key`, an [`address_key`], is one of them.
    pub(super) fn contains_key(&self, key: &str) -> bool {
        self.keys.contains(key)
    }

    /// Whether there are none: the calendar user cannot schedule (§2.4.1).
    pub fn is_empty(&self) -> bool {
        self.addresses.is_empty()
    }
}

/// Whose copy a scheduling object resource is (RFC 6638 §3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// The owner of the calendar is the organizer.
    Organizer,
    /// The owner is the attendee whose address, as the data writes it,
    /// this holds.
    Attendee(String),
}

/// What [`classify`] found out about a scheduling object resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulingObject {
    /// Whose copy it is.
    pub role: Role,
    /// The `UID` of its components.
    pub uid: String,
    /// The `ORGANIZER` address, as written in the first component.
    pub organizer: String,
    /// The `SCHEDULE-AGENT` of the `ORGANIZER`s, the same in all.
    pub organizer_agent: ScheduleAgent,
}

/// Classifies `calendar`, a calendar object resource of a collection
/// whose owner has the addresses `owner` (RFC 6638 §3.1): `None` for an
/// object without `ORGANIZER`, or one that names none of the owner's
/// addresses as organizer or attendee; it is not a scheduling object
/// resource and triggers no scheduling.
///
/// A scheduling object resource, one with an `ORGANIZER`, is refused with
/// a precondition when:
///
/// - its components other than `VTIMEZONE` are more than
///   [`Limits::max_components`] (`CALDAV:max-instances`), or one has more
///   than [`Limits::max_attendees`] `ATTENDEE`s
///   (`CALDAV:max-attendees-per-instance`);
/// - a component lacks a `UID` or has another than the first one, or two
///   have the same `RECURRENCE-ID`
///   (`CALDAV:valid-calendar-object-resource`), or has more than one
///   `ORGANIZER`, `UID` or `RECURRENCE-ID` (`CALDAV:valid-calendar-data`);
/// - a component has no `ORGANIZER` while another has one, the
///   `ORGANIZER`s are different addresses, or their `SCHEDULE-AGENT`s
///   differ (§7.1) (`CALDAV:same-organizer-in-all-components`);
/// - two `ATTENDEE`s of one address have different `SCHEDULE-AGENT`s
///   (§7.1, which names no precondition:
///   `CALDAV:valid-calendar-object-resource`);
/// - two components name the same instance, even as written in two ways
///   (a `RECURRENCE-ID` in UTC and one with a `TZID` at the same instant,
///   RFC 5545 §3.8.4.4) (`CALDAV:valid-calendar-object-resource`), or a
///   `RECURRENCE-ID` cannot be read (`CALDAV:valid-calendar-data`);
/// - a `RECURRENCE-ID` is a floating time when the master's `DTSTART`
///   is not, or the reverse, or is a `DATE` when that is a `DATE-TIME`
///   (RFC 5545 §3.8.4.4 requires one form); without a master, when the
///   `RECURRENCE-ID`s differ so among themselves
///   (`CALDAV:valid-calendar-object-resource`). A `DATE-TIME`
///   `RECURRENCE-ID` of a master with a `DATE` `DTSTART` names its day,
///   as the expansion reads it. Only a scheduling object is checked so:
///   an object without `ORGANIZER` is not refused. An expansion takes values
///   of different forms that name one instance (a floating time and one
///   in UTC at the same reading) for one, so that an object with both
///   could not be expanded; [`validate_object`](crate::caldav::validate_object)
///   compares `RECURRENCE-ID`s as written only, and does not refuse it.
///
/// The work is charged to `budget`: the zones and the `RECURRENCE-ID`s
/// read, and the memory of the index, before it is made.
///
/// The caller still checks the object with
/// [`validate_object`](crate::caldav::validate_object), and the `UID`
/// against the other scheduling object resources of the owner
/// ([`UNIQUE_SCHEDULING_OBJECT_RESOURCE`](super::condition::UNIQUE_SCHEDULING_OBJECT_RESOURCE),
/// and §11.2 item 5: not one with another organizer).
pub fn classify(
    calendar: &Component,
    owner: &Addresses,
    limits: &Limits,
    budget: &mut EvalBudget,
) -> Result<Option<SchedulingObject>, SchedulingError> {
    let object = Object::index(calendar, limits, budget)?;
    let classified = object.classify(owner);
    if classified.is_some() {
        object.check_forms(budget)?;
    }
    Ok(classified)
}

/// A calendar object indexed for scheduling: its components other than
/// `VTIMEZONE`, by recurrence key, with their organizer and attendees,
/// and its zones.
#[derive(Debug)]
pub(super) struct Object<'c> {
    pub(super) calendar: &'c Component,
    /// The zones of its `VTIMEZONE`s, in which its values are read.
    pub(super) zones: Zones,
    pub(super) items: Vec<Item<'c>>,
    /// Item positions by recurrence key.
    pub(super) by_key: BTreeMap<Key, usize>,
    pub(super) organizer: Option<(&'c Property, String)>,
    /// Whether its master starts on a date: a date-time `RECURRENCE-ID`
    /// names the instance of its day ([`Reader::id_key`]).
    ///
    /// [`Reader::id_key`]: super::key::Reader::id_key
    pub(super) dated: bool,
}

/// A component of an [`Object`].
#[derive(Debug)]
pub(super) struct Item<'c> {
    /// Its index among the calendar's components.
    pub(super) index: usize,
    /// The instance that its `RECURRENCE-ID` names, `None` for the master.
    pub(super) key: Key,
    pub(super) component: &'c Component,
    /// Its attendees by [`address_key`], with the agent and the property.
    pub(super) attendees: BTreeMap<String, (&'c Property, ScheduleAgent)>,
}

/// About the memory of an attendee in the index, besides its address:
/// the key's allocation and the entries of the attendee and its agent.
const ATTENDEE_MEMORY: usize = ALLOCATION + 2 * ENTRY + size_of::<ScheduleAgent>();

impl<'c> Object<'c> {
    /// Indexes `calendar`, refusing the objects that [`classify`] refuses,
    /// charged as it says.
    pub(super) fn index(
        calendar: &'c Component,
        limits: &Limits,
        budget: &mut EvalBudget,
    ) -> Result<Self, SchedulingError> {
        let refuse = |name| Err(SchedulingError::Precondition(name));
        let components = calendar
            .components
            .iter()
            .enumerate()
            .filter(|(_, c)| c.name != "VTIMEZONE");
        let zones = Zones::of(calendar, budget)?;
        let mut object = Self {
            calendar,
            zones,
            items: Vec::new(),
            by_key: BTreeMap::new(),
            organizer: None,
            dated: dated(calendar, budget)?,
        };
        let mut uid: Option<&str> = None;
        let mut organizers = 0;
        // The SCHEDULE-AGENT of each attendee, the same everywhere (§7.1).
        let mut agents: BTreeMap<String, ScheduleAgent> = BTreeMap::new();
        for (index, component) in components {
            if object.items.len() >= limits.max_components {
                return refuse(MAX_INSTANCES);
            }
            // The walks of the component, and its own memory.
            charge(budget, component.properties.len())?;
            charge_bytes(budget, size_of::<Item<'_>>().saturating_add(ENTRY))?;
            let this_uid = only(component, "UID")?.ok_or(not_valid())?;
            if *uid.get_or_insert(this_uid.value.as_str()) != this_uid.value {
                return refuse(VALID_CALENDAR_OBJECT_RESOURCE);
            }
            let key = match only(component, "RECURRENCE-ID")? {
                None => None,
                Some(id) => {
                    charge(budget, property_size(id))?;
                    let mut reader = object.zones.reader(budget);
                    let key = reader.id_key(id, object.dated)?.ok_or(not_valid())?;
                    reader.done(budget)?;
                    Some(key)
                }
            };
            if let Some(organizer) = only(component, "ORGANIZER")? {
                organizers += 1;
                let agent = ScheduleAgent::of(organizer);
                match &object.organizer {
                    None => object.organizer = Some((organizer, address_key(&organizer.value))),
                    Some((first, first_key)) => {
                        if *first_key != address_key(&organizer.value)
                            || ScheduleAgent::of(first) != agent
                        {
                            return refuse(SAME_ORGANIZER_IN_ALL_COMPONENTS);
                        }
                    }
                }
            }
            let mut attendees = BTreeMap::new();
            for (count, attendee) in component.properties_named("ATTENDEE").enumerate() {
                if count >= limits.max_attendees {
                    return refuse(MAX_ATTENDEES_PER_INSTANCE);
                }
                charge_bytes(
                    budget,
                    attendee
                        .value
                        .len()
                        .saturating_mul(2)
                        .saturating_add(ATTENDEE_MEMORY),
                )?;
                let agent = ScheduleAgent::of(attendee);
                let key = address_key(&attendee.value);
                if *agents.entry(key.clone()).or_insert_with(|| agent.clone()) != agent {
                    return refuse(VALID_CALENDAR_OBJECT_RESOURCE);
                }
                attendees.entry(key).or_insert((attendee, agent));
            }
            if object.by_key.insert(key, object.items.len()).is_some() {
                return refuse(VALID_CALENDAR_OBJECT_RESOURCE);
            }
            object.items.push(Item {
                index,
                key,
                component,
                attendees,
            });
        }
        if organizers != 0 && organizers != object.items.len() {
            return refuse(SAME_ORGANIZER_IN_ALL_COMPONENTS);
        }
        Ok(object)
    }

    /// Refuses the object when its `RECURRENCE-ID`s are not of the form
    /// of its master's start ([`check_forms`]): done for the scheduling
    /// objects that a change brings and the messages delivered, not for
    /// the stored ones, nor others, which stay as they were accepted.
    pub(super) fn check_forms(&self, budget: &mut EvalBudget) -> Result<(), SchedulingError> {
        check_forms(self.items.iter().map(|i| (i.component, i.key)), budget)
    }

    /// Reads the date-time `RECURRENCE-ID`s of the overrides again as the
    /// days they name, as those of the master of a copy that starts on a
    /// date do: for a message without a master, whose overrides answer
    /// such a copy. Each is charged.
    pub(super) fn key_by_days(&mut self, budget: &mut EvalBudget) -> Result<(), SchedulingError> {
        charge(budget, self.items.len())?;
        let mut by_key = BTreeMap::new();
        for (at, item) in self.items.iter_mut().enumerate() {
            if let Some(key) = item.key
                && key.form() != super::key::Form::Date
                && let Some(id) = item.component.property("RECURRENCE-ID")
            {
                charge(budget, property_size(id))?;
                if let Ok(value) = id.date_or_date_time() {
                    item.key = Some(InstanceKey::Day(value.date().days()));
                }
            }
            if by_key.insert(item.key, at).is_some() {
                return Err(SchedulingError::Precondition(
                    VALID_CALENDAR_OBJECT_RESOURCE,
                ));
            }
        }
        self.by_key = by_key;
        Ok(())
    }

    /// Reads the `RECURRENCE-ID`s with a `TZID` of the items again in
    /// `zones`, those of the organizer's copy that a `REPLY` answers,
    /// where they resolve it: the attendee's client writes back the
    /// organizer's zones, in a form that this crate may not read. Each
    /// is charged.
    pub(super) fn key_in(
        &mut self,
        zones: &Zones,
        budget: &mut EvalBudget,
    ) -> Result<(), SchedulingError> {
        charge(budget, self.items.len())?;
        let mut by_key = BTreeMap::new();
        for (at, item) in self.items.iter_mut().enumerate() {
            if let Some(key) = item.key
                && key.form() == super::key::Form::Fixed
                && let Some(id) = item.component.property("RECURRENCE-ID")
                && id.parameter("TZID").is_some()
            {
                charge(budget, property_size(id))?;
                let mut reader = zones.reader(budget);
                let read = reader.id_key(id, false)?;
                reader.done(budget)?;
                if let Some(read @ InstanceKey::Instant(_)) = read {
                    item.key = Some(read);
                }
            }
            if by_key.insert(item.key, at).is_some() {
                return Err(SchedulingError::Precondition(
                    VALID_CALENDAR_OBJECT_RESOURCE,
                ));
            }
        }
        self.by_key = by_key;
        Ok(())
    }

    /// The role of the owner, as [`classify`] reports it.
    pub(super) fn classify(&self, owner: &Addresses) -> Option<SchedulingObject> {
        let (organizer, organizer_key) = self.organizer.as_ref()?;
        let uid = self.items.first()?.component.property("UID")?;
        let role = if owner.keys.contains(organizer_key) {
            Role::Organizer
        } else {
            let found = self.items.iter().find_map(|item| {
                item.attendees
                    .iter()
                    .find(|(key, _)| owner.keys.contains(*key))
            })?;
            Role::Attendee(found.1.0.value.clone())
        };
        Some(SchedulingObject {
            role,
            uid: uid.value.clone(),
            organizer: organizer.value.clone(),
            organizer_agent: ScheduleAgent::of(organizer),
        })
    }

    /// The master, if any.
    pub(super) fn master(&self) -> Option<&Item<'c>> {
        self.by_key.get(&None).and_then(|&i| self.items.get(i))
    }

    /// The item with the recurrence key `key`.
    pub(super) fn get(&self, key: &Key) -> Option<&Item<'c>> {
        self.by_key.get(key).and_then(|&i| self.items.get(i))
    }
}

fn not_valid() -> SchedulingError {
    SchedulingError::Precondition(VALID_CALENDAR_DATA)
}

/// The property `name` of `component`, if it has one; more than one is
/// invalid data.
fn only<'c>(
    component: &'c Component,
    name: &'c str,
) -> Result<Option<&'c Property>, SchedulingError> {
    let mut found = component.properties_named(name);
    let first = found.next();
    if found.next().is_some() {
        return Err(not_valid());
    }
    Ok(first)
}
