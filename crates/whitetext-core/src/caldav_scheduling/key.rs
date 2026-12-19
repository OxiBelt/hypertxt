//! The keys of instances: what names an instance (RFC 5545 §3.8.4.4),
//! read once from a `RECURRENCE-ID`, `EXDATE` or `RDATE` value in the
//! zones of its calendar, whatever form it is written in.

use alloc::collections::btree_map::Entry;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::itip::{ALLOCATION, charge, charge_bytes, property_size, release, text_size};
use super::scheduler::SchedulingError;
use crate::caldav::EvalBudget;
use crate::caldav::condition::{VALID_CALENDAR_DATA, VALID_CALENDAR_OBJECT_RESOURCE};
use crate::icalendar::tz::{Converter, TzError};
use crate::icalendar::{
    Component, Date, DateOrDateTime, DateOrPeriod, DateTime, InvalidValue, LocalDateTime, Period,
    PeriodEnd, Property, TimeZone, Timezones, Zone, unescape_text,
};

/// What names an instance (RFC 5545 §3.8.4.4): a `DATE` its day, a
/// floating `DATE-TIME` its reading, and one in UTC or with a `TZID` its
/// instant, whichever of the two it is written in. A `DATE` never names
/// the instance of a `DATE-TIME`, nor a floating time that of a fixed
/// one. A date-time whose `TZID` the calendar's zones do not hold (or
/// out of their range) is keyed by its reading, apart from the others:
/// it matches only a value with an unknown zone at that reading.
///
/// It is small and copied, not the value as written: a key holds no
/// `TZID`, however long.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum InstanceKey {
    /// A day, by its number.
    Day(i64),
    /// A floating date-time, by its reading in seconds.
    Floating(i64),
    /// A date-time in UTC or with a `TZID`, by its instant.
    Instant(i64),
    /// A date-time with a `TZID` that cannot be resolved, by its reading.
    Unresolved(i64),
}

impl InstanceKey {
    /// The instant around which an expansion looks for the instance: the
    /// instant, a floating time or a day read in UTC; `None` for an
    /// unresolved value, which names no instance of a master.
    pub(super) fn point(self) -> Option<i64> {
        match self {
            Self::Day(days) => Some(days.saturating_mul(86_400)),
            Self::Floating(at) | Self::Instant(at) => Some(at),
            Self::Unresolved(_) => None,
        }
    }
}

/// The form of the values that name the instances of an object: a
/// `RECURRENCE-ID` "MUST have the same value type as the `DTSTART`" of
/// the master, and is a floating time "if and only if" that is (RFC 5545
/// §3.8.4.4). Within one form, two values have the same
/// [`InstanceKey`] exactly when an expansion
/// ([`instances`](crate::icalendar::instances)) takes them for one
/// instance: by day for dates, by instant for the others, a floating
/// time read in UTC. (An expansion with a floating zone,
/// [`Timezones::with_floating`], may also take two floating readings
/// for one instant where the zone skips an hour; they are not refused
/// here, as the zone is not known.) Across forms they do not agree (the
/// expansion takes a floating time and a time in UTC at the same reading
/// for one instance, and a date for the instance of a date-time on its
/// day), so that an object whose values mix forms is refused
/// ([`check_forms`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Form {
    /// `DATE` values.
    Date,
    /// Floating `DATE-TIME` values.
    Floating,
    /// `DATE-TIME` values in UTC or with a `TZID`.
    Fixed,
}

impl Form {
    /// The form of `value`.
    pub(super) fn of(value: &DateOrDateTime) -> Self {
        match value {
            DateOrDateTime::Date(_) => Self::Date,
            DateOrDateTime::DateTime(at) if at.zone == Zone::Floating => Self::Floating,
            DateOrDateTime::DateTime(_) => Self::Fixed,
        }
    }
}

impl InstanceKey {
    /// The form of the value that the key was read from.
    pub(super) fn form(self) -> Form {
        match self {
            Self::Day(_) => Form::Date,
            Self::Floating(_) => Form::Floating,
            Self::Instant(_) | Self::Unresolved(_) => Form::Fixed,
        }
    }
}

/// The recurrence key of a component: `None` for the master.
pub(super) type Key = Option<InstanceKey>;

/// The time zones of a calendar, its `VTIMEZONE`s read once, charged
/// their bytes first as steps, and each the memory that it holds (a
/// bound before it is read, the rest given back). Each is read on its own:
/// one that cannot be read (or a `TZID` that two of them define) leaves
/// only its `TZID` unresolved ([`InstanceKey::Unresolved`]).
#[derive(Debug, Default)]
pub(super) struct Zones {
    zones: Timezones,
}

impl Zones {
    pub(super) fn of(
        calendar: &Component,
        budget: &mut EvalBudget,
    ) -> Result<Self, SchedulingError> {
        let bytes = calendar
            .components
            .iter()
            .filter(|c| c.name == "VTIMEZONE")
            .map(text_size)
            .fold(0, usize::saturating_add);
        if bytes == 0 {
            return Ok(Self::default());
        }
        budget.charge(bytes, 0)?;
        // Each zone by its own `VTIMEZONE`: one that cannot be read, or a
        // `TZID` that two define, leaves that `TZID` unresolved, not the
        // others. Each is charged a bound of its memory before it is
        // read, and what it holds once read.
        let mut found: BTreeMap<String, Option<TimeZone>> = BTreeMap::new();
        for component in calendar.components_named("VTIMEZONE") {
            let bound = zone_bound(component, budget)?;
            charge_bytes(budget, bound)?;
            let read = read_zone(component, budget)?;
            let (tzid, zone) = match read {
                Ok(zone) => (String::from(zone.tzid()), Some(zone)),
                Err(_) => match component.property("TZID") {
                    Some(tzid) => (unescape_text(&tzid.value), None),
                    None => {
                        release(budget, bound);
                        continue;
                    }
                },
            };
            let held = zone
                .as_ref()
                .map_or(0, TimeZone::memory)
                .saturating_add(tzid.len().saturating_add(ALLOCATION).saturating_mul(2))
                .saturating_add(ZONE_ENTRY);
            if held > bound {
                charge_bytes(budget, held - bound)?;
            } else {
                release(budget, bound - held);
            }
            match found.entry(tzid) {
                Entry::Vacant(entry) => {
                    entry.insert(zone);
                }
                // Dropped: what it held is given back.
                Entry::Occupied(mut entry) => {
                    *entry.get_mut() = None;
                    release(budget, held);
                }
            }
        }
        let mut zones = Timezones::new();
        for zone in found.into_values().flatten() {
            zones.insert(zone);
        }
        Ok(Self { zones })
    }

    /// The zones.
    pub(super) fn timezones(&self) -> &Timezones {
        &self.zones
    }

    /// A reader of values in these zones, whose conversions have the
    /// steps left in `budget`; [`Reader::done`] charges them.
    pub(super) fn reader(&self, budget: &EvalBudget) -> Reader<'_> {
        let limit = budget.remaining().max_steps;
        Reader {
            tz: Converter::new(&self.zones, limit),
            limit,
        }
    }
}

/// Reads `component`, a `VTIMEZONE`, its `COUNT` rules expanded within
/// the steps left in `budget` (at most [`TimeZone::BUILD_STEPS`]),
/// which are charged the steps spent: [`SchedulingError::Exhausted`]
/// when they run out first, the zone refused otherwise.
pub(super) fn read_zone(
    component: &Component,
    budget: &mut EvalBudget,
) -> Result<Result<TimeZone, InvalidValue>, SchedulingError> {
    let limit = budget.remaining().max_steps;
    let mut spent = 0;
    let zone = TimeZone::from_component_metered(component, limit, &mut spent);
    // Past the steps left, the charge fails: an expansion cut short by
    // them is the budget's end, not a zone refused.
    charge(budget, spent)?;
    Ok(zone)
}

/// About the memory of a zone in [`Zones`] besides what it holds: the
/// zone and the entries of the maps that hold it while it is read and
/// after.
const ZONE_ENTRY: usize = size_of::<Option<TimeZone>>() + 2 * ENTRY;

/// A bound of the memory that reading `component`, a `VTIMEZONE`, makes
/// ([`TimeZone::memory`] and [`ZONE_ENTRY`]): its text thrice (its
/// `TZID`, names and onsets), each observance with its rule and lookup,
/// and the onsets of a rule with a `COUNT`, up to
/// [`TimeZone::MAX_LISTED_ONSETS`]. Its subcomponents are walked,
/// charged.
fn zone_bound(component: &Component, budget: &mut EvalBudget) -> Result<usize, SchedulingError> {
    const OBSERVANCE: usize = size_of::<crate::icalendar::tz::Observance>() + 16 * ALLOCATION + 64;
    charge(budget, component.components.len())?;
    let mut bound = text_size(component)
        .saturating_mul(3)
        .saturating_add(ZONE_ENTRY + 8 * ALLOCATION);
    let mut counted = false;
    for child in &component.components {
        charge(budget, child.properties.len())?;
        bound = bound.saturating_add(OBSERVANCE);
        counted |= child
            .properties_named("RRULE")
            .any(|p| p.value.to_ascii_uppercase().contains("COUNT"));
    }
    if counted {
        bound = bound.saturating_add(TimeZone::MAX_LISTED_ONSETS * size_of::<(i64, usize)>());
    }
    Ok(bound)
}

/// Reads values into [`InstanceKey`]s, the conversions of zones metered.
pub(super) struct Reader<'z> {
    tz: Converter<'z>,
    limit: usize,
}

impl Reader<'_> {
    /// The key of `value` and the instant to look for it at (a floating
    /// time or a day read in UTC; the reading of an unresolved value).
    pub(super) fn when(
        &mut self,
        value: &DateOrDateTime,
    ) -> Result<(InstanceKey, i64), SchedulingError> {
        Ok(match value {
            DateOrDateTime::Date(date) => {
                let at = LocalDateTime::midnight(*date).seconds();
                (InstanceKey::Day(date.days()), at)
            }
            DateOrDateTime::DateTime(at) if at.zone == Zone::Floating => {
                let at = at.local.seconds();
                (InstanceKey::Floating(at), at)
            }
            DateOrDateTime::DateTime(at) => match self.tz.local_to_utc(&at.zone, at.local) {
                Ok(utc) => (InstanceKey::Instant(utc), utc),
                Err(TzError::Exhausted) => return Err(SchedulingError::Exhausted),
                Err(TzError::UnknownTimeZone | TzError::OutOfRange) => {
                    let reading = at.local.seconds();
                    (InstanceKey::Unresolved(reading), reading)
                }
            },
        })
    }

    /// The key of `value`.
    pub(super) fn key(&mut self, value: &DateOrDateTime) -> Result<InstanceKey, SchedulingError> {
        Ok(self.when(value)?.0)
    }

    /// The key of the value of `property`, such as a `RECURRENCE-ID`;
    /// `None` when it cannot be read.
    pub(super) fn key_of(&mut self, property: &Property) -> Result<Key, SchedulingError> {
        match property.date_or_date_time() {
            Ok(value) => self.key(&value).map(Some),
            Err(_) => Ok(None),
        }
    }

    /// The key of `id`, the `RECURRENCE-ID` of an override of a master
    /// that starts on a date when `dated`: a date-time names then the
    /// instance of its day (as written), as an expansion matches it
    /// ([`instances`](crate::icalendar::instances)), for the clients that
    /// write one there; `None` when it cannot be read.
    pub(super) fn id_key(&mut self, id: &Property, dated: bool) -> Result<Key, SchedulingError> {
        match id.date_or_date_time() {
            Ok(value @ DateOrDateTime::DateTime(_)) if dated => {
                Ok(Some(InstanceKey::Day(value.date().days())))
            }
            Ok(value) => self.key(&value).map(Some),
            Err(_) => Ok(None),
        }
    }

    /// Charges to `budget` the steps that the conversions took.
    pub(super) fn done(self, budget: &mut EvalBudget) -> Result<(), SchedulingError> {
        charge(budget, self.limit.saturating_sub(self.tz.meter.remaining()))
    }
}

/// The type of the values of a list such as `EXDATE` or `RDATE`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Date,
    DateTime,
    Period,
    Other,
}

fn kind(property: &Property) -> Kind {
    match property.parameter_value("VALUE") {
        None => Kind::DateTime,
        Some(v) if v.eq_ignore_ascii_case("DATE-TIME") => Kind::DateTime,
        Some(v) if v.eq_ignore_ascii_case("DATE") => Kind::Date,
        Some(v) if v.eq_ignore_ascii_case("PERIOD") => Kind::Period,
        Some(_) => Kind::Other,
    }
}

/// The values of `property`, a list of dates such as `EXDATE` or
/// `RDATE`, read one at a time (the `TZID` shared, not copied): each
/// item as written, and its value, `None` when it cannot be read.
pub(super) fn values(
    property: &Property,
) -> impl Iterator<Item = (&str, Option<DateOrPeriod>)> + '_ {
    let kind = kind(property);
    let zone = property.zone();
    property.value.split(',').map(move |item| {
        let text = item.trim();
        let value = match kind {
            Kind::Date => Date::parse(text)
                .ok()
                .map(|d| DateOrPeriod::Date(DateOrDateTime::Date(d))),
            Kind::DateTime => DateTime::parse_in(text, &zone)
                .ok()
                .map(|d| DateOrPeriod::Date(DateOrDateTime::DateTime(d))),
            Kind::Period => Period::parse_in(text, &zone).ok().map(DateOrPeriod::Period),
            Kind::Other => None,
        };
        (item, value)
    })
}

/// The start of a list item: the date or date-time, or a period's start.
pub(super) fn start(value: DateOrPeriod) -> DateOrDateTime {
    match value {
        DateOrPeriod::Date(value) => value,
        DateOrPeriod::Period(period) => DateOrDateTime::DateTime(period.start),
    }
}

/// The number of values of the properties `name` of `component`.
fn count(component: &Component, name: &str) -> usize {
    component
        .properties_named(name)
        .map(|p| p.value.bytes().filter(|&b| b == b',').count() + 1)
        .fold(0, usize::saturating_add)
}

/// Keys read from the values of the properties of a component, sorted
/// and each once, and the memory charged for them.
#[derive(Debug)]
pub(super) struct KeySet<T> {
    keys: Vec<T>,
    bytes: usize,
}

impl<T> Default for KeySet<T> {
    fn default() -> Self {
        Self {
            keys: Vec::new(),
            bytes: 0,
        }
    }
}

impl<T: Ord + Copy> KeySet<T> {
    /// The keys of the values of the properties `name` of `component`
    /// (in the zones `zones`) that `key` gives, those it gives `None`
    /// for left out. The bytes of the properties are charged as steps
    /// before they are read, and the memory of the keys before they are
    /// held.
    pub(super) fn read(
        component: &Component,
        name: &str,
        zones: &Zones,
        budget: &mut EvalBudget,
        mut key: impl FnMut(&mut Reader<'_>, DateOrPeriod) -> Result<Option<T>, SchedulingError>,
    ) -> Result<Self, SchedulingError> {
        let read = component
            .properties_named(name)
            .map(property_size)
            .fold(0, usize::saturating_add);
        if read == 0 {
            return Ok(Self::default());
        }
        charge(budget, read)?;
        let n = count(component, name);
        let bytes = n.saturating_mul(size_of::<T>()).saturating_add(ALLOCATION);
        charge_bytes(budget, bytes)?;
        let mut keys = Vec::with_capacity(n);
        let mut reader = zones.reader(budget);
        for property in component.properties_named(name) {
            for (_, value) in values(property) {
                if let Some(value) = value
                    && let Some(k) = key(&mut reader, value)?
                {
                    keys.push(k);
                }
            }
        }
        reader.done(budget)?;
        // Sorting reads each key about log n times.
        charge(
            budget,
            n.saturating_mul(usize::BITS as usize - n.leading_zeros() as usize),
        )?;
        keys.sort_unstable();
        keys.dedup();
        Ok(Self { keys, bytes })
    }

    /// Whether it holds `key`.
    pub(super) fn contains(&self, key: &T) -> bool {
        self.keys.binary_search(key).is_ok()
    }

    /// The keys, sorted.
    pub(super) fn as_slice(&self) -> &[T] {
        &self.keys
    }

    /// Whether every key of `self` is in `other`.
    pub(super) fn is_subset(&self, other: &Self) -> bool {
        let mut theirs = other.keys.iter().peekable();
        self.keys.iter().all(|k| {
            while theirs.next_if(|t| *t < k).is_some() {}
            theirs.next_if(|t| *t == k).is_some()
        })
    }

    /// Gives back to `budget` the memory charged for the keys.
    pub(super) fn release(self, budget: &mut EvalBudget) {
        release(budget, self.bytes);
    }
}

impl<T: PartialEq> PartialEq for KeySet<T> {
    fn eq(&self, other: &Self) -> bool {
        self.keys == other.keys
    }
}

/// The keys of the `EXDATE` values (or others named `name`) of
/// `component` ([`KeySet::read`]): a period by its start.
pub(super) fn instance_keys(
    component: &Component,
    name: &str,
    zones: &Zones,
    budget: &mut EvalBudget,
) -> Result<KeySet<InstanceKey>, SchedulingError> {
    KeySet::read(component, name, zones, budget, |reader, value| {
        reader.key(&start(value)).map(Some)
    })
}

/// The keys of the `RDATE` values of `component` ([`KeySet::read`]),
/// with the instant at which a period ends (`i64::MIN` for a value that
/// is not a period, a duration added to its start as exact time), so
/// that a period that changes its end differs.
pub(super) fn rdate_keys(
    component: &Component,
    zones: &Zones,
    budget: &mut EvalBudget,
) -> Result<KeySet<(InstanceKey, i64)>, SchedulingError> {
    KeySet::read(component, "RDATE", zones, budget, |reader, value| {
        Ok(Some(match value {
            DateOrPeriod::Date(value) => (reader.key(&value)?, i64::MIN),
            DateOrPeriod::Period(period) => {
                let start = DateOrDateTime::DateTime(period.start);
                let (key, at) = reader.when(&start)?;
                let end = match period.end {
                    PeriodEnd::End(end) => reader.when(&DateOrDateTime::DateTime(end))?.1,
                    PeriodEnd::Duration(d) => at.saturating_add(d.as_seconds()),
                };
                (key, end)
            }
        }))
    })
}

/// The components other than `VTIMEZONE` of `calendar`, each with its
/// position and recurrence key, checked as
/// [`Object::index`](super::object::Object::index) checks them: a
/// component with more than one `RECURRENCE-ID`, or one that cannot be
/// read, is refused with `CALDAV:valid-calendar-data`; two components
/// that name one instance (in whatever form), or, when `check`, values
/// of different forms ([`check_forms`]), with
/// `CALDAV:valid-calendar-object-resource`. A date-time `RECURRENCE-ID`
/// of a master that starts on a date names the instance of its day
/// ([`Reader::id_key`]). The walks and the `RECURRENCE-ID`s read are
/// charged first, and the memory of the entries.
pub(super) fn keyed<'c>(
    calendar: &'c Component,
    zones: &Zones,
    check: bool,
    budget: &mut EvalBudget,
) -> Result<Vec<(usize, &'c Component, Key)>, SchedulingError> {
    let dated = dated(calendar, budget)?;
    let components = calendar
        .components
        .iter()
        .enumerate()
        .filter(|(_, c)| c.name != "VTIMEZONE");
    let read = components
        .clone()
        .map(|(_, c)| {
            c.properties_named("RECURRENCE-ID")
                .map(property_size)
                .fold(c.properties.len(), usize::saturating_add)
        })
        .fold(calendar.components.len(), usize::saturating_add);
    charge(budget, read)?;
    let entries = components.clone().count();
    let entry = size_of::<(usize, &Component, Key)>() + size_of::<Key>() + ENTRY;
    charge_bytes(budget, entries.saturating_mul(entry))?;
    let mut out = Vec::with_capacity(entries);
    let mut seen = BTreeSet::new();
    let mut reader = zones.reader(budget);
    let mut refused = None;
    for (at, component) in components {
        let mut ids = component.properties_named("RECURRENCE-ID");
        let key = match (ids.next(), ids.next()) {
            (None, _) => None,
            (Some(id), None) => match reader.id_key(id, dated)? {
                Some(key) => Some(key),
                None => {
                    refused = Some(VALID_CALENDAR_DATA);
                    break;
                }
            },
            (Some(_), Some(_)) => {
                refused = Some(VALID_CALENDAR_DATA);
                break;
            }
        };
        if !seen.insert(key) {
            refused = Some(VALID_CALENDAR_OBJECT_RESOURCE);
            break;
        }
        out.push((at, component, key));
    }
    reader.done(budget)?;
    if let Some(name) = refused {
        return Err(SchedulingError::Precondition(name));
    }
    if check {
        check_forms(out.iter().map(|e| (e.1, e.2)), budget)?;
    }
    Ok(out)
}

/// Whether the master of `calendar` (its first component without a
/// `RECURRENCE-ID`) starts on a date: its `DTSTART` (or `DUE`, without
/// one) is a `DATE`. Its properties are walked, charged.
pub(super) fn dated(
    calendar: &Component,
    budget: &mut EvalBudget,
) -> Result<bool, SchedulingError> {
    charge(budget, calendar.components.len())?;
    let master = calendar
        .components
        .iter()
        .filter(|c| c.name != "VTIMEZONE")
        .find(|c| c.property("RECURRENCE-ID").is_none());
    let Some(master) = master else {
        return Ok(false);
    };
    charge(budget, master.properties.len().saturating_mul(3))?;
    let start = master
        .property("DTSTART")
        .or_else(|| master.property("DUE"));
    Ok(start.is_some_and(|p| matches!(p.date_or_date_time(), Ok(DateOrDateTime::Date(_)))))
}

/// Refuses with `CALDAV:valid-calendar-object-resource` the components
/// `items` (each with its recurrence key) of an object whose
/// `RECURRENCE-ID`s are not all of the [`Form`] of the master's
/// `DTSTART` (or `DUE`, without one), or, without a master (or a start
/// that can be read), not all of one form (RFC 5545 §3.8.4.4). Two
/// components that an expansion would take for one instance then have
/// one key, which the callers refuse. The master's start is charged its
/// bytes, and the walk of its properties.
pub(super) fn check_forms<'c>(
    items: impl Iterator<Item = (&'c Component, Key)> + Clone,
    budget: &mut EvalBudget,
) -> Result<(), SchedulingError> {
    let mut form = match items.clone().find(|(_, key)| key.is_none()) {
        Some((master, _)) => {
            let start = master
                .property("DTSTART")
                .or_else(|| master.property("DUE"));
            charge(
                budget,
                start
                    .map_or(0, property_size)
                    .saturating_add(master.properties.len()),
            )?;
            start
                .and_then(|p| p.date_or_date_time().ok())
                .map(|v| Form::of(&v))
        }
        None => None,
    };
    for key in items.filter_map(|(_, key)| key) {
        if *form.get_or_insert(key.form()) != key.form() {
            return Err(SchedulingError::Precondition(
                VALID_CALENDAR_OBJECT_RESOURCE,
            ));
        }
    }
    Ok(())
}

/// The components other than `VTIMEZONE` of `calendar`, by recurrence
/// key, refused as [`keyed`] refuses them (the forms when `check`), and
/// charged as it says.
pub(super) fn by_key<'c>(
    calendar: &'c Component,
    zones: &Zones,
    check: bool,
    budget: &mut EvalBudget,
) -> Result<BTreeMap<Key, &'c Component>, SchedulingError> {
    Ok(keyed(calendar, zones, check, budget)?
        .into_iter()
        .map(|(_, component, key)| (key, component))
        .collect())
}

/// About the memory of an entry of a small ordered map, besides what its
/// key and value hold: the entry and its share of a node.
pub(super) const ENTRY: usize = 64;
