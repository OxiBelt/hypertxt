//! What the organizer and attendee sides share: the comparison of
//! components, the reschedule test of RFC 6638 §3.2.8, and the building
//! of iTIP messages (RFC 5546).

use alloc::string::String;
use alloc::vec::Vec;

use super::key::{Zones, instance_keys, rdate_keys};
use super::object::Addresses;
use super::param::{ItipMethod, SENT_SEQUENCE, strip_schedule_parameters};
use super::scheduler::SchedulingError;
use crate::caldav::EvalBudget;
use crate::icalendar::{
    Component, DateOrDateTime, DateTime, Duration, LocalDateTime, Parameter, Property, Zone,
};

/// The properties that comparisons leave out: those a server or client
/// stamps (`DTSTAMP`, `LAST-MODIFIED`, `CREATED`) and `SEQUENCE`, which the
/// server raises itself.
const STAMPS: [&str; 4] = ["DTSTAMP", "LAST-MODIFIED", "CREATED", "SEQUENCE"];

/// What a comparison of components leaves out.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Ignore<'a> {
    /// `EXDATE`, compared apart.
    pub(super) exdate: bool,
    /// The `PARTSTAT` parameters, for changes of participation only.
    pub(super) partstat: bool,
    /// What the attendee with these addresses may change (RFC 6638
    /// §3.2.2.1): `TRANSP`, `PERCENT-COMPLETE`, `COMPLETED`, the `X-`
    /// properties and their own `PARTSTAT`.
    pub(super) attendee: Option<&'a Addresses>,
    /// The times and recurrence (and `RECURRENCE-ID`), for a new override
    /// compared with its master.
    pub(super) times: bool,
}

/// The properties that an attendee may change freely (§3.2.2.1), besides
/// the `X-` properties.
const FREE: [&str; 3] = ["TRANSP", "PERCENT-COMPLETE", "COMPLETED"];

/// The times and recurrence of a component.
const RECURRENCE: [&str; 7] = [
    "DTSTART",
    "DTEND",
    "DURATION",
    "DUE",
    "RRULE",
    "RDATE",
    "RECURRENCE-ID",
];

impl Ignore<'_> {
    /// Whether the comparison leaves `property` out.
    fn skips(&self, property: &Property) -> bool {
        let name = property.name.as_str();
        STAMPS.contains(&name)
            || (self.exdate && name == "EXDATE")
            || (self.attendee.is_some() && (FREE.contains(&name) || name.starts_with("X-")))
            || (self.times && RECURRENCE.contains(&name))
    }

    /// Whether the comparison leaves out the `PARTSTAT` of `property`.
    fn skips_partstat(&self, property: &Property) -> bool {
        self.partstat
            || (property.name == "ATTENDEE"
                && self.attendee.is_some_and(|a| a.contains(&property.value)))
    }
}

/// Charges `steps` steps to `budget`.
pub(super) fn charge(budget: &mut EvalBudget, steps: usize) -> Result<(), SchedulingError> {
    budget.charge(steps, 0).map_err(SchedulingError::from)
}

/// Gives back to `budget` the `bytes` of memory charged for data that is
/// freed again.
pub(super) fn release(budget: &mut EvalBudget, bytes: usize) {
    budget.release(bytes);
}

/// The canonical text of a property: its name, its parameters sorted
/// (without the scheduling ones, and without `PARTSTAT` when asked) and
/// its value.
fn property_text(property: &Property, ignore_partstat: bool) -> String {
    let mut parameters: Vec<String> = property
        .parameters
        .iter()
        .filter(|p| {
            !p.name.starts_with("SCHEDULE-")
                && !p.name.eq_ignore_ascii_case(SENT_SEQUENCE)
                && !(ignore_partstat && p.name == "PARTSTAT")
        })
        .map(|p| {
            let mut text = p.name.to_ascii_uppercase();
            text.push('=');
            text.push_str(&p.values.join(","));
            text
        })
        .collect();
    parameters.sort();
    let mut text = property.name.to_ascii_uppercase();
    for parameter in parameters {
        text.push(';');
        text.push_str(&parameter);
    }
    text.push(':');
    text.push_str(&property.value);
    text
}

/// The canonical form of a component: the texts of its properties and of
/// its subcomponents other than `VALARM`, sorted, and the memory charged
/// for them.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Canonical {
    texts: Vec<String>,
    bytes: usize,
}

impl Canonical {
    /// The canonical form of `component` without what `ignore` leaves
    /// out, charged before it is made: a step for each property looked
    /// at, and the bytes of the texts (at most those of the properties),
    /// as steps and as memory.
    pub(super) fn of(
        component: &Component,
        ignore: Ignore<'_>,
        budget: &mut EvalBudget,
    ) -> Result<Self, SchedulingError> {
        const EACH: usize = size_of::<String>() + ALLOCATION;
        charge(budget, component.properties.len())?;
        let kept = |p: &&Property| !ignore.skips(p);
        let children = |c: &&Component| c.name != "VALARM";
        let bytes = component
            .properties
            .iter()
            .filter(kept)
            .map(|p| property_size(p).saturating_add(EACH))
            .chain(
                component
                    .components
                    .iter()
                    .filter(children)
                    .map(|c| text_size(c).saturating_add(EACH)),
            )
            .fold(ALLOCATION, usize::saturating_add);
        // Made, then sorted: each text read about twice.
        budget.charge(bytes.saturating_mul(2), bytes)?;
        let mut texts = Vec::new();
        for property in component.properties.iter().filter(kept) {
            texts.push(property_text(property, ignore.skips_partstat(property)));
        }
        for child in component.components.iter().filter(children) {
            texts.push(child.to_text().unwrap_or_default());
        }
        texts.sort_unstable();
        Ok(Self { texts, bytes })
    }

    /// Gives back to `budget` the memory charged for the texts.
    pub(super) fn release(self, budget: &mut EvalBudget) {
        release(budget, self.bytes);
    }

    /// Whether `self` and `other` hold the same texts.
    pub(super) fn same(&self, other: &Self) -> bool {
        self.texts == other.texts
    }
}

/// Whether `a` and `b` hold the same data, but for what `ignore` and the
/// stamps leave out, the order of properties and parameters, the
/// scheduling parameters and the `VALARM`s. The texts compared are
/// charged, and their memory given back once compared.
pub(super) fn same_content(
    a: &Component,
    b: &Component,
    ignore: Ignore<'_>,
    budget: &mut EvalBudget,
) -> Result<bool, SchedulingError> {
    let a = Canonical::of(a, ignore, budget)?;
    let b = Canonical::of(b, ignore, budget)?;
    let same = a.same(&b);
    a.release(budget);
    b.release(budget);
    Ok(same)
}

/// The canonical texts of the properties `name` of `component`, sorted.
fn texts(component: &Component, name: &str) -> Vec<String> {
    let mut texts: Vec<String> = component
        .properties_named(name)
        .map(|p| property_text(p, false))
        .collect();
    texts.sort_unstable();
    texts
}

/// The properties that [`date_change`] reads.
const DATED: [&str; 8] = [
    "DTSTART", "DTEND", "DURATION", "DUE", "RRULE", "RDATE", "EXDATE", "STATUS",
];

/// How the times of a component changed.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct DateChange {
    /// The change reschedules the component (RFC 6638 §3.2.8): a change
    /// of `DTSTART`, `DTEND`, `DURATION`, `DUE` or `RRULE` ([`moved`]),
    /// an `RDATE` value added, or an `EXDATE` value taken away. A changed
    /// rule that only drops instances counts, as telling that apart takes
    /// an expansion. Times, `RDATE` and `EXDATE` values compare by the
    /// instant or day they name
    /// ([`InstanceKey`](super::key::InstanceKey)), not as written.
    pub(super) rescheduled: bool,
    /// The change raises the `SEQUENCE` (RFC 5546 §2.1.4): one that
    /// reschedules, any change of `RDATE` or `EXDATE`, or of `STATUS`.
    pub(super) significant: bool,
    /// The `EXDATE` values are the same.
    pub(super) same_exdates: bool,
    /// The `EXDATE` values of `old` are all kept.
    pub(super) exdates_kept: bool,
}

/// How the times of `old` (in the zones `old_zones`) changed in `new`
/// (in `new_zones`), charged the bytes of the properties it reads before
/// it reads them, and the memory of the values it holds, given back
/// once compared.
pub(super) fn date_change(
    old: &Component,
    old_zones: &Zones,
    new: &Component,
    new_zones: &Zones,
    budget: &mut EvalBudget,
) -> Result<DateChange, SchedulingError> {
    let dated = |c: &Component| -> usize {
        c.properties
            .iter()
            .filter(|p| DATED.contains(&p.name.as_str()))
            .map(property_size)
            .fold(0, usize::saturating_add)
    };
    charge(
        budget,
        dated(old)
            .saturating_add(dated(new))
            .saturating_add(old.properties.len())
            .saturating_add(new.properties.len()),
    )?;
    let old_ex = instance_keys(old, "EXDATE", old_zones, budget)?;
    let new_ex = instance_keys(new, "EXDATE", new_zones, budget)?;
    let old_rd = rdate_keys(old, old_zones, budget)?;
    let new_rd = rdate_keys(new, new_zones, budget)?;
    let exdates_kept = old_ex.is_subset(&new_ex);
    let rescheduled = moved(old, old_zones, new, new_zones, budget)?
        || !new_rd.is_subset(&old_rd)
        || !exdates_kept;
    let same_exdates = old_ex == new_ex;
    let significant = rescheduled
        || old_rd != new_rd
        || !same_exdates
        || texts(old, "STATUS") != texts(new, "STATUS");
    for set in [old_ex, new_ex] {
        set.release(budget);
    }
    for set in [old_rd, new_rd] {
        set.release(budget);
    }
    Ok(DateChange {
        rescheduled,
        significant,
        same_exdates,
        exdates_kept,
    })
}

/// Whether the times or the rule of `old` (in `old_zones`) changed in
/// `new` (in `new_zones`): `RRULE` as written; `DTSTART`, `DTEND` and
/// `DUE` by the instant (or day) they name ([`InstanceKey`]), in the
/// same zone too for a `DTSTART` with a rule, which repeats on its zone's
/// clock; `DURATION` by value. A value that cannot be read compares as
/// written. The conversions are charged; the bytes read were.
///
/// [`InstanceKey`]: super::key::InstanceKey
fn moved(
    old: &Component,
    old_zones: &Zones,
    new: &Component,
    new_zones: &Zones,
    budget: &mut EvalBudget,
) -> Result<bool, SchedulingError> {
    if texts(old, "RRULE") != texts(new, "RRULE") {
        return Ok(true);
    }
    let ruled = old.property("RRULE").is_some();
    if !durations(old).eq(durations(new)) {
        return Ok(true);
    }
    let mut a = old_zones.reader(budget);
    let mut b = new_zones.reader(budget);
    let mut moved = false;
    for name in ["DTSTART", "DTEND", "DUE"] {
        let (mut x, mut y) = (old.properties_named(name), new.properties_named(name));
        while !moved {
            let (p, q) = match (x.next(), y.next()) {
                (None, None) => break,
                (Some(p), Some(q)) => (p, q),
                _ => {
                    moved = true;
                    break;
                }
            };
            moved = match (p.date_or_date_time(), q.date_or_date_time()) {
                (Ok(v), Ok(w)) => {
                    let zoned = |v: &DateOrDateTime| match v {
                        DateOrDateTime::DateTime(at) => Some(at.zone.clone()),
                        DateOrDateTime::Date(_) => None,
                    };
                    a.key(&v)? != b.key(&w)?
                        || (ruled && name == "DTSTART" && zoned(&v) != zoned(&w))
                }
                _ => property_text(p, false) != property_text(q, false),
            };
        }
    }
    a.done(budget)?;
    b.done(budget)?;
    Ok(moved)
}

/// The `DURATION`s of `component` by value, or as written when one
/// cannot be read.
fn durations(component: &Component) -> impl Iterator<Item = Result<Duration, &str>> {
    component
        .properties_named("DURATION")
        .map(|p| p.duration().map_err(|_| p.value.trim()))
}

/// The `SEQUENCE` of a component, 0 without one or for one that is not a
/// number.
pub(super) fn sequence(component: &Component) -> i64 {
    component
        .property("SEQUENCE")
        .and_then(|p| p.value.trim().parse().ok())
        .unwrap_or(0)
}

/// Replaces the properties `name` of `component` with one holding
/// `value`, at the place of the first.
pub(super) fn set_property(component: &mut Component, name: &str, value: impl Into<String>) {
    let property = Property::new(name, value);
    match component
        .properties
        .iter()
        .position(|p| p.name.eq_ignore_ascii_case(name))
    {
        Some(at) => {
            component.properties[at] = property;
            let mut seen = 0;
            component.properties.retain(|p| {
                if p.name.eq_ignore_ascii_case(name) {
                    seen += 1;
                    seen == 1
                } else {
                    true
                }
            });
        }
        None => component.properties.push(property),
    }
}

/// A date-time in UTC, as written.
pub(super) fn utc_text(value: LocalDateTime) -> String {
    alloc::format!("{}", DateTime::utc(value))
}

/// The `VCALENDAR` of a message of `method` about `source`: `VERSION`,
/// `PRODID`, `CALSCALE` if `source` has one, `METHOD`, and the
/// `VTIMEZONE`s of `source`, which the components may refer to.
pub(super) fn message_calendar(source: &Component, method: ItipMethod, prodid: &str) -> Component {
    let mut calendar = Component::new("VCALENDAR")
        .with_property(Property::new("VERSION", "2.0"))
        .with_property(Property::text_property("PRODID", prodid));
    if let Some(scale) = source.property("CALSCALE") {
        calendar.properties.push(scale.clone());
    }
    calendar
        .properties
        .push(Property::new("METHOD", method.as_str()));
    calendar.components.extend(
        source
            .components
            .iter()
            .filter(|c| c.name == "VTIMEZONE")
            .cloned(),
    );
    calendar
}

/// `component` as a message carries it: without `VALARM`s, without the
/// scheduling parameters on `ORGANIZER` and `ATTENDEE` (RFC 6638 §7),
/// stamped at `now` (§3.2.5).
pub(super) fn clean(component: &Component, now: LocalDateTime) -> Component {
    let mut out = Component::new(&component.name);
    for property in &component.properties {
        let mut property = property.clone();
        if property.name == "ORGANIZER" || property.name == "ATTENDEE" {
            strip_schedule_parameters(&mut property);
        }
        out.properties.push(property);
    }
    set_property(&mut out, "DTSTAMP", utc_text(now));
    out.components.extend(
        component
            .components
            .iter()
            .filter(|c| c.name != "VALARM")
            .cloned(),
    );
    out
}

/// The bytes of `property` as a message writes it, about: its name,
/// parameters and value. Reading a property is charged a step for each.
pub(super) fn property_size(property: &Property) -> usize {
    let parameters = property
        .parameters
        .iter()
        .map(|p| {
            let values = p.values.iter().map(|v| v.len() + 3).sum::<usize>();
            p.name.len().saturating_add(values)
        })
        .fold(0, usize::saturating_add);
    property
        .name
        .len()
        .saturating_add(parameters)
        .saturating_add(property.value.len())
        .saturating_add(3)
}

/// The least that one allocation takes, its header included, with the
/// usual allocators: 32 bytes on 64-bit targets.
pub(super) const ALLOCATION: usize = 4 * size_of::<usize>();

/// About the memory that a [`Property`] takes besides its text: itself
/// (72 bytes on 64-bit targets) and the allocations of its name and
/// value, 136 bytes. A tiny property such as `X-A:1` takes about this,
/// many times its text.
pub(super) const PROPERTY_OVERHEAD: usize = size_of::<Property>() + 2 * ALLOCATION;

/// About the memory that a [`Parameter`] takes besides its text: itself
/// (48 bytes), its name and the buffer of its values, 112 bytes.
pub(super) const PARAMETER_OVERHEAD: usize = size_of::<Parameter>() + 2 * ALLOCATION;

/// About the memory of each value of a parameter besides its text: its
/// `String` and allocation, 56 bytes.
pub(super) const VALUE_OVERHEAD: usize = size_of::<String>() + ALLOCATION;

/// About the memory that a [`Component`] takes besides its properties
/// and subcomponents: itself (72 bytes) and the allocations of its name
/// and of the buffers of its properties and subcomponents, 168 bytes.
pub(super) const COMPONENT_OVERHEAD: usize = size_of::<Component>() + 3 * ALLOCATION;

/// About the bytes in memory of a copy of `property`: its text
/// ([`property_size`]) and the overheads of the property, its
/// parameters and their values.
pub(super) fn property_memory(property: &Property) -> usize {
    let parameters = property
        .parameters
        .iter()
        .map(|p| {
            VALUE_OVERHEAD
                .saturating_mul(p.values.len())
                .saturating_add(PARAMETER_OVERHEAD)
        })
        .fold(0, usize::saturating_add);
    property_size(property)
        .saturating_add(PROPERTY_OVERHEAD)
        .saturating_add(parameters)
}

/// About the bytes in memory of a copy of `component` and its
/// subcomponents ([`property_memory`], [`COMPONENT_OVERHEAD`]), walked
/// without recursion. It is more than the bytes that a message writes:
/// what a copy or a message costs is the memory it takes.
pub(super) fn size(component: &Component) -> usize {
    let mut size: usize = 0;
    let mut stack = alloc::vec![component];
    while let Some(component) = stack.pop() {
        size = size
            .saturating_add(component.name.len())
            .saturating_add(COMPONENT_OVERHEAD);
        for property in &component.properties {
            size = size.saturating_add(property_memory(property));
        }
        stack.extend(&component.components);
    }
    size
}

/// About the bytes of the text of `component` and its subcomponents
/// ([`property_size`]), walked without recursion: what reading it costs.
pub(super) fn text_size(component: &Component) -> usize {
    let mut size: usize = 0;
    let mut stack = alloc::vec![component];
    while let Some(component) = stack.pop() {
        size = size.saturating_add(component.name.len().saturating_mul(2) + 12);
        for property in &component.properties {
            size = size.saturating_add(property_size(property));
        }
        stack.extend(&component.components);
    }
    size
}

/// About the bytes of the `VCALENDAR` that [`message_calendar`] makes of
/// `source`: its own properties and the `VTIMEZONE`s of `source`.
pub(super) fn message_calendar_size(source: &Component, prodid: &str) -> usize {
    let zones = source
        .components
        .iter()
        .filter(|c| c.name == "VTIMEZONE")
        .map(size)
        .fold(0, usize::saturating_add);
    let scale = source.property("CALSCALE").map_or(0, property_memory);
    // VERSION, PRODID and METHOD, with the PRODID escaped at most twice.
    let own = PROPERTY_OVERHEAD
        .saturating_mul(3)
        .saturating_add(prodid.len().saturating_mul(2))
        .saturating_add(48);
    zones
        .saturating_add(scale)
        .saturating_add(own)
        .saturating_add(COMPONENT_OVERHEAD)
}

/// Charges `bytes` of data that a message, or the stored object, is to
/// hold, as [`size`] counts them: a step for each 32 bytes (at least 4
/// for each property, about the time of its allocations) and the bytes
/// from the output.
pub(super) fn charge_bytes(budget: &mut EvalBudget, bytes: usize) -> Result<(), SchedulingError> {
    budget
        .charge(bytes / 32, bytes)
        .map_err(SchedulingError::from)
}

/// The `RECURRENCE-ID` of the instance that the value `value` of an
/// `EXDATE` (or `RDATE`) `property` names, with its `TZID` and `VALUE`.
pub(super) fn recurrence_id(property: &Property, value: &str) -> Property {
    let mut id = Property::new("RECURRENCE-ID", value.trim());
    for name in ["TZID", "VALUE"] {
        if let Some(parameter) = property.parameter(name) {
            id.parameters.push(parameter.clone());
        }
    }
    id
}

/// What the times of an instance of a master are made from, found in one
/// walk of its properties: its `DURATION`, or its `DTSTART` and `DTEND`
/// (or `DUE`).
pub(super) struct Times<'c> {
    duration: Option<&'c Property>,
    start: Option<&'c Property>,
    end: Option<&'c Property>,
    due: Option<&'c Property>,
}

impl<'c> Times<'c> {
    /// The times of `master`, a step charged for each property walked.
    pub(super) fn of(
        master: &'c Component,
        budget: &mut EvalBudget,
    ) -> Result<Self, SchedulingError> {
        charge(budget, master.properties.len())?;
        let mut times = Self {
            duration: None,
            start: None,
            end: None,
            due: None,
        };
        for property in &master.properties {
            let slot = match property.name.as_str() {
                "DURATION" => &mut times.duration,
                "DTSTART" => &mut times.start,
                "DTEND" => &mut times.end,
                "DUE" => &mut times.due,
                _ => continue,
            };
            slot.get_or_insert(property);
        }
        Ok(times)
    }

    /// About the bytes in memory of the times of an instance whose
    /// `RECURRENCE-ID` takes `id` bytes.
    pub(super) fn memory(&self, id: usize) -> usize {
        id.saturating_add(self.duration.map_or(id, property_memory))
    }

    /// The times of the instance that starts at `id`, a `RECURRENCE-ID`:
    /// `DTSTART`, and `DTEND` moved by the length of the master (on the
    /// wall clock, when both are in one zone), or the master's
    /// `DURATION`. Only `DTSTART` when the length cannot be read.
    pub(super) fn of_instance(&self, id: &Property) -> Vec<Property> {
        let mut start = id.clone();
        start.name = String::from("DTSTART");
        let mut out = alloc::vec![start];
        if let Some(duration) = self.duration {
            out.push(duration.clone());
            return out;
        }
        let length = (|| {
            let begin = self.start?.date_or_date_time().ok()?;
            let end_property = self.end.or(self.due)?;
            let end = end_property.date_or_date_time().ok()?;
            let at = id.date_or_date_time().ok()?;
            let moved = match (&begin, &end, &at) {
                (DateOrDateTime::Date(b), DateOrDateTime::Date(e), DateOrDateTime::Date(a)) => {
                    let days = e.days() - b.days();
                    let date = crate::icalendar::Date::from_days(a.days().checked_add(days)?)?;
                    alloc::format!("{date}")
                }
                (
                    DateOrDateTime::DateTime(b),
                    DateOrDateTime::DateTime(e),
                    DateOrDateTime::DateTime(a),
                ) if b.zone == e.zone => {
                    let length = e.local.seconds() - b.local.seconds();
                    let local =
                        LocalDateTime::from_seconds(a.local.seconds().checked_add(length)?)?;
                    let zone: Zone = a.zone.clone();
                    alloc::format!("{}", DateTime { local, zone })
                }
                _ => return None,
            };
            let mut property = Property::new(&end_property.name, moved);
            for parameter in &id.parameters {
                property.parameters.push(Parameter::clone(parameter));
            }
            Some(property)
        })();
        out.extend(length);
        out
    }
}

/// Whether `incoming`, a component of a message, is older than `before`,
/// the stored component that it would change (RFC 5546 §2.1.5): a lower
/// `SEQUENCE`, or the same and an earlier `DTSTAMP` (both in UTC).
pub(super) fn older(incoming: &Component, before: &Component) -> bool {
    Stamps::of(incoming).older(Stamps::of(before))
}

/// What a component is ordered by (RFC 5546 §2.1.5): its `SEQUENCE` and
/// its `DTSTAMP` in seconds, if it reads as a UTC date-time.
#[derive(Clone, Copy, Debug)]
pub(super) struct Stamps {
    sequence: i64,
    stamp: Option<i64>,
}

impl Stamps {
    pub(super) fn of(component: &Component) -> Self {
        Self {
            sequence: sequence(component),
            stamp: stamp(component),
        }
    }

    /// Whether `self`, of a component of a message, is older than
    /// `before`, of the stored component that it would change.
    pub(super) fn older(self, before: Self) -> bool {
        let (a, b) = (self.sequence, before.sequence);
        a < b || (a == b && matches!((self.stamp, before.stamp), (Some(x), Some(y)) if x < y))
    }
}

/// The `DTSTAMP` of `component` in seconds, if it reads as a UTC
/// date-time.
fn stamp(component: &Component) -> Option<i64> {
    match component.property("DTSTAMP")?.date_or_date_time().ok()? {
        DateOrDateTime::DateTime(at) if at.zone == Zone::Utc => Some(at.local.seconds()),
        _ => None,
    }
}
