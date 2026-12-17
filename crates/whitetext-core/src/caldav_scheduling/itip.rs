//! What the organizer and attendee sides share: the comparison of
//! components, the reschedule test of RFC 6638 §3.2.8, and the building
//! of iTIP messages (RFC 5546).

use alloc::string::String;
use alloc::vec::Vec;

use super::object::date_keys;
use super::param::{ItipMethod, strip_schedule_parameters};
use super::scheduler::SchedulingError;
use crate::caldav::EvalBudget;
use crate::icalendar::{
    Component, DateOrDateTime, DateTime, LocalDateTime, Parameter, Property, Zone,
};

/// The properties that comparisons leave out: those a server or client
/// stamps (`DTSTAMP`, `LAST-MODIFIED`, `CREATED`) and `SEQUENCE`, which the
/// server raises itself.
const STAMPS: [&str; 4] = ["DTSTAMP", "LAST-MODIFIED", "CREATED", "SEQUENCE"];

/// The properties whose change reschedules a component (RFC 6638 §3.2.8),
/// besides `RRULE`, `RDATE` and `EXDATE`.
const TIMES: [&str; 4] = ["DTSTART", "DTEND", "DURATION", "DUE"];

/// What a comparison of components leaves out.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Ignore {
    /// `EXDATE`, compared apart.
    pub(super) exdate: bool,
    /// The `PARTSTAT` parameters, for changes of participation only.
    pub(super) partstat: bool,
}

/// Charges `steps` steps to `budget`.
pub(super) fn charge(budget: &mut EvalBudget, steps: usize) -> Result<(), SchedulingError> {
    budget.charge(steps, 0).map_err(SchedulingError::from)
}

/// The canonical text of a property: its name, its parameters sorted
/// (without the scheduling ones, and without `PARTSTAT` when asked) and
/// its value.
fn property_text(property: &Property, ignore_partstat: bool) -> String {
    let mut parameters: Vec<String> = property
        .parameters
        .iter()
        .filter(|p| !p.name.starts_with("SCHEDULE-") && !(ignore_partstat && p.name == "PARTSTAT"))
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
/// its subcomponents other than `VALARM`, sorted.
fn canonical(
    component: &Component,
    ignore: Ignore,
    budget: &mut EvalBudget,
) -> Result<Vec<String>, SchedulingError> {
    let mut texts = Vec::with_capacity(component.properties.len());
    for property in &component.properties {
        let name = property.name.as_str();
        if STAMPS.contains(&name) || (ignore.exdate && name == "EXDATE") {
            continue;
        }
        let text = property_text(property, ignore.partstat);
        charge(budget, text.len().saturating_add(1))?;
        texts.push(text);
    }
    for child in component.components.iter().filter(|c| c.name != "VALARM") {
        let text = child.to_text().unwrap_or_default();
        charge(budget, text.len().saturating_add(1))?;
        texts.push(text);
    }
    texts.sort_unstable();
    Ok(texts)
}

/// Whether `a` and `b` hold the same data, but for what `ignore` and the
/// stamps leave out, the order of properties and parameters, the
/// scheduling parameters and the `VALARM`s.
pub(super) fn same_content(
    a: &Component,
    b: &Component,
    ignore: Ignore,
    budget: &mut EvalBudget,
) -> Result<bool, SchedulingError> {
    Ok(canonical(a, ignore, budget)? == canonical(b, ignore, budget)?)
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

/// Whether a change from `old` to `new` reschedules the component (RFC
/// 6638 §3.2.8): a change of `DTSTART`, `DTEND`, `DURATION`, `DUE` or
/// `RRULE` (as written), an `RDATE` value added, or an `EXDATE` value
/// taken away. A changed rule that only drops instances counts, as
/// telling that apart takes an expansion.
pub(super) fn rescheduled(old: &Component, new: &Component) -> bool {
    TIMES
        .iter()
        .chain(&["RRULE"])
        .any(|name| texts(old, name) != texts(new, name))
        || !date_keys(new, "RDATE").is_subset(&date_keys(old, "RDATE"))
        || !date_keys(old, "EXDATE").is_subset(&date_keys(new, "EXDATE"))
}

/// Whether a change from `old` to `new` raises the `SEQUENCE` (RFC 5546
/// §2.1.4): one that reschedules, any change of `RDATE` or `EXDATE`, or
/// of `STATUS`.
pub(super) fn significant(old: &Component, new: &Component) -> bool {
    rescheduled(old, new)
        || ["RDATE", "EXDATE", "STATUS"]
            .iter()
            .any(|name| texts(old, name) != texts(new, name))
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

/// Charges the size of a message to the output bytes of `budget`: the
/// names, parameters and values of its components, walked without
/// recursion.
pub(super) fn charge_message(
    budget: &mut EvalBudget,
    calendar: &Component,
) -> Result<(), SchedulingError> {
    let mut size: usize = 0;
    let mut stack = alloc::vec![calendar];
    while let Some(component) = stack.pop() {
        size = size.saturating_add(component.name.len().saturating_mul(2) + 12);
        for property in &component.properties {
            let parameters: usize = property
                .parameters
                .iter()
                .map(|p| p.name.len() + p.values.iter().map(|v| v.len() + 3).sum::<usize>())
                .sum();
            size = size.saturating_add(property.name.len() + parameters + property.value.len() + 3);
        }
        stack.extend(&component.components);
    }
    budget
        .charge(size / 16, size)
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

/// The times of the instance of `master` that starts at `id`, a
/// `RECURRENCE-ID`: `DTSTART`, and `DTEND` moved by the length of the
/// master (on the wall clock, when both are in one zone), or the master's
/// `DURATION`. Only `DTSTART` when the length cannot be read.
pub(super) fn instance_times(master: &Component, id: &Property) -> Vec<Property> {
    let mut start = id.clone();
    start.name = String::from("DTSTART");
    let mut out = alloc::vec![start];
    if let Some(duration) = master.property("DURATION") {
        out.push(duration.clone());
        return out;
    }
    let length = (|| {
        let begin = master.property("DTSTART")?.date_or_date_time().ok()?;
        let end_property = master.property("DTEND").or(master.property("DUE"))?;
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
                let local = LocalDateTime::from_seconds(a.local.seconds().checked_add(length)?)?;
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
