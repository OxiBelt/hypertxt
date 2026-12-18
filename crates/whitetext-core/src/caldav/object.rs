//! The checks of a calendar object resource that a server stores (RFC
//! 4791 §4.1, §5.3.2.1).

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use super::condition::{
    SUPPORTED_CALENDAR_COMPONENT, VALID_CALENDAR_DATA, VALID_CALENDAR_OBJECT_RESOURCE,
};
use super::property::SupportedCalendarComponentSet;
use crate::icalendar::{Component, DateOrDateTime, LocalDateTime, TimeZone, Zone, unescape_text};
use crate::webdav::xml::Name;

/// What [`validate_object`] found out about a calendar object resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectInfo {
    /// The type of its components other than `VTIMEZONE`, such as
    /// `VEVENT`; `VTIMEZONE` for an object that holds only time zones.
    pub component: String,
    /// The `UID` that its components share, which a server keeps unique
    /// in the collection (the [`NO_UID_CONFLICT`] precondition); `None`
    /// for an object that holds only time zones.
    ///
    /// [`NO_UID_CONFLICT`]: super::condition::NO_UID_CONFLICT
    pub uid: Option<String>,
}

/// Checks a calendar object resource against the rules of RFC 4791 §4.1
/// before a server stores it in a calendar collection with `PUT`, `COPY`
/// or `MOVE` (§5.3.2.1), and against the collection's
/// `CALDAV:supported-calendar-component-set`, if it has one. The error is
/// the precondition to report with 403 (Forbidden), the first of these
/// that fails:
///
/// 1. [`VALID_CALENDAR_DATA`]: the object is a `VCALENDAR` with at least
///    one component; each `VTIMEZONE` has one `TZID`, distinct from the
///    others and at most [`TimeZone::MAX_TZID`] bytes long (as
///    [`TimeZone::from_component`] requires); each other component has
///    one `UID` and at most one `RECURRENCE-ID`, a date or date-time.
/// 2. [`VALID_CALENDAR_OBJECT_RESOURCE`]: the object has no `METHOD`
///    property; its components other than `VTIMEZONE` are all of one
///    type and share one `UID`; at most one has no `RECURRENCE-ID` (the
///    master), and no two have the same `RECURRENCE-ID` value as written;
///    and every `TZID` parameter value in the object names one of its
///    `VTIMEZONE`s ("VTIMEZONE components, which MUST be specified for
///    each unique TZID parameter value specified in the iCalendar
///    object"). Overridden instances without their master are allowed.
///    Implicit scheduling (`caldav_scheduling`) refuses more: two
///    `RECURRENCE-ID`s that name one instance in different forms, and
///    one not of the form of the master's `DTSTART` (date, floating or
///    UTC and `TZID`, RFC 5545 §3.8.4.4), which an expansion may take for
///    another override's instance and then cannot expand.
/// 3. [`SUPPORTED_CALENDAR_COMPONENT`]: `supported` lists the type, or
///    `VTIMEZONE` for an object that holds only time zones (§5.2.3).
///
/// Values other than `RECURRENCE-ID`, the properties a component must
/// have besides `UID`, and the `VTIMEZONE`s themselves are not checked;
/// a server may also read the zones with
/// [`Timezones::from_calendar`](crate::icalendar::Timezones::from_calendar)
/// and refuse those it cannot read. Neither are the limits of a
/// collection (size, dates, instances, attendees), nor `UID` conflicts
/// with other resources. A server that knows time zones by reference (RFC
/// 7809) and accepts objects without their `VTIMEZONE`s checks the
/// `TZID`s itself.
pub fn validate_object(
    calendar: &Component,
    supported: Option<&SupportedCalendarComponentSet>,
) -> Result<ObjectInfo, Name> {
    if calendar.name != "VCALENDAR" || calendar.components.is_empty() {
        return Err(VALID_CALENDAR_DATA);
    }
    // 1. Valid data.
    // `TZID` is TEXT (RFC 5545 §3.8.3.1): decoded, it compares with the
    // `TZID` parameter values, which parsing already unquoted.
    let mut tzids: BTreeSet<String> = BTreeSet::new();
    let mut components = Vec::new();
    for component in &calendar.components {
        if component.name == "VTIMEZONE" {
            let tzid = only(component, "TZID")?.ok_or(VALID_CALENDAR_DATA)?;
            let tzid = unescape_text(&tzid.value);
            if tzid.len() > TimeZone::MAX_TZID || !tzids.insert(tzid) {
                return Err(VALID_CALENDAR_DATA);
            }
            continue;
        }
        let uid = only(component, "UID")?.ok_or(VALID_CALENDAR_DATA)?;
        let recurrence_id = match only(component, "RECURRENCE-ID")? {
            Some(property) => Some(
                property
                    .date_or_date_time()
                    .map_err(|_| VALID_CALENDAR_DATA)?,
            ),
            None => None,
        };
        components.push((component.name.as_str(), uid.value.as_str(), recurrence_id));
    }

    // 2. The rules of §4.1.
    if calendar.property("METHOD").is_some() {
        return Err(VALID_CALENDAR_OBJECT_RESOURCE);
    }
    let info = match components.first() {
        None => ObjectInfo {
            component: String::from("VTIMEZONE"),
            uid: None,
        },
        Some(&(kind, uid, _)) => {
            let mut masters = 0;
            let mut recurrence_ids = BTreeSet::new();
            for (other_kind, other_uid, recurrence_id) in &components {
                if *other_kind != kind || *other_uid != uid {
                    return Err(VALID_CALENDAR_OBJECT_RESOURCE);
                }
                let fresh = match recurrence_id {
                    Some(id) => recurrence_ids.insert(key(id)),
                    None => {
                        masters += 1;
                        masters == 1
                    }
                };
                if !fresh {
                    return Err(VALID_CALENDAR_OBJECT_RESOURCE);
                }
            }
            ObjectInfo {
                component: String::from(kind),
                uid: Some(String::from(uid)),
            }
        }
    };
    if !tzids_defined(calendar, &tzids) {
        return Err(VALID_CALENDAR_OBJECT_RESOURCE);
    }

    // 3. The collection's component types.
    if supported.is_some_and(|set| !set.supports(&info.component)) {
        return Err(SUPPORTED_CALENDAR_COMPONENT);
    }
    Ok(info)
}

/// The property `name` of `component`, if it has one; more than one is
/// invalid data.
fn only<'c>(
    component: &'c Component,
    name: &'c str,
) -> Result<Option<&'c crate::icalendar::Property>, Name> {
    let mut found = component.properties_named(name);
    let first = found.next();
    if found.next().is_some() {
        return Err(VALID_CALENDAR_DATA);
    }
    Ok(first)
}

/// Whether every `TZID` parameter value in `calendar`, at any depth, is
/// one of `tzids`. Walks the tree without recursion.
fn tzids_defined(calendar: &Component, tzids: &BTreeSet<String>) -> bool {
    let mut stack = alloc::vec![calendar];
    while let Some(component) = stack.pop() {
        for property in &component.properties {
            for parameter in &property.parameters {
                if parameter.name.eq_ignore_ascii_case("TZID")
                    && parameter
                        .values
                        .iter()
                        .any(|tzid| !tzids.contains(tzid.as_str()))
                {
                    return false;
                }
            }
        }
        stack.extend(&component.components);
    }
    true
}

/// An ordered key of a `RECURRENCE-ID` value that two values share when
/// they are equal.
fn key(value: &DateOrDateTime) -> (LocalDateTime, u8, &str) {
    match value {
        DateOrDateTime::Date(date) => (LocalDateTime::midnight(*date), 0, ""),
        DateOrDateTime::DateTime(date_time) => match &date_time.zone {
            Zone::Floating => (date_time.local, 1, ""),
            Zone::Utc => (date_time.local, 2, ""),
            Zone::Tzid(tzid) => (date_time.local, 3, &**tzid),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::icalendar::Limits;

    fn check(text: &str, supported: Option<&[&str]>) -> Result<ObjectInfo, Name> {
        let calendar = Component::parse(text.as_bytes(), &Limits::DEFAULT).unwrap();
        let set = supported.map(|names| SupportedCalendarComponentSet::new(names.iter().copied()));
        validate_object(&calendar, set.as_ref())
    }

    /// A `VCALENDAR` holding `components`, with `VERSION` and `PRODID`.
    fn calendar(components: &str) -> String {
        alloc::format!(
            "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//x//y//EN\n{components}END:VCALENDAR\n"
        )
    }

    const ZONE: &str = "BEGIN:VTIMEZONE\nTZID:US/Eastern\nBEGIN:STANDARD\n\
        DTSTART:19700101T000000\nTZOFFSETFROM:-0500\nTZOFFSETTO:-0500\n\
        END:STANDARD\nEND:VTIMEZONE\n";

    fn event(uid: &str, extra: &str) -> String {
        alloc::format!(
            "BEGIN:VEVENT\nUID:{uid}\nDTSTAMP:20060206T001102Z\n\
             DTSTART:20060102T100000Z\n{extra}END:VEVENT\n"
        )
    }

    #[test]
    fn decodes_tzid_escapes() {
        let zone = ZONE.replace("US/Eastern", "(UTC-05:00) Eastern\\, US");
        let master = event(
            "3@example.com",
            "DTEND;TZID=\"(UTC-05:00) Eastern, US\":20060102T110000\n",
        );
        let object = calendar(&alloc::format!("{zone}{master}"));
        assert!(check(&object, None).is_ok());
    }

    #[test]
    fn accepts_the_objects_of_rfc_4791() {
        // §5.3.2: one event.
        let one = calendar(&event("20010712T182145Z-123401@example.com", ""));
        assert_eq!(
            check(&one, Some(&["VEVENT", "VTODO"])),
            Ok(ObjectInfo {
                component: String::from("VEVENT"),
                uid: Some(String::from("20010712T182145Z-123401@example.com")),
            })
        );
        // §4.1: a recurring event with an override, its time zone, and
        // overrides without their master.
        let master = event(
            "2@example.com",
            "RRULE:FREQ=WEEKLY\nDTEND;TZID=US/Eastern:20060102T110000\n",
        );
        let override_ = event("2@example.com", "RECURRENCE-ID:20041213T120000Z\n");
        let set = calendar(&alloc::format!("{ZONE}{master}{override_}"));
        assert_eq!(check(&set, None).unwrap().component, "VEVENT");
        let other = event("2@example.com", "RECURRENCE-ID;VALUE=DATE:20041220\n");
        let overrides = calendar(&alloc::format!("{override_}{other}"));
        assert!(check(&overrides, None).is_ok());
        // Time zones alone, where the collection accepts them (§5.2.3).
        let zones = calendar(ZONE);
        assert_eq!(
            check(&zones, None),
            Ok(ObjectInfo {
                component: String::from("VTIMEZONE"),
                uid: None,
            })
        );
        assert_eq!(
            check(&zones, Some(&["VEVENT"])),
            Err(SUPPORTED_CALENDAR_COMPONENT)
        );
        assert!(check(&zones, Some(&["VEVENT", "VTIMEZONE"])).is_ok());
    }

    #[test]
    fn refuses_what_rfc_4791_forbids() {
        let todo = "BEGIN:VTODO\nUID:1@example.com\nEND:VTODO\n";
        let recurring = event("1@example.com", "RRULE:FREQ=DAILY\n");
        for (text, condition) in [
            // Not a calendar, or an empty one.
            (event("1@example.com", ""), VALID_CALENDAR_DATA),
            (calendar(""), VALID_CALENDAR_DATA),
            // No UID, two UIDs, two RECURRENCE-IDs, an invalid one.
            (
                calendar("BEGIN:VEVENT\nDTSTART:20060102T100000Z\nEND:VEVENT\n"),
                VALID_CALENDAR_DATA,
            ),
            (
                calendar(&event("1@example.com", "UID:2@example.com\n")),
                VALID_CALENDAR_DATA,
            ),
            (
                calendar(&event(
                    "1@example.com",
                    "RECURRENCE-ID:20060103T100000Z\nRECURRENCE-ID:20060104T100000Z\n",
                )),
                VALID_CALENDAR_DATA,
            ),
            (
                calendar(&event("1@example.com", "RECURRENCE-ID:tomorrow\n")),
                VALID_CALENDAR_DATA,
            ),
            // Two zones with one TZID, a zone without one.
            (
                calendar(&alloc::format!("{ZONE}{ZONE}")),
                VALID_CALENDAR_DATA,
            ),
            (
                calendar("BEGIN:VTIMEZONE\nEND:VTIMEZONE\n"),
                VALID_CALENDAR_DATA,
            ),
            // A TZID longer than TimeZone::MAX_TZID.
            (
                calendar(&ZONE.replace("US/Eastern", &"Z".repeat(TimeZone::MAX_TZID + 1))),
                VALID_CALENDAR_DATA,
            ),
            // METHOD.
            (
                calendar(&alloc::format!(
                    "METHOD:PUBLISH\n{}",
                    event("1@example.com", "")
                )),
                VALID_CALENDAR_OBJECT_RESOURCE,
            ),
            // Two component types, two UIDs.
            (
                calendar(&alloc::format!("{}{todo}", event("1@example.com", ""))),
                VALID_CALENDAR_OBJECT_RESOURCE,
            ),
            (
                calendar(&alloc::format!(
                    "{}{}",
                    event("1@example.com", ""),
                    event("2@example.com", "")
                )),
                VALID_CALENDAR_OBJECT_RESOURCE,
            ),
            // Two masters, two overrides of one instance.
            (
                calendar(&alloc::format!("{recurring}{recurring}")),
                VALID_CALENDAR_OBJECT_RESOURCE,
            ),
            (
                calendar(&alloc::format!(
                    "{0}{0}",
                    event("1@example.com", "RECURRENCE-ID:20060103T100000Z\n")
                )),
                VALID_CALENDAR_OBJECT_RESOURCE,
            ),
            // A TZID without its VTIMEZONE, also in an alarm.
            (
                calendar(&event(
                    "1@example.com",
                    "DTEND;TZID=Europe/Paris:20060102T120000\n",
                )),
                VALID_CALENDAR_OBJECT_RESOURCE,
            ),
            (
                calendar(&alloc::format!(
                    "{ZONE}{}",
                    event(
                        "1@example.com",
                        "BEGIN:VALARM\nACTION:DISPLAY\n\
                         TRIGGER;VALUE=DATE-TIME;TZID=Other:20060102T090000\nEND:VALARM\n"
                    )
                )),
                VALID_CALENDAR_OBJECT_RESOURCE,
            ),
            // A type the collection does not take.
            (calendar(todo), SUPPORTED_CALENDAR_COMPONENT),
        ] {
            assert_eq!(check(&text, Some(&["VEVENT"])), Err(condition), "{text}");
        }
    }
}
