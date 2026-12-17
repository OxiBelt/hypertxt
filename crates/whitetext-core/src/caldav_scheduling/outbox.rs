//! Busy time requests: a `VFREEBUSY` with `METHOD:REQUEST` posted to a
//! scheduling Outbox (RFC 6638 §5, RFC 5546 §3.3.2), and its answers.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use super::condition::{VALID_ORGANIZER, VALID_SCHEDULING_MESSAGE};
use super::object::{Addresses, address_key};
use super::param::{ItipMethod, ItipStatus, strip_schedule_parameters};
use super::property::ScheduleCalendarTransp;
use super::response::RecipientResponse;
use super::scheduler::{Limits, SchedulingError};
use crate::caldav::condition::{MAX_ATTENDEES_PER_INSTANCE, VALID_CALENDAR_DATA};
use crate::caldav::{CalendarData, EvalBudget, EvalError, FreeBusy, TimeRange};
use crate::icalendar::{self, Component, DateTime, LocalDateTime, Property, Timezones, Zone};

/// A busy time request (RFC 5546 §3.3.2), the body of a `POST` to a
/// scheduling Outbox (RFC 6638 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeBusyRequest {
    /// The `UID`, which the replies repeat.
    pub uid: String,
    /// The `ORGANIZER`, who asks.
    pub organizer: Property,
    /// The `ATTENDEE`s, whose busy time is asked for, in order, each
    /// address once ([`address_key`]): the first of those that repeat it.
    pub attendees: Vec<Property>,
    /// The time range, from `DTSTART` to `DTEND`, in UTC.
    pub range: TimeRange,
    /// The `DTSTAMP`.
    pub dtstamp: LocalDateTime,
}

fn invalid() -> SchedulingError {
    SchedulingError::Precondition(VALID_SCHEDULING_MESSAGE)
}

/// The only property `name` of `component`; `Err` without one or with
/// more.
fn one<'c>(component: &'c Component, name: &'c str) -> Result<&'c Property, SchedulingError> {
    let mut found = component.properties_named(name);
    match (found.next(), found.next()) {
        (Some(property), None) => Ok(property),
        _ => Err(invalid()),
    }
}

/// The UTC date-time of `property`.
fn utc(property: &Property) -> Result<LocalDateTime, SchedulingError> {
    match DateTime::parse(property.value.trim(), None) {
        Ok(DateTime {
            local,
            zone: Zone::Utc,
        }) if property
            .parameter_value("VALUE")
            .is_none_or(|v| v.eq_ignore_ascii_case("DATE-TIME")) =>
        {
            Ok(local)
        }
        _ => Err(invalid()),
    }
}

impl FreeBusyRequest {
    /// Parses the body of the `POST` (`text/calendar`):
    /// `CALDAV:valid-calendar-data` when it is not one iCalendar object,
    /// otherwise as [`from_calendar`](Self::from_calendar).
    pub fn parse(
        body: &[u8],
        parse_limits: &icalendar::Limits,
        limits: &Limits,
    ) -> Result<Self, SchedulingError> {
        let calendar = Component::parse(body, parse_limits)
            .map_err(|_| SchedulingError::Precondition(VALID_CALENDAR_DATA))?;
        Self::from_calendar(&calendar, limits)
    }

    /// Reads a busy time request, refusing with
    /// `CALDAV:valid-scheduling-message` (400) what RFC 5546 §3.3.2 does
    /// not allow: a `METHOD` other than `REQUEST`; other than one
    /// `VFREEBUSY`, or a `VEVENT`, `VTODO`, `VJOURNAL` or `VTIMEZONE`
    /// beside it; in the `VFREEBUSY`, no `ATTENDEE`, other than one
    /// `DTSTART`, `DTEND`, `DTSTAMP`, `ORGANIZER` or `UID`, times not in
    /// UTC or a `DTEND` not after `DTSTART`, or a `FREEBUSY`, `DURATION`,
    /// `REQUEST-STATUS` or `URL`. More than [`Limits::max_attendees`]
    /// attendees (each address counted once) is
    /// `CALDAV:max-attendees-per-instance` (403).
    pub fn from_calendar(calendar: &Component, limits: &Limits) -> Result<Self, SchedulingError> {
        let method = one(calendar, "METHOD")?;
        if calendar.name != "VCALENDAR"
            || ItipMethod::parse(&method.value) != Some(ItipMethod::Request)
        {
            return Err(invalid());
        }
        let mut freebusy = None;
        for component in &calendar.components {
            match component.name.as_str() {
                "VFREEBUSY" if freebusy.is_none() => freebusy = Some(component),
                "VFREEBUSY" | "VEVENT" | "VTODO" | "VJOURNAL" | "VTIMEZONE" => {
                    return Err(invalid());
                }
                _ => {}
            }
        }
        let freebusy = freebusy.ok_or_else(invalid)?;
        for name in ["FREEBUSY", "DURATION", "REQUEST-STATUS", "URL"] {
            if freebusy.property(name).is_some() {
                return Err(invalid());
            }
        }
        let start = utc(one(freebusy, "DTSTART")?)?;
        let end = utc(one(freebusy, "DTEND")?)?;
        let range = TimeRange::new(Some(start), Some(end))
            .filter(|_| end > start)
            .ok_or_else(invalid)?;
        let dtstamp = utc(one(freebusy, "DTSTAMP")?)?;
        let mut attendees = Vec::new();
        let mut seen = BTreeSet::new();
        for attendee in freebusy.properties_named("ATTENDEE") {
            if !seen.insert(address_key(&attendee.value)) {
                continue;
            }
            if attendees.len() >= limits.max_attendees {
                return Err(SchedulingError::Precondition(MAX_ATTENDEES_PER_INSTANCE));
            }
            attendees.push(attendee.clone());
        }
        if attendees.is_empty() {
            return Err(invalid());
        }
        Ok(Self {
            uid: one(freebusy, "UID")?.value.clone(),
            organizer: one(freebusy, "ORGANIZER")?.clone(),
            attendees,
            range,
            dtstamp,
        })
    }

    /// Checks that the `ORGANIZER` is one of the addresses of the Outbox's
    /// owner, `owner`: `CALDAV:valid-organizer` (403) otherwise (RFC 6638
    /// §5.2.2, §11.3 item 1).
    pub fn check_organizer(&self, owner: &Addresses) -> Result<(), SchedulingError> {
        if owner.contains(&self.organizer.value) {
            Ok(())
        } else {
            Err(SchedulingError::Precondition(VALID_ORGANIZER))
        }
    }

    /// The busy time of a recipient in the range: of `objects`, the
    /// calendar objects of the recipient's calendars with the zones to
    /// read them and the `CALDAV:schedule-calendar-transp` of their
    /// collection, those of transparent collections left out (RFC 6638
    /// §9.1), each read as [`FreeBusy::add`] does within `budget`.
    pub fn busy_time<'c>(
        &self,
        objects: impl IntoIterator<Item = (&'c Component, &'c Timezones, ScheduleCalendarTransp)>,
        budget: &mut EvalBudget,
    ) -> Result<FreeBusy, EvalError> {
        let mut busy = FreeBusy::new(self.range);
        for (object, zones, transp) in objects {
            if transp == ScheduleCalendarTransp::Opaque {
                busy.add(object, zones, budget)?;
            }
        }
        Ok(busy)
    }

    /// The reply of `attendee` (RFC 5546 §3.3.3): a `VCALENDAR` with
    /// `METHOD:REPLY` and a `VFREEBUSY` with the `UID`, `DTSTAMP`, the
    /// range, `ORGANIZER`, the attendee and the busy periods of `busy`.
    pub fn reply(
        &self,
        attendee: &Property,
        busy: &FreeBusy,
        prodid: &str,
        dtstamp: LocalDateTime,
    ) -> Component {
        let mut component = busy.to_component(dtstamp);
        let mut organizer = self.organizer.clone();
        strip_schedule_parameters(&mut organizer);
        let mut attendee = attendee.clone();
        strip_schedule_parameters(&mut attendee);
        component
            .properties
            .splice(0..0, [Property::new("UID", self.uid.as_str())]);
        let at = component
            .properties
            .iter()
            .rposition(|p| p.name != "FREEBUSY")
            .map_or(0, |i| i + 1);
        component.properties.splice(at..at, [organizer, attendee]);
        Component::new("VCALENDAR")
            .with_property(Property::new("VERSION", "2.0"))
            .with_property(Property::text_property("PRODID", prodid))
            .with_property(Property::new("METHOD", ItipMethod::Reply.as_str()))
            .with_component(component)
    }

    /// The `CALDAV:response` for `attendee`: with the [`reply`](Self::reply)
    /// and `2.0;Success` when its busy time is known, or the status that
    /// tells why not, such as [`ItipStatus::INVALID_USER`] for an address
    /// that is not a calendar user of the server, as in RFC 6638 Appendix
    /// B.5, or [`ItipStatus::NO_AUTHORITY`] when the requester lacks the
    /// `CALDAV:schedule-query-freebusy` privilege on the recipient's Inbox
    /// (§11.3 item 3).
    pub fn response(
        &self,
        attendee: &Property,
        busy: Result<&FreeBusy, ItipStatus>,
        prodid: &str,
        dtstamp: LocalDateTime,
    ) -> RecipientResponse {
        match busy {
            Ok(busy) => {
                let calendar = self.reply(attendee, busy, prodid, dtstamp);
                let mut response =
                    RecipientResponse::new(attendee.value.as_str(), ItipStatus::SUCCESS);
                response.calendar_data =
                    Some(CalendarData::new(calendar.to_text().unwrap_or_default()));
                response
            }
            Err(status) => RecipientResponse::new(attendee.value.as_str(), status),
        }
    }
}
