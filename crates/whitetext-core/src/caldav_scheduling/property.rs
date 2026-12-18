//! The WebDAV properties of CalDAV scheduling (RFC 6638 §2.1.1, §2.2.1,
//! §2.4, §9) and their typed values.
//!
//! The constants name the properties; the types and functions read a
//! property element, as a [`PropStat`](crate::webdav::PropStat) holds it,
//! and build one. RFC 6638 has servers leave all of them out of
//! `DAV:allprop` answers.

use alloc::string::String;
use alloc::vec::Vec;

use super::header::ScheduleTag;
use crate::caldav::{is_caldav, name};
use crate::webdav::BodyError;
use crate::webdav::body::{href, hrefs, single, value_text};
use crate::webdav::xml::{Element, Name, Node};

/// `CALDAV:schedule-outbox-URL` (RFC 6638 §2.1.1), on a principal: its
/// scheduling Outbox collection, read with [`href_property`]. Without
/// it, the calendar user cannot send scheduling messages.
pub const SCHEDULE_OUTBOX_URL: Name = name("schedule-outbox-URL");
/// `CALDAV:schedule-inbox-URL` (RFC 6638 §2.2.1), on a principal: its
/// scheduling Inbox collection, read with [`href_property`]. Without it,
/// the calendar user receives no scheduling messages.
pub const SCHEDULE_INBOX_URL: Name = name("schedule-inbox-URL");
/// `CALDAV:calendar-user-address-set` (RFC 6638 §2.4.1), on a principal:
/// its calendar user addresses, read with [`calendar_user_address_set`]
/// into the [`Addresses`](super::Addresses) of the owner of its
/// calendars.
pub const CALENDAR_USER_ADDRESS_SET: Name = name("calendar-user-address-set");
/// `CALDAV:calendar-user-type` (RFC 6638 §2.4.2), on a principal, read as
/// [`CalendarUserType`].
pub const CALENDAR_USER_TYPE: Name = name("calendar-user-type");
/// `CALDAV:schedule-calendar-transp` (RFC 6638 §9.1), on a calendar
/// collection, read as [`ScheduleCalendarTransp`].
pub const SCHEDULE_CALENDAR_TRANSP: Name = name("schedule-calendar-transp");
/// `CALDAV:schedule-default-calendar-URL` (RFC 6638 §9.2), on a
/// scheduling Inbox collection: the calendar where new scheduling object
/// resources go, read with [`schedule_default_calendar_url`].
pub const SCHEDULE_DEFAULT_CALENDAR_URL: Name = name("schedule-default-calendar-URL");
/// `CALDAV:schedule-tag` (RFC 6638 §9.3), on a scheduling object resource,
/// read with [`schedule_tag`]; protected.
pub const SCHEDULE_TAG: Name = name("schedule-tag");

fn expect_name(element: &Element, expected: &Name, what: &'static str) -> Result<(), BodyError> {
    if element.name == *expected {
        Ok(())
    } else {
        Err(BodyError::Invalid(what))
    }
}

/// Reads a property holding one `DAV:href` ([`SCHEDULE_INBOX_URL`],
/// [`SCHEDULE_OUTBOX_URL`]): its URL.
pub fn href_property(element: &Element) -> Result<String, BodyError> {
    let found = single(element, "href")?;
    found.map(value_text).ok_or(BodyError::Invalid("href"))
}

/// A property element named `property` holding one `DAV:href`.
pub fn href_property_element(property: Name, uri: &str) -> Element {
    Element::new(property).with_child(href(uri))
}

/// Reads `CALDAV:calendar-user-address-set` (RFC 6638 §2.4.1): the
/// addresses of its `DAV:href`s, in order, none or more.
pub fn calendar_user_address_set(element: &Element) -> Result<Vec<String>, BodyError> {
    expect_name(
        element,
        &CALENDAR_USER_ADDRESS_SET,
        "calendar-user-address-set",
    )?;
    Ok(hrefs(element))
}

/// The `CALDAV:calendar-user-address-set` property element for
/// `addresses`.
pub fn calendar_user_address_set_element<S: AsRef<str>>(addresses: &[S]) -> Element {
    let mut element = Element::new(CALENDAR_USER_ADDRESS_SET);
    for address in addresses {
        element.children.push(Node::Element(href(address.as_ref())));
    }
    element
}

/// Reads `CALDAV:schedule-default-calendar-URL` (RFC 6638 §9.2): its
/// `DAV:href`, if it has one; none means no default calendar.
pub fn schedule_default_calendar_url(element: &Element) -> Result<Option<String>, BodyError> {
    expect_name(
        element,
        &SCHEDULE_DEFAULT_CALENDAR_URL,
        "schedule-default-calendar-URL",
    )?;
    Ok(single(element, "href")?.map(value_text))
}

/// The `CALDAV:schedule-default-calendar-URL` property element, empty
/// without a calendar.
pub fn schedule_default_calendar_url_element(uri: Option<&str>) -> Element {
    let element = Element::new(SCHEDULE_DEFAULT_CALENDAR_URL);
    match uri {
        Some(uri) => element.with_child(href(uri)),
        None => element,
    }
}

/// Reads `CALDAV:schedule-tag` (RFC 6638 §9.3): a quoted tag, without the
/// whitespace around it.
pub fn schedule_tag(element: &Element) -> Result<ScheduleTag, BodyError> {
    expect_name(element, &SCHEDULE_TAG, "schedule-tag")?;
    ScheduleTag::parse(element.text().as_bytes()).map_err(|_| BodyError::Invalid("schedule-tag"))
}

/// The `CALDAV:schedule-tag` property element.
pub fn schedule_tag_element(tag: &ScheduleTag) -> Element {
    Element::new(SCHEDULE_TAG).with_text(alloc::format!("{tag}"))
}

/// The value of `CALDAV:calendar-user-type` (RFC 6638 §2.4.2), that of
/// the iCalendar `CUTYPE` parameter (RFC 5545 §3.2.3).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CalendarUserType {
    /// `INDIVIDUAL`, a person.
    Individual,
    /// `GROUP`.
    Group,
    /// `RESOURCE`, such as a projector.
    Resource,
    /// `ROOM`.
    Room,
    /// `UNKNOWN`.
    Unknown,
    /// An `x-name` or `iana-token`, kept in upper case.
    Other(String),
}

impl CalendarUserType {
    /// The type of a value, compared without regard to case; `None` for
    /// one that is not a name (letters, digits and `-`).
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'));
        if value.is_empty()
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        let upper = value.to_ascii_uppercase();
        Some(match upper.as_str() {
            "INDIVIDUAL" => Self::Individual,
            "GROUP" => Self::Group,
            "RESOURCE" => Self::Resource,
            "ROOM" => Self::Room,
            "UNKNOWN" => Self::Unknown,
            _ => Self::Other(upper),
        })
    }

    /// The value.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Individual => "INDIVIDUAL",
            Self::Group => "GROUP",
            Self::Resource => "RESOURCE",
            Self::Room => "ROOM",
            Self::Unknown => "UNKNOWN",
            Self::Other(value) => value,
        }
    }

    /// Reads the property element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect_name(element, &CALENDAR_USER_TYPE, "calendar-user-type")?;
        Self::parse(&element.text()).ok_or(BodyError::Invalid("calendar-user-type"))
    }

    /// The property element.
    pub fn to_element(&self) -> Element {
        Element::new(CALENDAR_USER_TYPE).with_text(self.as_str())
    }
}

/// The value of `CALDAV:schedule-calendar-transp` (RFC 6638 §9.1):
/// whether the objects of a calendar collection count in its owner's
/// busy time. Without the property, a collection is
/// [`Opaque`](Self::Opaque), the [`Default`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ScheduleCalendarTransp {
    /// `CALDAV:opaque`: they count (as their own `TRANSP` and `STATUS`
    /// allow).
    #[default]
    Opaque,
    /// `CALDAV:transparent`: they do not.
    Transparent,
}

impl ScheduleCalendarTransp {
    /// Reads the property element: exactly one of `CALDAV:opaque` and
    /// `CALDAV:transparent`, other elements ignored.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect_name(
            element,
            &SCHEDULE_CALENDAR_TRANSP,
            "schedule-calendar-transp",
        )?;
        let mut found = None;
        for child in element.elements() {
            let value = if is_caldav(&child.name, "opaque") {
                Self::Opaque
            } else if is_caldav(&child.name, "transparent") {
                Self::Transparent
            } else {
                continue;
            };
            if found.replace(value).is_some() {
                return Err(BodyError::Invalid("schedule-calendar-transp"));
            }
        }
        found.ok_or(BodyError::Invalid("schedule-calendar-transp"))
    }

    /// The property element.
    pub fn to_element(self) -> Element {
        let value = match self {
            Self::Opaque => "opaque",
            Self::Transparent => "transparent",
        };
        Element::new(SCHEDULE_CALENDAR_TRANSP).with_child(Element::new(name(value)))
    }
}
