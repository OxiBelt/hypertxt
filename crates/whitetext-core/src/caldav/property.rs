//! The properties of calendar collections and principals (RFC 4791 §5.2,
//! §6.2.1, §7.5.1), their typed values, and the calendar data of a report
//! response (§9.6).
//!
//! The constants name the properties; the types and functions read a
//! property element, as a [`PropStat`] holds it, and build one. RFC 4791
//! has servers leave all of them out of `DAV:allprop` answers.

use alloc::string::String;
use alloc::vec::Vec;

use super::matching::Collation;
use super::name;
use super::xml::{attribute, format_utc, parse_utc, trim};
use crate::icalendar::{self, Component, LocalDateTime, ParseError};
use crate::webdav::xml::{Element, Name, Node, XML_NAMESPACE};
use crate::webdav::{BodyError, PropStat};

/// `CALDAV:calendar-description` (RFC 4791 §5.2.1): a description of the
/// calendar for people, with an `xml:lang`.
pub const CALENDAR_DESCRIPTION: Name = name("calendar-description");
/// `CALDAV:calendar-timezone` (RFC 4791 §5.2.2): an iCalendar object
/// with one `VTIMEZONE`, the zone of floating times and dates in reports
/// ([`parse_timezone`](super::parse_timezone) reads it).
pub const CALENDAR_TIMEZONE: Name = name("calendar-timezone");
/// `CALDAV:supported-calendar-component-set` (RFC 4791 §5.2.3), read as
/// [`SupportedCalendarComponentSet`].
pub const SUPPORTED_CALENDAR_COMPONENT_SET: Name = name("supported-calendar-component-set");
/// `CALDAV:supported-calendar-data` (RFC 4791 §5.2.4), read as
/// [`SupportedCalendarData`].
pub const SUPPORTED_CALENDAR_DATA: Name = name("supported-calendar-data");
/// `CALDAV:max-resource-size` (RFC 4791 §5.2.5): the largest calendar
/// object resource in octets, read with [`positive_integer`].
pub const MAX_RESOURCE_SIZE: Name = name("max-resource-size");
/// `CALDAV:min-date-time` (RFC 4791 §5.2.6): the earliest date-time a
/// calendar object resource may use, read with [`date_time`].
pub const MIN_DATE_TIME: Name = name("min-date-time");
/// `CALDAV:max-date-time` (RFC 4791 §5.2.7): the latest date-time a
/// calendar object resource may use, read with [`date_time`].
pub const MAX_DATE_TIME: Name = name("max-date-time");
/// `CALDAV:max-instances` (RFC 4791 §5.2.8): the most recurrence
/// instances of a calendar object resource, read with
/// [`positive_integer`].
pub const MAX_INSTANCES: Name = name("max-instances");
/// `CALDAV:max-attendees-per-instance` (RFC 4791 §5.2.9): the most
/// `ATTENDEE` properties of an instance, read with [`positive_integer`].
pub const MAX_ATTENDEES_PER_INSTANCE: Name = name("max-attendees-per-instance");
/// `CALDAV:calendar-home-set` (RFC 4791 §6.2.1): the collections that
/// hold a principal's calendars, read with [`calendar_home_set`].
pub const CALENDAR_HOME_SET: Name = name("calendar-home-set");
/// `CALDAV:supported-collation-set` (RFC 4791 §7.5.1), read as
/// [`SupportedCollationSet`].
pub const SUPPORTED_COLLATION_SET: Name = name("supported-collation-set");
/// `CALDAV:calendar-data` (RFC 4791 §9.6): not a property, but requested
/// and returned in `DAV:prop` as one ([`CalendarData`],
/// [`CalendarDataRequest`](super::CalendarDataRequest)).
pub const CALENDAR_DATA: Name = name("calendar-data");

/// Checks that a property element is named `expected`.
fn expect_name(element: &Element, expected: &Name, what: &'static str) -> Result<(), BodyError> {
    if element.name == *expected {
        Ok(())
    } else {
        Err(BodyError::Invalid(what))
    }
}

/// The `name` attribute of a `CALDAV:comp`, put in upper case.
fn comp_name(element: &Element) -> Result<String, BodyError> {
    match attribute(element, "name") {
        Some(name) if crate::content_line::is_name(name) => Ok(name.to_ascii_uppercase()),
        _ => Err(BodyError::Invalid("comp")),
    }
}

fn is_cal(element: &Element, local: &str) -> bool {
    super::is_caldav(&element.name, local)
}

/// The value of `CALDAV:supported-calendar-component-set` (RFC 4791
/// §5.2.3): the component types that the calendar object resources of a
/// collection may hold. Without the property, a server accepts all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupportedCalendarComponentSet {
    /// The component names, such as `VEVENT`, in upper case. `VTIMEZONE`
    /// means objects holding only time zones; they are accepted beside
    /// the other components in any case.
    pub components: Vec<String>,
}

impl SupportedCalendarComponentSet {
    /// A set of `components`, put in upper case.
    pub fn new<'a>(components: impl IntoIterator<Item = &'a str>) -> Self {
        Self {
            components: components
                .into_iter()
                .map(str::to_ascii_uppercase)
                .collect(),
        }
    }

    /// Whether objects of the component type `name` are supported
    /// (compared without regard to case).
    pub fn supports(&self, name: &str) -> bool {
        self.components.iter().any(|c| c.eq_ignore_ascii_case(name))
    }

    /// Reads the property element: at least one `CALDAV:comp` with a
    /// `name`.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect_name(
            element,
            &SUPPORTED_CALENDAR_COMPONENT_SET,
            "supported-calendar-component-set",
        )?;
        let components = element
            .elements()
            .filter(|e| is_cal(e, "comp"))
            .map(comp_name)
            .collect::<Result<Vec<_>, _>>()?;
        if components.is_empty() {
            return Err(BodyError::Invalid("supported-calendar-component-set"));
        }
        Ok(Self { components })
    }

    /// The property element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(SUPPORTED_CALENDAR_COMPONENT_SET);
        for component in &self.components {
            element.children.push(Node::Element(
                Element::new(name("comp")).with_attribute(Name::local("name"), component.as_str()),
            ));
        }
        element
    }
}

/// A media type of calendar data: the `content-type` and `version`
/// attributes of `CALDAV:calendar-data` (RFC 4791 §9.6). The default is
/// iCalendar 2.0, `text/calendar`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CalendarDataType {
    /// The media type, such as `text/calendar`.
    pub content_type: String,
    /// The version, such as `2.0`.
    pub version: String,
}

impl Default for CalendarDataType {
    fn default() -> Self {
        Self::new(icalendar::MEDIA_TYPE, "2.0")
    }
}

impl CalendarDataType {
    /// A media type and version.
    pub fn new(content_type: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            content_type: content_type.into(),
            version: version.into(),
        }
    }

    /// Reads the attributes of a `CALDAV:calendar-data` element, with the
    /// defaults for those it lacks.
    pub fn from_attributes(element: &Element) -> Self {
        let default = Self::default();
        Self {
            content_type: attribute(element, "content-type")
                .map_or(default.content_type, String::from),
            version: attribute(element, "version").map_or(default.version, String::from),
        }
    }

    /// Whether both name the same type: media types compared without
    /// regard to ASCII case, versions exactly.
    pub fn matches(&self, other: &Self) -> bool {
        self.content_type.eq_ignore_ascii_case(&other.content_type) && self.version == other.version
    }

    /// Adds the attributes to `element`; unless `explicit`, those with
    /// their default value, exactly as written, are left out (a media
    /// type in another case is written, so that it reads back the same).
    pub(crate) fn write(&self, mut element: Element, explicit: bool) -> Element {
        let default = Self::default();
        if explicit || self.content_type != default.content_type {
            element =
                element.with_attribute(Name::local("content-type"), self.content_type.as_str());
        }
        if explicit || self.version != default.version {
            element = element.with_attribute(Name::local("version"), self.version.as_str());
        }
        element
    }
}

/// The value of `CALDAV:supported-calendar-data` (RFC 4791 §5.2.4): the
/// media types that a collection accepts for its calendar object
/// resources. Without the property, only iCalendar 2.0 is, as the
/// [`Default`] has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupportedCalendarData {
    /// The media types, in order.
    pub types: Vec<CalendarDataType>,
}

impl Default for SupportedCalendarData {
    fn default() -> Self {
        Self {
            types: alloc::vec![CalendarDataType::default()],
        }
    }
}

impl SupportedCalendarData {
    /// Whether `data_type` is one of the types
    /// ([`CalendarDataType::matches`]).
    pub fn supports(&self, data_type: &CalendarDataType) -> bool {
        self.types.iter().any(|t| t.matches(data_type))
    }

    /// Reads the property element: at least one `CALDAV:calendar-data`.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect_name(element, &SUPPORTED_CALENDAR_DATA, "supported-calendar-data")?;
        let types: Vec<_> = element
            .elements()
            .filter(|e| is_cal(e, "calendar-data"))
            .map(CalendarDataType::from_attributes)
            .collect();
        if types.is_empty() {
            return Err(BodyError::Invalid("supported-calendar-data"));
        }
        Ok(Self { types })
    }

    /// The property element, each type with both attributes.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(SUPPORTED_CALENDAR_DATA);
        for data_type in &self.types {
            element.children.push(Node::Element(
                data_type.write(Element::new(CALENDAR_DATA), true),
            ));
        }
        element
    }
}

/// The value of `CALDAV:supported-collation-set` (RFC 4791 §7.5.1): the
/// collations that text matches may use. Servers must support
/// `i;ascii-casemap` and `i;octet`, which the [`Default`] holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupportedCollationSet {
    /// The collations, in order.
    pub collations: Vec<Collation>,
}

impl Default for SupportedCollationSet {
    fn default() -> Self {
        Self {
            collations: alloc::vec![Collation::AsciiCasemap, Collation::Octet],
        }
    }
}

impl SupportedCollationSet {
    /// Whether `collation` is in the set.
    pub fn supports(&self, collation: &Collation) -> bool {
        self.collations.contains(collation)
    }

    /// Reads the property element: its `CALDAV:supported-collation`s,
    /// none or more.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect_name(element, &SUPPORTED_COLLATION_SET, "supported-collation-set")?;
        Ok(Self {
            collations: element
                .elements()
                .filter(|e| is_cal(e, "supported-collation"))
                .map(|e| Collation::from_id(trim(&e.text())))
                .collect(),
        })
    }

    /// The property element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(SUPPORTED_COLLATION_SET);
        for collation in &self.collations {
            element.children.push(Node::Element(
                Element::new(name("supported-collation")).with_text(collation.as_str()),
            ));
        }
        element
    }
}

/// Reads `CALDAV:calendar-home-set` (RFC 4791 §6.2.1): the URLs of its
/// `DAV:href`s, in order, none or more.
pub fn calendar_home_set(element: &Element) -> Result<Vec<String>, BodyError> {
    expect_name(element, &CALENDAR_HOME_SET, "calendar-home-set")?;
    Ok(crate::webdav::body::hrefs(element))
}

/// The `CALDAV:calendar-home-set` property element for `hrefs`.
pub fn calendar_home_set_element<S: AsRef<str>>(hrefs: &[S]) -> Element {
    let mut element = Element::new(CALENDAR_HOME_SET);
    for uri in hrefs {
        element
            .children
            .push(Node::Element(crate::webdav::body::href(uri.as_ref())));
    }
    element
}

/// Reads a property whose value is an iCalendar date-time in UTC
/// ([`MIN_DATE_TIME`], [`MAX_DATE_TIME`]), without the whitespace around
/// it; the result is the UTC reading.
pub fn date_time(element: &Element) -> Result<LocalDateTime, BodyError> {
    parse_utc(&element.text()).ok_or(BodyError::Invalid("date-time"))
}

/// A property element named `property` holding `value`, a UTC date-time,
/// such as `<C:min-date-time>19000101T000000Z</C:min-date-time>`.
pub fn date_time_element(property: Name, value: LocalDateTime) -> Element {
    Element::new(property).with_text(format_utc(value))
}

/// Reads a property whose value is a positive integer
/// ([`MAX_RESOURCE_SIZE`], [`MAX_INSTANCES`],
/// [`MAX_ATTENDEES_PER_INSTANCE`]), digits only, without the whitespace
/// around them. A value too large for `u64` is read as `u64::MAX`, which
/// no count reaches.
pub fn positive_integer(element: &Element) -> Result<u64, BodyError> {
    let text = element.text();
    let digits = trim(&text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BodyError::Invalid("positive integer"));
    }
    match digits.parse::<u64>() {
        Ok(0) => Err(BodyError::Invalid("positive integer")),
        Ok(n) => Ok(n),
        Err(_) => Ok(u64::MAX),
    }
}

/// A property element named `property` holding `value`.
pub fn positive_integer_element(property: Name, value: u64) -> Element {
    Element::new(property).with_text(alloc::format!("{value}"))
}

/// The `CALDAV:calendar-description` property element, with `xml:lang`
/// when `language` is given (RFC 4791 §5.2.1 asks for one).
pub fn calendar_description_element(text: &str, language: Option<&str>) -> Element {
    let mut element = Element::new(CALENDAR_DESCRIPTION);
    if let Some(language) = language {
        element = element.with_attribute(Name::new(XML_NAMESPACE, "lang"), language);
    }
    element.with_text(text)
}

/// The `CALDAV:calendar-timezone` property element holding `calendar`,
/// an iCalendar object with one `VTIMEZONE`.
pub fn calendar_timezone_element(calendar: &str) -> Element {
    Element::new(CALENDAR_TIMEZONE).with_text(calendar)
}

/// The `CALDAV:calendar-data` of a report response (RFC 4791 §9.6): a
/// calendar object resource, or the parts of it that the request asked
/// for, in a media type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarData {
    /// The `content-type` and `version` attributes.
    pub data_type: CalendarDataType,
    /// The calendar data, as written. XML turns CRLF into LF (§9.6 lets
    /// the CR be left out), so line breaks may be either.
    pub text: String,
}

impl CalendarData {
    /// iCalendar 2.0 data.
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            data_type: CalendarDataType::default(),
            text: text.into(),
        }
    }

    /// Reads a `CALDAV:calendar-data` property element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect_name(element, &CALENDAR_DATA, "calendar-data")?;
        Ok(Self {
            data_type: CalendarDataType::from_attributes(element),
            text: element.text(),
        })
    }

    /// The calendar data among the properties of `propstat`, if any.
    pub fn from_propstat(propstat: &PropStat) -> Option<Self> {
        propstat
            .properties
            .iter()
            .find(|p| p.name == CALENDAR_DATA)
            .and_then(|p| Self::from_element(p).ok())
    }

    /// The `CALDAV:calendar-data` property element; the attributes with
    /// their default value are left out.
    pub fn to_element(&self) -> Element {
        self.data_type
            .write(Element::new(CALENDAR_DATA), false)
            .with_text(self.text.as_str())
    }

    /// Parses the data as one iCalendar object, without the whitespace
    /// around it.
    pub fn component(&self, limits: &icalendar::Limits) -> Result<Component, ParseError> {
        Component::parse(trim(&self.text).as_bytes(), limits)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::super::{Collation, validate_object, xml::parse_utc};
    use super::*;
    use crate::StatusCode;
    use crate::webdav::xml::Limits;
    use crate::webdav::{MultiStatus, Response};

    fn utc(text: &str) -> LocalDateTime {
        parse_utc(text).unwrap()
    }

    #[test]
    fn collection_properties() {
        // RFC 4791 §5.2.4, §5.2.6, §5.2.8, §6.2.1 and §7.5.1 examples.
        let parse =
            |xml: &str| crate::webdav::xml::parse(xml.as_bytes(), &Limits::DEFAULT).unwrap();
        let data = parse(
            "<C:supported-calendar-data xmlns:C='urn:ietf:params:xml:ns:caldav'>\
             <C:calendar-data content-type='text/calendar' version='2.0'/>\
             </C:supported-calendar-data>",
        );
        let data = SupportedCalendarData::from_element(&data).unwrap();
        assert_eq!(data, SupportedCalendarData::default());
        assert!(data.supports(&CalendarDataType::new("TEXT/Calendar", "2.0")));
        assert!(!data.supports(&CalendarDataType::new("text/calendar", "1.0")));
        assert_eq!(
            SupportedCalendarData::from_element(&data.to_element()),
            Ok(data)
        );

        let collations = parse(
            "<C:supported-collation-set xmlns:C='urn:ietf:params:xml:ns:caldav'>\
             <C:supported-collation>i;ascii-casemap</C:supported-collation>\
             <C:supported-collation> i;octet </C:supported-collation>\
             </C:supported-collation-set>",
        );
        let collations = SupportedCollationSet::from_element(&collations).unwrap();
        assert_eq!(collations, SupportedCollationSet::default());
        assert!(!collations.supports(&Collation::from_id("i;unicode-casemap")));
        assert_eq!(Collation::from_id("default"), Collation::AsciiCasemap);
        assert_eq!(
            SupportedCollationSet::from_element(&collations.to_element()),
            Ok(collations)
        );

        let home = parse(
            "<C:calendar-home-set xmlns:D='DAV:' xmlns:C='urn:ietf:params:xml:ns:caldav'>\
             <D:href>http://cal.example.com/home/bernard/calendars/</D:href>\
             </C:calendar-home-set>",
        );
        let hrefs = calendar_home_set(&home).unwrap();
        assert_eq!(hrefs, ["http://cal.example.com/home/bernard/calendars/"]);
        assert_eq!(calendar_home_set_element(&hrefs), home);

        let min = parse(
            "<C:min-date-time xmlns:C='urn:ietf:params:xml:ns:caldav'\
             >19000101T000000Z</C:min-date-time>",
        );
        assert_eq!(date_time(&min), Ok(utc("19000101T000000Z")));
        assert_eq!(
            date_time_element(MIN_DATE_TIME, utc("19000101T000000Z")),
            min
        );
        let floating = date_time_element(MAX_DATE_TIME, utc("19000101T000000Z")).with_text("x");
        assert!(date_time(&floating).is_err());

        let instances =
            parse("<C:max-instances xmlns:C='urn:ietf:params:xml:ns:caldav'>100</C:max-instances>");
        assert_eq!(positive_integer(&instances), Ok(100));
        assert_eq!(positive_integer_element(MAX_INSTANCES, 100), instances);
        for (text, value) in [
            ("0", None),
            ("-1", None),
            ("", None),
            ("1e3", None),
            ("99999999999999999999999", Some(u64::MAX)),
        ] {
            let element = Element::new(MAX_RESOURCE_SIZE).with_text(text);
            assert_eq!(positive_integer(&element).ok(), value, "{text}");
        }

        let set = parse(
            "<C:supported-calendar-component-set xmlns:C='urn:ietf:params:xml:ns:caldav'>\
             <C:comp name='VEVENT'/><C:comp name='VTODO'/></C:supported-calendar-component-set>",
        );
        let set = SupportedCalendarComponentSet::from_element(&set).unwrap();
        assert_eq!(set.components, ["VEVENT", "VTODO"]);
        assert_eq!(
            SupportedCalendarComponentSet::from_element(&set.to_element()),
            Ok(set)
        );
        let empty = Element::new(SUPPORTED_CALENDAR_COMPONENT_SET);
        assert!(SupportedCalendarComponentSet::from_element(&empty).is_err());
        assert!(SupportedCalendarComponentSet::from_element(&home).is_err());

        let description = calendar_description_element("Calendrier", Some("fr-CA"));
        assert_eq!(
            description.attribute(&Name::new(XML_NAMESPACE, "lang")),
            Some("fr-CA")
        );
    }

    #[test]
    fn calendar_data_in_a_response() {
        // The response of RFC 4791 §7.9.1, built and read back.
        let text = "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\n\
            UID:74855313FA803DA593CD579A@example.com\nDTSTART:20060102T150000Z\n\
            END:VEVENT\nEND:VCALENDAR\n";
        let found = CalendarData::new(text);
        let body = MultiStatus {
            responses: vec![
                Response::propstat(
                    String::from("http://cal.example.com/bernard/work/abcd1.ics"),
                    vec![PropStat::new(
                        vec![
                            Element::new(Name::dav("getetag")).with_text("\"fffff-abcd1\""),
                            found.to_element(),
                        ],
                        StatusCode::OK,
                    )],
                ),
                Response::status(
                    vec![String::from("http://cal.example.com/bernard/work/mtg1.ics")],
                    StatusCode::NOT_FOUND,
                ),
            ],
            description: None,
        };
        let xml = body.to_element().unwrap().to_document().unwrap();
        let read = MultiStatus::parse(xml.as_bytes(), &Limits::DEFAULT).unwrap();
        let crate::webdav::Outcome::PropStat(propstats) = &read.responses[0].outcome else {
            panic!("{read:?}");
        };
        let data = CalendarData::from_propstat(&propstats[0]).unwrap();
        assert_eq!(data, found);
        let calendar = data.component(&icalendar::Limits::DEFAULT).unwrap();
        assert_eq!(
            validate_object(&calendar, None).unwrap().uid.as_deref(),
            Some("74855313FA803DA593CD579A@example.com")
        );
        let json = CalendarData {
            data_type: CalendarDataType::new("application/calendar+json", "2.0"),
            text: String::from("[]"),
        };
        assert_eq!(CalendarData::from_element(&json.to_element()), Ok(json));
        assert!(CalendarData::from_element(&Element::new(Name::dav("prop"))).is_err());
    }
}
