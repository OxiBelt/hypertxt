//! The request bodies of `MKCALENDAR` and of the CalDAV reports (RFC 4791
//! §5.3.1, §7.8 to §7.10, §9).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::condition::VALID_FILTER;
use super::data::CalendarDataRequest;
use super::filter::{Filter, InvalidFilter};
use super::matching::TimeRange;
use super::name;
use super::property::CALENDAR_DATA;
use super::xml::{expect, parse_root, required, single, trim};
use crate::icalendar::{self, Component, TimeZone};
use crate::webdav::body::{href, hrefs, with_language};
use crate::webdav::xml::{Element, Limits, Name, Node};
use crate::webdav::{BodyError, PropFind, PropStat};

/// Whether a body holds only whitespace, which means no body.
fn is_blank(body: &[u8]) -> bool {
    body.iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
}

/// A `MKCALENDAR` request body, `CALDAV:mkcalendar` (RFC 4791 §5.3.1,
/// §9.2): the properties to set on the new calendar collection, in
/// order, all or none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MkCalendar {
    /// The property elements of `DAV:set`, each named as the property
    /// and holding its value, with the `xml:lang` in scope for it (RFC
    /// 4918 §4.3), such as `DAV:displayname`,
    /// [`CALENDAR_DESCRIPTION`](super::property::CALENDAR_DESCRIPTION),
    /// [`SUPPORTED_CALENDAR_COMPONENT_SET`](super::property::SUPPORTED_CALENDAR_COMPONENT_SET)
    /// and [`CALENDAR_TIMEZONE`](super::property::CALENDAR_TIMEZONE),
    /// whose value a server checks with [`parse_timezone`] (the
    /// [`VALID_CALENDAR_DATA`](super::condition::VALID_CALENDAR_DATA)
    /// precondition).
    pub properties: Vec<Element>,
}

impl MkCalendar {
    /// Parses a request body. A request without a body (or with only
    /// whitespace) sets no property.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        if is_blank(body) {
            return Ok(Self::default());
        }
        Self::from_element(&parse_root(body, limits, "mkcalendar")?)
    }

    /// Reads a `CALDAV:mkcalendar` element: one `DAV:set` holding one
    /// `DAV:prop`.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "mkcalendar")?;
        let set = crate::webdav::body::required(element, "set")?;
        let prop = crate::webdav::body::required(set, "prop")?;
        Ok(Self {
            properties: prop
                .elements()
                .map(|p| with_language(p, &[element, set, prop]))
                .collect(),
        })
    }

    /// The `CALDAV:mkcalendar` element.
    pub fn to_element(&self) -> Element {
        let mut prop = Element::new(Name::dav("prop"));
        for property in &self.properties {
            prop.children.push(Node::Element(property.clone()));
        }
        Element::new(name("mkcalendar")).with_child(Element::new(Name::dav("set")).with_child(prop))
    }

    /// The property element named `name`, if the request sets it.
    pub fn property(&self, name: &Name) -> Option<&Element> {
        self.properties.iter().find(|p| p.name == *name)
    }
}

/// A `CALDAV:mkcalendar-response` body (RFC 4791 §5.3.1, §9.3), which a
/// server may send with 201 (Created). Its content is `ANY`; the
/// `DAV:propstat`s it holds, as for the extended `MKCOL` of RFC 5689, are
/// read, and other elements ignored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MkCalendarResponse {
    /// The status of the properties that the request set.
    pub propstats: Vec<PropStat>,
}

impl MkCalendarResponse {
    /// Parses a response body.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "mkcalendar-response")?)
    }

    /// Reads a `CALDAV:mkcalendar-response` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "mkcalendar-response")?;
        Ok(Self {
            propstats: element
                .elements()
                .filter(|e| e.name.is_dav("propstat"))
                .map(PropStat::from_element)
                .collect::<Result<_, _>>()?,
        })
    }

    /// The `CALDAV:mkcalendar-response` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(name("mkcalendar-response"));
        for propstat in &self.propstats {
            element.children.push(Node::Element(propstat.to_element()));
        }
        element
    }
}

/// Reads the `(DAV:allprop | DAV:propname | DAV:prop)?` of a report and
/// the `CALDAV:calendar-data` among the properties of `DAV:prop`.
fn read_properties(
    element: &Element,
) -> Result<(Option<PropFind>, Option<CalendarDataRequest>), BodyError> {
    let mut found = None;
    let mut calendar_data = None;
    for child in element.elements() {
        let kind = match &child.name {
            n if n.is_dav("propname") => PropFind::PropName,
            n if n.is_dav("allprop") => PropFind::AllProp {
                include: Vec::new(),
            },
            n if n.is_dav("prop") => {
                calendar_data = CalendarDataRequest::from_prop(child)?;
                PropFind::Prop(child.elements().map(|e| e.name.clone()).collect())
            }
            _ => continue,
        };
        if found.replace(kind).is_some() {
            return Err(BodyError::Invalid("prop"));
        }
    }
    Ok((found, calendar_data))
}

/// Adds the properties of a report to `root`. In `DAV:prop`, the
/// `CALDAV:calendar-data` name is written as `calendar_data`, which is
/// added when the names lack it.
fn write_properties(
    mut root: Element,
    properties: Option<&PropFind>,
    calendar_data: Option<&CalendarDataRequest>,
) -> Element {
    let names: &[Name] = match properties {
        Some(PropFind::PropName) => {
            return root.with_child(Element::new(Name::dav("propname")));
        }
        Some(PropFind::AllProp { .. }) => {
            return root.with_child(Element::new(Name::dav("allprop")));
        }
        Some(PropFind::Prop(names)) => names,
        None if calendar_data.is_some() => &[],
        None => return root,
    };
    let mut prop = Element::new(Name::dav("prop"));
    let mut data_written = false;
    for property in names {
        let element = match calendar_data {
            Some(data) if *property == CALENDAR_DATA && !data_written => {
                data_written = true;
                data.to_element()
            }
            _ => Element::new(property.clone()),
        };
        prop.children.push(Node::Element(element));
    }
    if let (Some(data), false) = (calendar_data, data_written) {
        prop.children.push(Node::Element(data.to_element()));
    }
    root.children.push(Node::Element(prop));
    root
}

/// Why a `CALDAV:calendar-query` request body was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryError {
    /// The body is malformed: 400 (Bad Request).
    Body(BodyError),
    /// The `CALDAV:filter` is not valid: 403 (Forbidden) with the
    /// [`VALID_FILTER`] precondition (RFC 4791 §7.8).
    Filter(InvalidFilter),
}

impl QueryError {
    /// The precondition a server reports in a `DAV:error` body: for an
    /// invalid filter, [`VALID_FILTER`].
    pub fn condition(&self) -> Option<Name> {
        match self {
            Self::Body(_) => None,
            Self::Filter(_) => Some(VALID_FILTER),
        }
    }
}

impl From<BodyError> for QueryError {
    fn from(error: BodyError) -> Self {
        Self::Body(error)
    }
}

impl From<InvalidFilter> for QueryError {
    fn from(error: InvalidFilter) -> Self {
        Self::Filter(error)
    }
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Body(error) => error.fmt(f),
            Self::Filter(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for QueryError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Body(error) => Some(error),
            Self::Filter(error) => Some(error),
        }
    }
}

/// A `CALDAV:calendar-query` report request (RFC 4791 §7.8, §9.5): the
/// calendar object resources that match a filter, with the properties
/// and calendar data to return for each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarQuery {
    /// `DAV:allprop`, `DAV:propname` or `DAV:prop`; `None` when the
    /// request names none.
    pub properties: Option<PropFind>,
    /// The `CALDAV:calendar-data` among the properties of `DAV:prop`, if
    /// any: which calendar data to return. It is written only inside a
    /// `DAV:prop` ([`PropFind::Prop`], or a new one when `properties` is
    /// `None`), so other combinations do not read back the same.
    pub calendar_data: Option<CalendarDataRequest>,
    /// `CALDAV:filter`.
    pub filter: Filter,
    /// `CALDAV:timezone` (§9.8): an iCalendar object with one `VTIMEZONE`
    /// for floating times and dates, as written; [`zone`](Self::zone)
    /// reads it.
    pub timezone: Option<String>,
}

impl CalendarQuery {
    /// Parses a report request body whose root is `CALDAV:calendar-query`.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, QueryError> {
        Self::from_element(&parse_root(body, limits, "calendar-query")?)
    }

    /// Reads a `CALDAV:calendar-query` element: at most one of
    /// `DAV:allprop`, `DAV:propname` and `DAV:prop`, one `CALDAV:filter`
    /// and at most one `CALDAV:timezone`; other elements are ignored (RFC
    /// 4918 §17). An invalid filter is a [`QueryError::Filter`].
    pub fn from_element(element: &Element) -> Result<Self, QueryError> {
        expect(element, "calendar-query")?;
        let (properties, calendar_data) = read_properties(element)?;
        let filter = required(element, "filter").map_err(BodyError::Invalid)?;
        let timezone = single(element, "timezone").map_err(BodyError::Invalid)?;
        Ok(Self {
            properties,
            calendar_data,
            filter: Filter::from_element(filter)?,
            timezone: timezone.map(Element::text),
        })
    }

    /// The `CALDAV:calendar-query` element.
    pub fn to_element(&self) -> Element {
        let mut root = write_properties(
            Element::new(name("calendar-query")),
            self.properties.as_ref(),
            self.calendar_data.as_ref(),
        )
        .with_child(self.filter.to_element());
        if let Some(timezone) = &self.timezone {
            root = root.with_child(Element::new(name("timezone")).with_text(timezone.as_str()));
        }
        root
    }

    /// The time zone of the request, read with [`parse_timezone`];
    /// `None` without a `CALDAV:timezone`.
    pub fn zone(&self, limits: &icalendar::Limits) -> Result<Option<TimeZone>, InvalidTimezone> {
        self.timezone
            .as_deref()
            .map(|text| parse_timezone(text, limits))
            .transpose()
    }
}

/// A `CALDAV:calendar-multiget` report request (RFC 4791 §7.9, §9.10):
/// the properties and calendar data of the listed resources.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarMultiget {
    /// `DAV:allprop`, `DAV:propname` or `DAV:prop`; `None` when the
    /// request names none.
    pub properties: Option<PropFind>,
    /// The `CALDAV:calendar-data` among the properties of `DAV:prop`.
    pub calendar_data: Option<CalendarDataRequest>,
    /// The `DAV:href`s of the resources, in order; at least one.
    pub hrefs: Vec<String>,
}

impl CalendarMultiget {
    /// Parses a report request body whose root is
    /// `CALDAV:calendar-multiget`.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "calendar-multiget")?)
    }

    /// Reads a `CALDAV:calendar-multiget` element: at most one of
    /// `DAV:allprop`, `DAV:propname` and `DAV:prop`, and one non-empty
    /// `DAV:href` or more.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "calendar-multiget")?;
        let (properties, calendar_data) = read_properties(element)?;
        let hrefs = hrefs(element);
        if hrefs.is_empty() || hrefs.iter().any(String::is_empty) {
            return Err(BodyError::Invalid("href"));
        }
        Ok(Self {
            properties,
            calendar_data,
            hrefs,
        })
    }

    /// The `CALDAV:calendar-multiget` element.
    pub fn to_element(&self) -> Element {
        let mut root = write_properties(
            Element::new(name("calendar-multiget")),
            self.properties.as_ref(),
            self.calendar_data.as_ref(),
        );
        for uri in &self.hrefs {
            root = root.with_child(href(uri.as_str()));
        }
        root
    }
}

/// A `CALDAV:free-busy-query` report request (RFC 4791 §7.10, §9.11):
/// the busy time of the targeted calendar data in a time range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeBusyQuery {
    /// The `CALDAV:time-range`.
    pub time_range: TimeRange,
}

impl FreeBusyQuery {
    /// Parses a report request body whose root is
    /// `CALDAV:free-busy-query`.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "free-busy-query")?)
    }

    /// Reads a `CALDAV:free-busy-query` element: exactly one
    /// `CALDAV:time-range`, valid as RFC 4791 §9.9 has it (UTC, at least
    /// one end, the end after the start); an invalid one is
    /// [`BodyError::Invalid`], since this report has no precondition for
    /// it.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "free-busy-query")?;
        let range = required(element, "time-range").map_err(BodyError::Invalid)?;
        Ok(Self {
            time_range: TimeRange::read(range).map_err(BodyError::Invalid)?,
        })
    }

    /// The `CALDAV:free-busy-query` element.
    pub fn to_element(&self) -> Element {
        Element::new(name("free-busy-query")).with_child(self.time_range.to_element())
    }
}

/// The text of a `CALDAV:timezone` or `CALDAV:calendar-timezone` is not
/// an iCalendar object with a single valid `VTIMEZONE`: a server reports
/// the [`VALID_CALENDAR_DATA`](super::condition::VALID_CALENDAR_DATA)
/// precondition (RFC 4791 §5.2.10, §5.3.1, §7.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidTimezone;

impl fmt::Display for InvalidTimezone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not an iCalendar object with a single valid VTIMEZONE")
    }
}

impl core::error::Error for InvalidTimezone {}

/// Reads the time zone of a `CALDAV:timezone` element (RFC 4791 §9.8) or
/// a `CALDAV:calendar-timezone` property (§5.2.2): one `VCALENDAR`, with
/// the whitespace around it ignored, whose only component is a
/// `VTIMEZONE` that [`TimeZone::from_component`] reads.
pub fn parse_timezone(text: &str, limits: &icalendar::Limits) -> Result<TimeZone, InvalidTimezone> {
    let calendar = Component::parse(trim(text).as_bytes(), limits).map_err(|_| InvalidTimezone)?;
    match calendar.components.as_slice() {
        [zone] if calendar.name == "VCALENDAR" && zone.name == "VTIMEZONE" => {
            TimeZone::from_component(zone).map_err(|_| InvalidTimezone)
        }
        _ => Err(InvalidTimezone),
    }
}
