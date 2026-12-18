//! The `CALDAV:calendar-data` of a report request: which parts of the
//! calendar data to return (RFC 4791 §7.6, §9.6).

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use super::matching::TimeRange;
use super::property::CalendarDataType;
use super::xml::{attribute, expect, single, yes_no};
use super::{is_caldav, name};
use crate::content_line::is_name;
use crate::icalendar::LocalDateTime;
use crate::webdav::BodyError;
use crate::webdav::xml::{Element, Name, Node};

/// All of something, or only the listed ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selection<T> {
    /// `CALDAV:allprop` or `CALDAV:allcomp`.
    All,
    /// The listed `CALDAV:prop` or `CALDAV:comp` elements, in order;
    /// none for none.
    Only(Vec<T>),
}

impl<T> Default for Selection<T> {
    /// None of them, as a `CALDAV:comp` without the elements has it.
    fn default() -> Self {
        Self::Only(Vec::new())
    }
}

/// A `CALDAV:prop` in a `CALDAV:comp` (RFC 4791 §9.6.4): a property to
/// return.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PropRequest {
    /// The property name, such as `ATTENDEE`, in upper case.
    pub name: String,
    /// The `novalue` attribute: return the name and parameters of the
    /// property without its value.
    pub novalue: bool,
}

impl PropRequest {
    /// A property with its value; `name` is put in upper case.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            novalue: false,
        }
    }
}

/// A `CALDAV:comp` (RFC 4791 §9.6.1): a component to return, with the
/// properties and subcomponents to return in it.
///
/// The derived `Clone`, `PartialEq`, `Debug` and dropping recurse: a
/// parsed tree is at most [`CalendarDataRequest::MAX_DEPTH`] deep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompRequest {
    /// The component name, such as `VEVENT`, in upper case.
    pub name: String,
    /// The properties to return: `CALDAV:allprop` or `CALDAV:prop`s.
    pub props: Selection<PropRequest>,
    /// The subcomponents to return: `CALDAV:allcomp` or `CALDAV:comp`s.
    pub comps: Selection<CompRequest>,
}

impl CompRequest {
    /// A component with all its properties and subcomponents; `name` is
    /// put in upper case.
    pub fn all(name: &str) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            props: Selection::All,
            comps: Selection::All,
        }
    }

    /// The `CALDAV:comp` element.
    pub fn to_element(&self) -> Element {
        let mut element =
            Element::new(name("comp")).with_attribute(Name::local("name"), &*self.name);
        match &self.props {
            Selection::All => element = element.with_child(Element::new(name("allprop"))),
            Selection::Only(props) => {
                for prop in props {
                    let mut child = Element::new(name("prop"))
                        .with_attribute(Name::local("name"), prop.name.as_str());
                    if prop.novalue {
                        child = child.with_attribute(Name::local("novalue"), "yes");
                    }
                    element.children.push(Node::Element(child));
                }
            }
        }
        match &self.comps {
            Selection::All => element = element.with_child(Element::new(name("allcomp"))),
            Selection::Only(comps) => {
                for comp in comps {
                    element.children.push(Node::Element(comp.to_element()));
                }
            }
        }
        element
    }

    /// Reads a `CALDAV:comp` element `depth` levels deep (1 for the
    /// outermost).
    fn read(element: &Element, depth: usize) -> Result<Self, BodyError> {
        if depth > CalendarDataRequest::MAX_DEPTH {
            return Err(BodyError::Invalid("comp"));
        }
        let name = component_name(element, "comp")?;
        let mut props = Vec::new();
        let mut comps = Vec::new();
        let (mut allprop, mut allcomp) = (false, false);
        for child in element.elements() {
            let local = match child.name.namespace.as_deref() {
                Some(super::CALDAV_NAMESPACE) => &*child.name.local,
                _ => continue,
            };
            match local {
                "allprop" if !allprop => allprop = true,
                "allcomp" if !allcomp => allcomp = true,
                "allprop" | "allcomp" => return Err(BodyError::Invalid("comp")),
                "prop" => props.push(PropRequest {
                    name: component_name(child, "prop")?,
                    novalue: yes_no(child, "novalue", false).map_err(BodyError::Invalid)?,
                }),
                "comp" => comps.push(Self::read(child, depth + 1)?),
                _ => {}
            }
        }
        // `allprop | prop*` and `allcomp | comp*`.
        if (allprop && !props.is_empty()) || (allcomp && !comps.is_empty()) {
            return Err(BodyError::Invalid("comp"));
        }
        Ok(Self {
            name,
            props: if allprop {
                Selection::All
            } else {
                Selection::Only(props)
            },
            comps: if allcomp {
                Selection::All
            } else {
                Selection::Only(comps)
            },
        })
    }
}

/// The `name` attribute of `element`, an iCalendar name put in upper case.
fn component_name(element: &Element, what: &'static str) -> Result<String, BodyError> {
    match attribute(element, "name") {
        Some(name) if is_name(name) => Ok(name.to_ascii_uppercase()),
        _ => Err(BodyError::Invalid(what)),
    }
}

/// A time range with both ends, from `start`, inclusive, to `end`,
/// exclusive, read in UTC: the attributes of `CALDAV:expand`,
/// `CALDAV:limit-recurrence-set` and `CALDAV:limit-freebusy-set` (RFC
/// 4791 §9.6.5 to §9.6.7). A parsed interval ends after it starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Interval {
    /// The `start` attribute, a UTC date-time.
    pub start: LocalDateTime,
    /// The `end` attribute, a UTC date-time.
    pub end: LocalDateTime,
}

impl Interval {
    /// An interval, if `end` is after `start`.
    pub fn new(start: LocalDateTime, end: LocalDateTime) -> Option<Self> {
        (end.seconds() > start.seconds()).then_some(Self { start, end })
    }

    /// The interval in seconds of Unix time, as
    /// [`TimeRange::to_range`] gives it.
    pub fn to_range(&self) -> Range<i64> {
        self.start.seconds()..self.end.seconds()
    }

    fn read(element: &Element, what: &'static str) -> Result<Self, BodyError> {
        match TimeRange::read(element) {
            Ok(TimeRange {
                start: Some(start),
                end: Some(end),
            }) => Ok(Self { start, end }),
            _ => Err(BodyError::Invalid(what)),
        }
    }

    fn to_element(self, local: &'static str) -> Element {
        TimeRange {
            start: Some(self.start),
            end: Some(self.end),
        }
        .write(Element::new(name(local)))
    }
}

/// How a request limits the recurrence set it gets back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Recurrence {
    /// `CALDAV:expand` (RFC 4791 §9.6.5): the instances in the interval,
    /// each its own component, in UTC and without recurrence properties.
    Expand(Interval),
    /// `CALDAV:limit-recurrence-set` (RFC 4791 §9.6.6): the master
    /// component and the overridden ones that affect the interval.
    LimitRecurrenceSet(Interval),
}

/// A `CALDAV:calendar-data` element in the `DAV:prop` of a report request
/// (RFC 4791 §9.6): which media type to return the calendar data in, and
/// which parts of it. The default returns the whole calendar object in
/// iCalendar 2.0.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CalendarDataRequest {
    /// The `content-type` and `version` attributes; a server that does
    /// not support them refuses the request with the
    /// [`SUPPORTED_CALENDAR_DATA`](super::condition::SUPPORTED_CALENDAR_DATA)
    /// precondition (§7.8, §7.9).
    pub data_type: CalendarDataType,
    /// `CALDAV:comp`: the components and properties to return; `None` for
    /// all of them.
    pub comp: Option<CompRequest>,
    /// `CALDAV:expand` or `CALDAV:limit-recurrence-set`, which exclude
    /// each other.
    pub recurrence: Option<Recurrence>,
    /// `CALDAV:limit-freebusy-set` (§9.6.7): only the `FREEBUSY` values of
    /// `VFREEBUSY` components that overlap the interval.
    pub limit_freebusy_set: Option<Interval>,
}

impl CalendarDataRequest {
    /// The most nested `CALDAV:comp` levels.
    pub const MAX_DEPTH: usize = 16;

    /// Reads a `CALDAV:calendar-data` element of a request: at most one
    /// `CALDAV:comp`, at most one of `CALDAV:expand` and
    /// `CALDAV:limit-recurrence-set`, at most one
    /// `CALDAV:limit-freebusy-set`, each interval in UTC and ending after
    /// it starts. Other elements are ignored (RFC 4918 §17).
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "calendar-data")?;
        let one = |local| single(element, local).map_err(BodyError::Invalid);
        let comp = match one("comp")? {
            Some(comp) => Some(CompRequest::read(comp, 1)?),
            None => None,
        };
        let recurrence = match (one("expand")?, one("limit-recurrence-set")?) {
            (Some(_), Some(_)) => return Err(BodyError::Invalid("expand")),
            (Some(expand), None) => Some(Recurrence::Expand(Interval::read(expand, "expand")?)),
            (None, Some(limit)) => Some(Recurrence::LimitRecurrenceSet(Interval::read(
                limit,
                "limit-recurrence-set",
            )?)),
            (None, None) => None,
        };
        let limit_freebusy_set = match one("limit-freebusy-set")? {
            Some(limit) => Some(Interval::read(limit, "limit-freebusy-set")?),
            None => None,
        };
        Ok(Self {
            data_type: CalendarDataType::from_attributes(element),
            comp,
            recurrence,
            limit_freebusy_set,
        })
    }

    /// Finds and reads the `CALDAV:calendar-data` element among the
    /// requested properties of a `DAV:prop` element; `None` when it is not
    /// there. More than one is an error.
    pub fn from_prop(prop: &Element) -> Result<Option<Self>, BodyError> {
        let mut found = prop
            .elements()
            .filter(|e| is_caldav(&e.name, "calendar-data"));
        let first = found.next();
        if found.next().is_some() {
            return Err(BodyError::Invalid("calendar-data"));
        }
        first.map(Self::from_element).transpose()
    }

    /// The `CALDAV:calendar-data` element; the default media type is left
    /// out.
    pub fn to_element(&self) -> Element {
        let mut element = self
            .data_type
            .write(Element::new(name("calendar-data")), false);
        if let Some(comp) = &self.comp {
            element = element.with_child(comp.to_element());
        }
        match self.recurrence {
            Some(Recurrence::Expand(interval)) => {
                element = element.with_child(interval.to_element("expand"));
            }
            Some(Recurrence::LimitRecurrenceSet(interval)) => {
                element = element.with_child(interval.to_element("limit-recurrence-set"));
            }
            None => {}
        }
        if let Some(interval) = self.limit_freebusy_set {
            element = element.with_child(interval.to_element("limit-freebusy-set"));
        }
        element
    }
}
