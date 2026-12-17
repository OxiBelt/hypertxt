//! The `CALDAV:filter` of a `CALDAV:calendar-query` report (RFC 4791
//! §9.7).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::matching::{TextMatch, TimeRange};
use super::name;
use super::xml::{attribute, required, single};
use crate::content_line::is_name;
use crate::webdav::xml::{Element, Name, Node};

/// A `CALDAV:filter` (RFC 4791 §9.7): one `CALDAV:comp-filter`, named
/// `VCALENDAR`, for the calendar object.
///
/// The derived `Clone`, `PartialEq`, `Debug` and dropping recurse: a
/// parsed filter is at most [`MAX_DEPTH`](Self::MAX_DEPTH) component
/// filters deep, and filters built in code should be too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    /// The filter of the calendar object, named `VCALENDAR`.
    pub component: CompFilter,
}

/// A `CALDAV:comp-filter` (RFC 4791 §9.7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompFilter {
    /// The component name, such as `VEVENT`, in upper case.
    pub name: String,
    /// What the component must satisfy.
    pub condition: CompCondition,
}

/// The content of a `CALDAV:comp-filter`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompCondition {
    /// `CALDAV:is-not-defined`: no such component in the scope.
    IsNotDefined,
    /// A component of the name exists in the scope and, for one of them,
    /// all the tests match; with no test, existing is enough.
    Defined {
        /// `CALDAV:time-range`: an instance of the component overlaps it.
        time_range: Option<TimeRange>,
        /// The `CALDAV:prop-filter`s, in order.
        prop_filters: Vec<PropFilter>,
        /// The `CALDAV:comp-filter`s of subcomponents, in order.
        comp_filters: Vec<CompFilter>,
    },
}

/// A `CALDAV:prop-filter` (RFC 4791 §9.7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropFilter {
    /// The property name, such as `ATTENDEE`, in upper case.
    pub name: String,
    /// What the property must satisfy.
    pub condition: PropCondition,
}

/// The content of a `CALDAV:prop-filter`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PropCondition {
    /// `CALDAV:is-not-defined`: no such property in the component.
    IsNotDefined,
    /// A property of the name exists and, for one of them, the test and
    /// all the parameter filters match.
    Defined {
        /// `CALDAV:time-range` or `CALDAV:text-match`, if any.
        test: Option<PropTest>,
        /// The `CALDAV:param-filter`s, in order.
        param_filters: Vec<ParamFilter>,
    },
}

/// The test of a property value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PropTest {
    /// `CALDAV:time-range`: the value, a date, date-time or period,
    /// overlaps the range. RFC 4791 §9.9 defines it for `COMPLETED`,
    /// `CREATED`, `DTEND`, `DTSTAMP`, `DTSTART`, `DUE` and
    /// `LAST-MODIFIED`; it is also accepted on the other properties that
    /// can hold a time (such as `RDATE`, `TRIGGER` or `X-` properties),
    /// an extension that the evaluation gives a meaning.
    TimeRange(TimeRange),
    /// `CALDAV:text-match`: the value matches the text.
    TextMatch(TextMatch),
}

/// A `CALDAV:param-filter` (RFC 4791 §9.7.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamFilter {
    /// The parameter name, such as `PARTSTAT`, in upper case.
    pub name: String,
    /// What the parameter must satisfy.
    pub condition: ParamCondition,
}

/// The content of a `CALDAV:param-filter`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParamCondition {
    /// `CALDAV:is-not-defined`: no such parameter on the property.
    IsNotDefined,
    /// The parameter exists and, with a `CALDAV:text-match`, its value
    /// matches.
    Defined(Option<TextMatch>),
}

/// A `CALDAV:filter` that is well-formed XML but not a valid filter:
/// a server refuses the request with 403 (Forbidden) and the
/// [`VALID_FILTER`](super::condition::VALID_FILTER) precondition (RFC
/// 4791 §7.8).
///
/// Everything wrong inside the `CALDAV:filter` element is reported this
/// way: a missing or repeated element where the grammar of §9.7 has one,
/// a missing or malformed `name`, a `CALDAV:is-not-defined` beside other
/// tests, a time range that is not in UTC, has neither `start` nor `end`
/// or does not end after it starts (§9.9), a top-level filter not named
/// `VCALENDAR`, components that RFC 5545 does not nest that way (such as
/// a `VEVENT` in a `VTODO`), a time range on a component or a property
/// of RFC 5545 that has no time (such as `SUMMARY`), or nesting deeper
/// than [`Filter::MAX_DEPTH`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidFilter {
    what: &'static str,
}

impl InvalidFilter {
    /// The element or attribute that is wrong.
    pub fn what(&self) -> &'static str {
        self.what
    }
}

impl From<&'static str> for InvalidFilter {
    fn from(what: &'static str) -> Self {
        Self { what }
    }
}

impl fmt::Display for InvalidFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid CalDAV filter: {}", self.what)
    }
}

impl core::error::Error for InvalidFilter {}

/// The components of RFC 5545, whose nesting a filter must follow.
const KNOWN: [&str; 9] = [
    "VCALENDAR",
    "VEVENT",
    "VTODO",
    "VJOURNAL",
    "VFREEBUSY",
    "VTIMEZONE",
    "STANDARD",
    "DAYLIGHT",
    "VALARM",
];

/// Whether a `child` component may be in a `parent` one: as RFC 5545
/// §3.4 and §3.6 nest them when both are components it defines; any
/// other nesting, of extension components, is left to the data, except
/// that `VCALENDAR` is only ever at the top.
fn may_nest(parent: &str, child: &str) -> bool {
    if child == "VCALENDAR" {
        return false;
    }
    if !KNOWN.contains(&parent) || !KNOWN.contains(&child) {
        return true;
    }
    matches!(
        (parent, child),
        (
            "VCALENDAR",
            "VEVENT" | "VTODO" | "VJOURNAL" | "VFREEBUSY" | "VTIMEZONE"
        ) | ("VEVENT" | "VTODO", "VALARM")
            | ("VTIMEZONE", "STANDARD" | "DAYLIGHT")
    )
}

/// The components of RFC 5545 that have no time to test against a range
/// (RFC 4791 §9.9 defines the test for the others).
const TIMELESS_COMPONENTS: [&str; 4] = ["VCALENDAR", "VTIMEZONE", "STANDARD", "DAYLIGHT"];

/// The properties of RFC 5545 whose values are never a date, a date-time
/// or a period, so that a time range cannot test them.
const TIMELESS_PROPERTIES: [&str; 34] = [
    "ACTION",
    "ATTACH",
    "ATTENDEE",
    "CALSCALE",
    "CATEGORIES",
    "CLASS",
    "COMMENT",
    "CONTACT",
    "DESCRIPTION",
    "DURATION",
    "GEO",
    "LOCATION",
    "METHOD",
    "ORGANIZER",
    "PERCENT-COMPLETE",
    "PRIORITY",
    "PRODID",
    "RELATED-TO",
    "REPEAT",
    "REQUEST-STATUS",
    "RESOURCES",
    "RRULE",
    "SEQUENCE",
    "STATUS",
    "SUMMARY",
    "TRANSP",
    "TZID",
    "TZNAME",
    "TZOFFSETFROM",
    "TZOFFSETTO",
    "TZURL",
    "UID",
    "URL",
    "VERSION",
];

/// The `name` attribute of a filter element: an iCalendar name (RFC 5545
/// §3.1), put in upper case.
fn filter_name(element: &Element) -> Result<String, &'static str> {
    match attribute(element, "name") {
        Some(name) if is_name(name) => Ok(name.to_ascii_uppercase()),
        _ => Err("name"),
    }
}

fn is_cal(element: &Element, local: &str) -> bool {
    super::is_caldav(&element.name, local)
}

impl Filter {
    /// The most nested `CALDAV:comp-filter` levels, the top-level one
    /// included; RFC 5545 nests components three deep (`VCALENDAR`,
    /// `VEVENT`, `VALARM`).
    pub const MAX_DEPTH: usize = 16;

    /// A filter of calendar objects with `component`.
    pub fn new(component: CompFilter) -> Self {
        Self { component }
    }

    /// Reads a `CALDAV:filter` element (RFC 4791 §9.7). Elements that
    /// CalDAV does not define are ignored (RFC 4918 §17).
    pub fn from_element(element: &Element) -> Result<Self, InvalidFilter> {
        if !is_cal(element, "filter") {
            return Err("filter".into());
        }
        let top = required(element, "comp-filter")?;
        Ok(Self {
            component: read_comp(top, None, 1)?,
        })
    }

    /// The `CALDAV:filter` element.
    pub fn to_element(&self) -> Element {
        Element::new(name("filter")).with_child(self.component.to_element())
    }

    /// The text matches of the filter, of properties and parameters, in
    /// document order: a server checks their collations against those it
    /// supports.
    pub fn text_matches(&self) -> Vec<&TextMatch> {
        let mut found = Vec::new();
        let mut stack = alloc::vec![&self.component];
        while let Some(comp) = stack.pop() {
            let CompCondition::Defined {
                prop_filters,
                comp_filters,
                ..
            } = &comp.condition
            else {
                continue;
            };
            for prop in prop_filters {
                let PropCondition::Defined {
                    test,
                    param_filters,
                } = &prop.condition
                else {
                    continue;
                };
                if let Some(PropTest::TextMatch(text_match)) = test {
                    found.push(text_match);
                }
                for param in param_filters {
                    if let ParamCondition::Defined(Some(text_match)) = &param.condition {
                        found.push(text_match);
                    }
                }
            }
            // In reverse, so that the first is taken next.
            stack.extend(comp_filters.iter().rev());
        }
        found
    }
}

/// Reads a `CALDAV:comp-filter` at `depth` (1 for the top level) in a
/// `parent` component, `None` at the top level.
fn read_comp(
    element: &Element,
    parent: Option<&str>,
    depth: usize,
) -> Result<CompFilter, InvalidFilter> {
    let name = filter_name(element)?;
    let nests = match parent {
        None => name == "VCALENDAR",
        Some(parent) => may_nest(parent, &name),
    };
    if !nests {
        return Err("comp-filter".into());
    }
    if depth > Filter::MAX_DEPTH {
        return Err("depth".into());
    }
    let is_not_defined = single(element, "is-not-defined")?.is_some();
    let time_range = single(element, "time-range")?
        .map(TimeRange::read)
        .transpose()?;
    if time_range.is_some() && TIMELESS_COMPONENTS.contains(&name.as_str()) {
        return Err("time-range".into());
    }
    let mut prop_filters = Vec::new();
    let mut comp_filters = Vec::new();
    for child in element.elements() {
        if is_cal(child, "prop-filter") {
            prop_filters.push(read_prop(child)?);
        } else if is_cal(child, "comp-filter") {
            comp_filters.push(read_comp(child, Some(&name), depth + 1)?);
        }
    }
    let condition = if is_not_defined {
        if time_range.is_some() || !prop_filters.is_empty() || !comp_filters.is_empty() {
            return Err("is-not-defined".into());
        }
        CompCondition::IsNotDefined
    } else {
        CompCondition::Defined {
            time_range,
            prop_filters,
            comp_filters,
        }
    };
    Ok(CompFilter { name, condition })
}

fn read_prop(element: &Element) -> Result<PropFilter, InvalidFilter> {
    let name = filter_name(element)?;
    let is_not_defined = single(element, "is-not-defined")?.is_some();
    let time_range = single(element, "time-range")?;
    let text_match = single(element, "text-match")?;
    let param_filters = element
        .elements()
        .filter(|e| is_cal(e, "param-filter"))
        .map(read_param)
        .collect::<Result<Vec<_>, _>>()?;
    let test = match (time_range, text_match) {
        (Some(_), Some(_)) => return Err("text-match".into()),
        (Some(range), None) => {
            if TIMELESS_PROPERTIES.contains(&name.as_str()) {
                return Err("time-range".into());
            }
            Some(PropTest::TimeRange(TimeRange::read(range)?))
        }
        (None, Some(text)) => Some(PropTest::TextMatch(TextMatch::read(text)?)),
        (None, None) => None,
    };
    let condition = if is_not_defined {
        if test.is_some() || !param_filters.is_empty() {
            return Err("is-not-defined".into());
        }
        PropCondition::IsNotDefined
    } else {
        PropCondition::Defined {
            test,
            param_filters,
        }
    };
    Ok(PropFilter { name, condition })
}

fn read_param(element: &Element) -> Result<ParamFilter, InvalidFilter> {
    let name = filter_name(element)?;
    let is_not_defined = single(element, "is-not-defined")?.is_some();
    let text_match = single(element, "text-match")?
        .map(TextMatch::read)
        .transpose()?;
    let condition = match (is_not_defined, text_match) {
        (true, Some(_)) => return Err("is-not-defined".into()),
        (true, None) => ParamCondition::IsNotDefined,
        (false, text_match) => ParamCondition::Defined(text_match),
    };
    Ok(ParamFilter { name, condition })
}

/// A `CALDAV:<local>` element with a `name` attribute.
fn named(local: &'static str, value: &str) -> Element {
    Element::new(name(local)).with_attribute(Name::local("name"), value)
}

/// A component condition with at most one test of each kind.
fn defined(
    time_range: Option<TimeRange>,
    prop: Option<PropFilter>,
    comp: Option<CompFilter>,
) -> CompCondition {
    CompCondition::Defined {
        time_range,
        prop_filters: prop.into_iter().collect(),
        comp_filters: comp.into_iter().collect(),
    }
}

impl CompFilter {
    /// A filter that matches when a component named `name` exists; `name`
    /// is put in upper case.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            condition: defined(None, None, None),
        }
    }

    /// A filter that matches when no component named `name` exists.
    pub fn is_not_defined(name: &str) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            condition: CompCondition::IsNotDefined,
        }
    }

    /// Sets the time range; an `is-not-defined` filter becomes one that
    /// tests the component.
    pub fn with_time_range(mut self, range: TimeRange) -> Self {
        match &mut self.condition {
            CompCondition::Defined { time_range, .. } => *time_range = Some(range),
            CompCondition::IsNotDefined => self.condition = defined(Some(range), None, None),
        }
        self
    }

    /// Adds a property filter, as [`with_time_range`](Self::with_time_range).
    pub fn with_prop_filter(mut self, filter: PropFilter) -> Self {
        match &mut self.condition {
            CompCondition::Defined { prop_filters, .. } => prop_filters.push(filter),
            CompCondition::IsNotDefined => self.condition = defined(None, Some(filter), None),
        }
        self
    }

    /// Adds a subcomponent filter, as
    /// [`with_time_range`](Self::with_time_range).
    pub fn with_comp_filter(mut self, filter: CompFilter) -> Self {
        match &mut self.condition {
            CompCondition::Defined { comp_filters, .. } => comp_filters.push(filter),
            CompCondition::IsNotDefined => self.condition = defined(None, None, Some(filter)),
        }
        self
    }

    /// The `CALDAV:comp-filter` element.
    pub fn to_element(&self) -> Element {
        let mut element = named("comp-filter", &self.name);
        match &self.condition {
            CompCondition::IsNotDefined => {
                element = element.with_child(Element::new(name("is-not-defined")));
            }
            CompCondition::Defined {
                time_range,
                prop_filters,
                comp_filters,
            } => {
                if let Some(range) = time_range {
                    element = element.with_child(range.to_element());
                }
                for prop in prop_filters {
                    element.children.push(Node::Element(prop.to_element()));
                }
                for comp in comp_filters {
                    element.children.push(Node::Element(comp.to_element()));
                }
            }
        }
        element
    }
}

impl PropFilter {
    /// A filter on the property `name` (put in upper case) with
    /// `condition`.
    pub fn new(name: &str, condition: PropCondition) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            condition,
        }
    }

    /// The `CALDAV:prop-filter` element.
    pub fn to_element(&self) -> Element {
        let mut element = named("prop-filter", &self.name);
        match &self.condition {
            PropCondition::IsNotDefined => {
                element = element.with_child(Element::new(name("is-not-defined")));
            }
            PropCondition::Defined {
                test,
                param_filters,
            } => {
                match test {
                    Some(PropTest::TimeRange(range)) => {
                        element = element.with_child(range.to_element());
                    }
                    Some(PropTest::TextMatch(text)) => {
                        element = element.with_child(text.to_element());
                    }
                    None => {}
                }
                for param in param_filters {
                    element.children.push(Node::Element(param.to_element()));
                }
            }
        }
        element
    }
}

impl ParamFilter {
    /// A filter on the parameter `name` (put in upper case) with
    /// `condition`.
    pub fn new(name: &str, condition: ParamCondition) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            condition,
        }
    }

    /// The `CALDAV:param-filter` element.
    pub fn to_element(&self) -> Element {
        let element = named("param-filter", &self.name);
        match &self.condition {
            ParamCondition::IsNotDefined => {
                element.with_child(Element::new(name("is-not-defined")))
            }
            ParamCondition::Defined(Some(text)) => element.with_child(text.to_element()),
            ParamCondition::Defined(None) => element,
        }
    }
}
