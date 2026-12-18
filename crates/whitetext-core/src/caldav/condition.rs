//! The preconditions and postconditions of CalDAV (RFC 4791 §1.3), which
//! a server reports in a `DAV:error` body with
//! [`Condition`], and [`SupportedFilter`], the
//! one that carries filter elements.
//!
//! Some names are also property names ([`MAX_RESOURCE_SIZE`] is
//! [`property::MAX_RESOURCE_SIZE`](super::property::MAX_RESOURCE_SIZE)),
//! as the specification has them.

use alloc::string::String;
use alloc::vec::Vec;

use super::name;
use super::xml::attribute;
use crate::webdav::Condition;
use crate::webdav::xml::{Element, Name, Node};

/// `CALDAV:supported-calendar-data`: the data, or the `CALDAV:calendar-data`
/// of a report, is not of a supported media type (RFC 4791 §5.3.2.1,
/// §7.8, §7.9).
pub const SUPPORTED_CALENDAR_DATA: Name = name("supported-calendar-data");
/// `CALDAV:valid-calendar-data`: the data, or the time zone of a request
/// or a `CALDAV:calendar-timezone`, is not valid iCalendar (RFC 4791
/// §5.2.10, §5.3.1, §5.3.2.1, §7.8).
pub const VALID_CALENDAR_DATA: Name = name("valid-calendar-data");
/// `CALDAV:valid-calendar-object-resource`: the data breaks a rule of RFC
/// 4791 §4.1 (§5.3.2.1), as [`validate_object`](super::validate_object)
/// checks them.
pub const VALID_CALENDAR_OBJECT_RESOURCE: Name = name("valid-calendar-object-resource");
/// `CALDAV:supported-calendar-component`: the collection does not accept
/// the component type (RFC 4791 §5.3.2.1).
pub const SUPPORTED_CALENDAR_COMPONENT: Name = name("supported-calendar-component");
/// `CALDAV:calendar-collection-location-ok`: a calendar collection cannot
/// be created at the request URI, or at the destination of a `COPY` or
/// `MOVE` (RFC 4791 §5.3.1, §5.3.2.1).
pub const CALENDAR_COLLECTION_LOCATION_OK: Name = name("calendar-collection-location-ok");
/// `CALDAV:max-resource-size` (RFC 4791 §5.3.2.1).
pub const MAX_RESOURCE_SIZE: Name = name("max-resource-size");
/// `CALDAV:min-date-time` (RFC 4791 §5.3.2.1, §7.8, §7.9).
pub const MIN_DATE_TIME: Name = name("min-date-time");
/// `CALDAV:max-date-time` (RFC 4791 §5.3.2.1, §7.8, §7.9).
pub const MAX_DATE_TIME: Name = name("max-date-time");
/// `CALDAV:max-instances` (RFC 4791 §5.3.2.1).
pub const MAX_INSTANCES: Name = name("max-instances");
/// `CALDAV:max-attendees-per-instance` (RFC 4791 §5.3.2.1).
pub const MAX_ATTENDEES_PER_INSTANCE: Name = name("max-attendees-per-instance");
/// `CALDAV:no-uid-conflict`: the `UID` is in use by another resource of
/// the collection, whose URL the condition should carry, or an update
/// changes the `UID` (RFC 4791 §5.3.2.1); see [`no_uid_conflict`].
pub const NO_UID_CONFLICT: Name = name("no-uid-conflict");
/// `CALDAV:supported-filter`: the filter names a component, property or
/// parameter that the server cannot query (RFC 4791 §7.7, §7.8); see
/// [`SupportedFilter`].
pub const SUPPORTED_FILTER: Name = name("supported-filter");
/// `CALDAV:valid-filter`: the filter is not valid (RFC 4791 §7.8), as
/// [`InvalidFilter`](super::InvalidFilter) reports it.
pub const VALID_FILTER: Name = name("valid-filter");
/// `CALDAV:supported-collation`: a text match names a collation that the
/// server does not support (RFC 4791 §7.5, §7.8).
pub const SUPPORTED_COLLATION: Name = name("supported-collation");
/// `CALDAV:initialize-calendar-collection`, a postcondition of
/// `MKCALENDAR`: a calendar collection exists at the request URI (RFC
/// 4791 §5.3.1).
pub const INITIALIZE_CALENDAR_COLLECTION: Name = name("initialize-calendar-collection");

/// The `CALDAV:no-uid-conflict` condition with the URL of the resource
/// that already uses the `UID` (RFC 4791 §5.3.2.1).
pub fn no_uid_conflict(href: impl Into<String>) -> Condition {
    Condition::with_hrefs(NO_UID_CONFLICT, alloc::vec![href.into()])
}

/// The `CALDAV:supported-filter` condition with the filter elements that
/// the server does not support (RFC 4791 §7.8): each as an empty element
/// with its `name`, as in the example of §7.8.10.
///
/// [`Condition`] keeps only names and `DAV:href`s, so a `DAV:error` with
/// this condition is built and read here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SupportedFilter {
    /// The names of the unsupported `CALDAV:comp-filter`s.
    pub comp_filters: Vec<String>,
    /// The names of the unsupported `CALDAV:prop-filter`s.
    pub prop_filters: Vec<String>,
    /// The names of the unsupported `CALDAV:param-filter`s.
    pub param_filters: Vec<String>,
}

impl SupportedFilter {
    /// The `CALDAV:supported-filter` element: the component filters, then
    /// the property filters, then the parameter filters.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(SUPPORTED_FILTER);
        for (local, names) in [
            ("comp-filter", &self.comp_filters),
            ("prop-filter", &self.prop_filters),
            ("param-filter", &self.param_filters),
        ] {
            for filter in names {
                element.children.push(Node::Element(
                    Element::new(name(local)).with_attribute(Name::local("name"), filter.as_str()),
                ));
            }
        }
        element
    }

    /// Reads a `CALDAV:supported-filter` element; filter elements without
    /// a `name` and other elements are ignored. `None` for another
    /// element.
    pub fn from_element(element: &Element) -> Option<Self> {
        if element.name != SUPPORTED_FILTER {
            return None;
        }
        let mut filter = Self::default();
        for child in element.elements() {
            let Some(name) = attribute(child, "name") else {
                continue;
            };
            let is = |local| super::is_caldav(&child.name, local);
            let list = if is("comp-filter") {
                &mut filter.comp_filters
            } else if is("prop-filter") {
                &mut filter.prop_filters
            } else if is("param-filter") {
                &mut filter.param_filters
            } else {
                continue;
            };
            list.push(String::from(name));
        }
        Some(filter)
    }

    /// A `DAV:error` element with this condition, after `others`.
    pub fn to_error(&self, others: &[Condition]) -> Element {
        Condition::to_error(others).with_child(self.to_element())
    }

    /// Finds the condition in a `DAV:error` element.
    pub fn from_error(error: &Element) -> Option<Self> {
        error.elements().find_map(Self::from_element)
    }
}
