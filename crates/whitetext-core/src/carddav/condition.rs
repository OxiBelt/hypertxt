//! The preconditions and postconditions of CardDAV (RFC 6352 §5.1.1.1,
//! §6.3.2.1, §8.6, §8.7), which a server reports in a `DAV:error` body
//! with [`Condition`], and [`SupportedFilter`], the one that carries
//! filter elements.
//!
//! Some names are also property names ([`MAX_RESOURCE_SIZE`] is
//! [`property::MAX_RESOURCE_SIZE`](super::property::MAX_RESOURCE_SIZE),
//! [`SUPPORTED_ADDRESS_DATA`] is
//! [`property::SUPPORTED_ADDRESS_DATA`](super::property::SUPPORTED_ADDRESS_DATA)),
//! as the specification has them.

use alloc::string::String;
use alloc::vec::Vec;

use super::name;
use super::xml::attribute;
use crate::webdav::Condition;
use crate::webdav::xml::{Element, Name, Node};

/// `CARDDAV:supported-address-data`: the data of a `PUT`, `COPY` or
/// `MOVE`, or the `CARDDAV:address-data` of a report, is not of a
/// supported media type (RFC 6352 §6.3.2.1, §8.6, §8.7).
pub const SUPPORTED_ADDRESS_DATA: Name = name("supported-address-data");
/// `CARDDAV:supported-address-data-conversion`: the address data cannot
/// be converted to the media type that a `GET` (its `Accept` field) or a
/// report asks for (RFC 6352 §5.1.1, §5.1.1.1, §8.7.2); 415 (Unsupported
/// Media Type) in the example of §8.7.2.
pub const SUPPORTED_ADDRESS_DATA_CONVERSION: Name = name("supported-address-data-conversion");
/// `CARDDAV:valid-address-data`: the data is not valid vCard (RFC 6352
/// §6.3.2.1), as [`validate_object`](super::validate_object) checks it.
pub const VALID_ADDRESS_DATA: Name = name("valid-address-data");
/// `CARDDAV:no-uid-conflict`: the `UID` is in use by another resource of
/// the collection, whose URL the condition should carry, or an update
/// changes the `UID` (RFC 6352 §6.3.2.1); see [`no_uid_conflict`].
pub const NO_UID_CONFLICT: Name = name("no-uid-conflict");
/// `CARDDAV:addressbook-collection-location-ok`: an address book
/// collection cannot be created at the destination of a `COPY` or `MOVE`
/// (RFC 6352 §6.3.2.1).
pub const ADDRESSBOOK_COLLECTION_LOCATION_OK: Name = name("addressbook-collection-location-ok");
/// `CARDDAV:max-resource-size`: the resource is larger than the
/// collection's `CARDDAV:max-resource-size` (RFC 6352 §6.2.3, §6.3.2.1).
pub const MAX_RESOURCE_SIZE: Name = name("max-resource-size");
/// `CARDDAV:supported-filter`: the filter names a property or parameter
/// that the server cannot query (RFC 6352 §8.5, §8.6); see
/// [`SupportedFilter`].
pub const SUPPORTED_FILTER: Name = name("supported-filter");
/// `CARDDAV:supported-collation`: a text match names a collation that the
/// server does not support (RFC 6352 §8.3, §8.6); see
/// [`Filter::unsupported_collation`](super::Filter::unsupported_collation).
pub const SUPPORTED_COLLATION: Name = name("supported-collation");
/// `DAV:number-of-matches-within-limits` (RFC 3744 §9.2), the
/// postcondition of a `CARDDAV:addressbook-query` whose results the server
/// truncated, reported with 507 (Insufficient Storage) for the request
/// URI inside a 207 (Multi-Status) answer (RFC 6352 §8.6.2). The same name
/// as `webdav_sync::NUMBER_OF_MATCHES_WITHIN_LIMITS`.
pub const NUMBER_OF_MATCHES_WITHIN_LIMITS: Name = Name::dav("number-of-matches-within-limits");

/// The `CARDDAV:no-uid-conflict` condition with the URL of the resource
/// that already uses the `UID` (RFC 6352 §6.3.2.1).
pub fn no_uid_conflict(href: impl Into<String>) -> Condition {
    Condition::with_hrefs(NO_UID_CONFLICT, alloc::vec![href.into()])
}

/// The `CARDDAV:supported-filter` condition with the filter elements that
/// the server does not support (RFC 6352 §8.6): each as an empty element
/// with its `name`.
///
/// [`Condition`] keeps only names and `DAV:href`s, so a `DAV:error` with
/// this condition is built and read here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SupportedFilter {
    /// The names of the unsupported `CARDDAV:prop-filter`s.
    pub prop_filters: Vec<String>,
    /// The names of the unsupported `CARDDAV:param-filter`s.
    pub param_filters: Vec<String>,
}

impl SupportedFilter {
    /// The `CARDDAV:supported-filter` element: the property filters, then
    /// the parameter filters.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(SUPPORTED_FILTER);
        for (local, names) in [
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

    /// Reads a `CARDDAV:supported-filter` element; filter elements without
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
            let list = if super::is_carddav(&child.name, "prop-filter") {
                &mut filter.prop_filters
            } else if super::is_carddav(&child.name, "param-filter") {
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
