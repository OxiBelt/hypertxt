//! The request bodies of the CardDAV reports (RFC 6352 §8.6, §8.7, §10).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::condition::SUPPORTED_FILTER;
use super::data::AddressDataRequest;
use super::filter::{Filter, InvalidFilter};
use super::name;
use super::property::{ADDRESS_DATA, unsigned};
use super::xml::{expect, parse_root, required, single};
use crate::StatusCode;
use crate::webdav::body::{href, hrefs};
use crate::webdav::xml::{Element, Limits, Name, Node};
use crate::webdav::{BodyError, PropFind};

/// Reads the `(DAV:allprop | DAV:propname | DAV:prop)?` of a report and
/// the `CARDDAV:address-data` among the properties of `DAV:prop`.
fn read_properties(
    element: &Element,
) -> Result<(Option<PropFind>, Option<AddressDataRequest>), BodyError> {
    let mut found = None;
    let mut address_data = None;
    for child in element.elements() {
        let kind = match &child.name {
            n if n.is_dav("propname") => PropFind::PropName,
            n if n.is_dav("allprop") => PropFind::AllProp {
                include: Vec::new(),
            },
            n if n.is_dav("prop") => {
                address_data = AddressDataRequest::from_prop(child)?;
                PropFind::Prop(child.elements().map(|e| e.name.clone()).collect())
            }
            _ => continue,
        };
        if found.replace(kind).is_some() {
            return Err(BodyError::Invalid("prop"));
        }
    }
    Ok((found, address_data))
}

/// Adds the properties of a report to `root`. In `DAV:prop`, the
/// `CARDDAV:address-data` name is written as `address_data`, which is
/// added when the names lack it.
fn write_properties(
    mut root: Element,
    properties: Option<&PropFind>,
    address_data: Option<&AddressDataRequest>,
) -> Element {
    let names: &[Name] = match properties {
        Some(PropFind::PropName) => {
            return root.with_child(Element::new(Name::dav("propname")));
        }
        Some(PropFind::AllProp { .. }) => {
            return root.with_child(Element::new(Name::dav("allprop")));
        }
        Some(PropFind::Prop(names)) => names,
        None if address_data.is_some() => &[],
        None => return root,
    };
    let mut prop = Element::new(Name::dav("prop"));
    let mut data_written = false;
    for property in names {
        let element = match address_data {
            Some(data) if *property == ADDRESS_DATA && !data_written => {
                data_written = true;
                data.to_element()
            }
            _ => Element::new(property.clone()),
        };
        prop.children.push(Node::Element(element));
    }
    if let (Some(data), false) = (address_data, data_written) {
        prop.children.push(Node::Element(data.to_element()));
    }
    root.children.push(Node::Element(prop));
    root
}

/// Why a `CARDDAV:addressbook-query` request body was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryError {
    /// The body is malformed: 400 (Bad Request).
    Body(BodyError),
    /// The `CARDDAV:filter` is not valid: 400 (Bad Request), or 403
    /// (Forbidden) with the [`SUPPORTED_FILTER`] precondition for a filter
    /// with too many tests or too long a text
    /// ([`InvalidFilter::is_limit`]).
    Filter(InvalidFilter),
}

impl QueryError {
    /// The status code of the answer: 400 (Bad Request), or 403
    /// (Forbidden) for a filter with too many tests or too long a text.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Filter(error) if error.is_limit() => StatusCode::FORBIDDEN,
            _ => StatusCode::BAD_REQUEST,
        }
    }

    /// The precondition a server reports in a `DAV:error` body: for a
    /// filter with too many tests or too long a text,
    /// [`SUPPORTED_FILTER`]. RFC 6352 has no
    /// precondition for the other errors.
    pub fn condition(&self) -> Option<Name> {
        match self {
            Self::Filter(error) if error.is_limit() => Some(SUPPORTED_FILTER),
            _ => None,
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

/// A `CARDDAV:addressbook-query` report request (RFC 6352 §8.6, §10.3):
/// the address object resources that match a filter, with the properties
/// and address data to return for each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressbookQuery {
    /// `DAV:allprop`, `DAV:propname` or `DAV:prop`; `None` when the
    /// request names none.
    pub properties: Option<PropFind>,
    /// The `CARDDAV:address-data` among the properties of `DAV:prop`, if
    /// any: which address data to return. It is written only inside a
    /// `DAV:prop` ([`PropFind::Prop`], or a new one when `properties` is
    /// `None`), so other combinations do not read back the same.
    pub address_data: Option<AddressDataRequest>,
    /// `CARDDAV:filter`.
    pub filter: Filter,
    /// The `CARDDAV:nresults` of `CARDDAV:limit` (§10.6): the most results
    /// the client wants, which a server may disregard. A server that
    /// returns fewer matches than it found reports the truncation
    /// (§8.6.2) with the
    /// [`NUMBER_OF_MATCHES_WITHIN_LIMITS`](super::condition::NUMBER_OF_MATCHES_WITHIN_LIMITS)
    /// condition. A value too large for `u64` is read as `u64::MAX`.
    pub limit: Option<u64>,
}

impl AddressbookQuery {
    /// Parses a report request body whose root is
    /// `CARDDAV:addressbook-query`.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, QueryError> {
        Self::from_element(&parse_root(body, limits, "addressbook-query")?)
    }

    /// Reads a `CARDDAV:addressbook-query` element: at most one of
    /// `DAV:allprop`, `DAV:propname` and `DAV:prop`, one `CARDDAV:filter`
    /// and at most one `CARDDAV:limit`, which holds one `CARDDAV:nresults`
    /// of digits; other elements are ignored (RFC 4918 §17). An invalid
    /// filter is a [`QueryError::Filter`].
    pub fn from_element(element: &Element) -> Result<Self, QueryError> {
        expect(element, "addressbook-query")?;
        let (properties, address_data) = read_properties(element)?;
        let filter = required(element, "filter").map_err(BodyError::Invalid)?;
        let limit = match single(element, "limit").map_err(BodyError::Invalid)? {
            Some(limit) => {
                let nresults = required(limit, "nresults").map_err(BodyError::Invalid)?;
                Some(unsigned(&nresults.text()).ok_or(BodyError::Invalid("nresults"))?)
            }
            None => None,
        };
        Ok(Self {
            properties,
            address_data,
            filter: Filter::from_element(filter)?,
            limit,
        })
    }

    /// The `CARDDAV:addressbook-query` element.
    pub fn to_element(&self) -> Element {
        let mut root = write_properties(
            Element::new(name("addressbook-query")),
            self.properties.as_ref(),
            self.address_data.as_ref(),
        )
        .with_child(self.filter.to_element());
        if let Some(limit) = self.limit {
            root =
                root.with_child(Element::new(name("limit")).with_child(
                    Element::new(name("nresults")).with_text(alloc::format!("{limit}")),
                ));
        }
        root
    }
}

/// A `CARDDAV:addressbook-multiget` report request (RFC 6352 §8.7,
/// §10.7): the properties and address data of the listed resources.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressbookMultiget {
    /// `DAV:allprop`, `DAV:propname` or `DAV:prop`; `None` when the
    /// request names none.
    pub properties: Option<PropFind>,
    /// The `CARDDAV:address-data` among the properties of `DAV:prop`.
    pub address_data: Option<AddressDataRequest>,
    /// The `DAV:href`s of the resources, in order; at least one.
    pub hrefs: Vec<String>,
}

impl AddressbookMultiget {
    /// Parses a report request body whose root is
    /// `CARDDAV:addressbook-multiget`.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "addressbook-multiget")?)
    }

    /// Reads a `CARDDAV:addressbook-multiget` element: at most one of
    /// `DAV:allprop`, `DAV:propname` and `DAV:prop`, and one non-empty
    /// `DAV:href` or more.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "addressbook-multiget")?;
        let (properties, address_data) = read_properties(element)?;
        let hrefs = hrefs(element);
        if hrefs.is_empty() || hrefs.iter().any(String::is_empty) {
            return Err(BodyError::Invalid("href"));
        }
        Ok(Self {
            properties,
            address_data,
            hrefs,
        })
    }

    /// The `CARDDAV:addressbook-multiget` element.
    pub fn to_element(&self) -> Element {
        let mut root = write_properties(
            Element::new(name("addressbook-multiget")),
            self.properties.as_ref(),
            self.address_data.as_ref(),
        );
        for uri in &self.hrefs {
            root = root.with_child(href(uri.as_str()));
        }
        root
    }
}
