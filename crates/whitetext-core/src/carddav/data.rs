//! The `CARDDAV:address-data` of a report request: which vCard properties
//! to return, in which media type (RFC 6352 §8.4, §10.4), and the shaping
//! of a vCard into that answer.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use super::condition::{SUPPORTED_ADDRESS_DATA_CONVERSION, VALID_ADDRESS_DATA};
use super::property::{AddressData, AddressDataType};
use super::xml::{expect, property_name, yes_no};
use super::{is_carddav, name};
use crate::vcard::{Property, VCard};
use crate::webdav::BodyError;
use crate::webdav::xml::{Element, Name, Node};

/// A `CARDDAV:prop` in a `CARDDAV:address-data` (RFC 6352 §10.4.2): a
/// property to return.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PropRequest {
    /// The property name, in upper case, with a group or not, such as
    /// `TEL` or `X-ABC.TEL`; matched as [`Property::is_named`] says.
    pub name: String,
    /// The `novalue` attribute: return the group, name and parameters of
    /// the property without its value.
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

/// A `CARDDAV:address-data` element in the `DAV:prop` of a report request
/// (RFC 6352 §10.4): which media type to return the address data in, and
/// which properties. The default returns the whole vCard 3.0.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressDataRequest {
    /// The `content-type` and `version` attributes; a server that does
    /// not support them refuses the request with the
    /// [`SUPPORTED_ADDRESS_DATA`](super::condition::SUPPORTED_ADDRESS_DATA)
    /// precondition (§8.6, §8.7).
    pub data_type: AddressDataType,
    /// The `CARDDAV:prop`s, in order: the properties to return; `None`
    /// for all of them, as `CARDDAV:allprop` or an element without
    /// `CARDDAV:prop` asks.
    pub props: Option<Vec<PropRequest>>,
}

impl AddressDataRequest {
    /// Reads a `CARDDAV:address-data` element of a request: either one
    /// `CARDDAV:allprop` or `CARDDAV:prop`s, none or more, each with a
    /// `name`. Other elements are ignored (RFC 4918 §17).
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "address-data")?;
        let mut props = Vec::new();
        let mut allprop = false;
        for child in element.elements() {
            if is_carddav(&child.name, "allprop") {
                if allprop {
                    return Err(BodyError::Invalid("allprop"));
                }
                allprop = true;
            } else if is_carddav(&child.name, "prop") {
                props.push(PropRequest {
                    name: property_name(child).ok_or(BodyError::Invalid("prop"))?,
                    novalue: yes_no(child, "novalue", false).map_err(BodyError::Invalid)?,
                });
            }
        }
        // `allprop | prop*`.
        if allprop && !props.is_empty() {
            return Err(BodyError::Invalid("allprop"));
        }
        Ok(Self {
            data_type: AddressDataType::from_attributes(element),
            props: (!props.is_empty()).then_some(props),
        })
    }

    /// Finds and reads the `CARDDAV:address-data` element among the
    /// requested properties of a `DAV:prop` element; `None` when it is not
    /// there. More than one is an error.
    pub fn from_prop(prop: &Element) -> Result<Option<Self>, BodyError> {
        let mut found = prop
            .elements()
            .filter(|e| is_carddav(&e.name, "address-data"));
        let first = found.next();
        if found.next().is_some() {
            return Err(BodyError::Invalid("address-data"));
        }
        first.map(Self::from_element).transpose()
    }

    /// The `CARDDAV:address-data` element; the default media type is left
    /// out, and all properties are asked for without `CARDDAV:allprop`.
    pub fn to_element(&self) -> Element {
        let mut element = self
            .data_type
            .write(Element::new(name("address-data")), false);
        for prop in self.props.iter().flatten() {
            let mut child =
                Element::new(name("prop")).with_attribute(Name::local("name"), prop.name.as_str());
            if prop.novalue {
                child = child.with_attribute(Name::local("novalue"), "yes");
            }
            element.children.push(Node::Element(child));
        }
        element
    }

    /// The parts of `card` that the request asks for (RFC 6352 §10.4.2):
    /// the properties named by a `CARDDAV:prop`, as
    /// [`Property::is_named`] matches them, in their order, without their
    /// value when every `CARDDAV:prop` that names one has `novalue`. The
    /// `VERSION` property (without a group) is always kept, with its
    /// value, so that the result is still a vCard of its version; RFC 6352
    /// lets the result lack other properties that a vCard needs, such as
    /// `FN` and `UID`.
    ///
    /// The work is linear in the size of `card` times the logarithm of
    /// the number of `CARDDAV:prop`s.
    pub fn shape(&self, card: &VCard) -> VCard {
        let Some(props) = &self.props else {
            return card.clone();
        };
        // Whether to keep the value, by name in upper case, group
        // included or not.
        let mut wanted: BTreeMap<&str, bool> = BTreeMap::new();
        for prop in props {
            *wanted.entry(prop.name.as_str()).or_insert(false) |= !prop.novalue;
        }
        let mut shaped = VCard::default();
        for property in &card.properties {
            if property.group.is_none() && property.name.eq_ignore_ascii_case("VERSION") {
                shaped.properties.push(property.clone());
                continue;
            }
            if let Some(value) = keep(&wanted, property) {
                let mut kept = property.clone();
                if !value {
                    kept.value.clear();
                }
                shaped.properties.push(kept);
            }
        }
        shaped
    }

    /// The `CARDDAV:address-data` of the answer for `card`, shaped as
    /// [`shape`](Self::shape) says, in the requested media type.
    ///
    /// This module does not convert between vCard versions: a `card`
    /// whose `VERSION` is not the requested version fails with the
    /// [`SUPPORTED_ADDRESS_DATA_CONVERSION`] condition (§5.1.1, §8.7.2),
    /// and a `card` that cannot be written ([`VCard::to_text`]) with
    /// [`VALID_ADDRESS_DATA`]. The server checks the media type itself
    /// against the types it supports before.
    pub fn to_address_data(&self, card: &VCard) -> Result<AddressData, Name> {
        let version = card.version_value().map(|v| v.trim_matches([' ', '\t']));
        if version != Some(self.data_type.version.as_str()) {
            return Err(SUPPORTED_ADDRESS_DATA_CONVERSION);
        }
        let text = self.shape(card).to_text().map_err(|_| VALID_ADDRESS_DATA)?;
        Ok(AddressData {
            data_type: self.data_type.clone(),
            text,
        })
    }
}

/// Whether to keep `property`, and with its value, by the names in
/// `wanted` (in upper case): its name alone or with its group.
fn keep(wanted: &BTreeMap<&str, bool>, property: &Property) -> Option<bool> {
    let name = property.name.to_ascii_uppercase();
    let alone = wanted.get(name.as_str()).copied();
    let grouped = property.group.as_ref().and_then(|group| {
        let key: String = alloc::format!("{}.{name}", group.to_ascii_uppercase());
        wanted.get(key.as_str()).copied()
    });
    match (alone, grouped) {
        (None, None) => None,
        (a, g) => Some(a.unwrap_or(false) || g.unwrap_or(false)),
    }
}
