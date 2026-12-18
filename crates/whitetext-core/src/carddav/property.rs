//! The properties of address book collections and principals (RFC 6352
//! §6.2, §7.1, §8.3.1), their typed values, and the address data of a
//! report response (§10.4).
//!
//! The constants name the properties; the types and functions read a
//! property element, as a [`PropStat`] holds it, and build one. RFC 6352
//! has servers leave all of them out of `DAV:allprop` answers.

use alloc::string::String;
use alloc::vec::Vec;

use super::matching::Collation;
use super::name;
use super::xml::{attribute, trim};
use crate::vcard::{self, ParseError, VCard};
use crate::webdav::xml::{Element, Name, Node, XML_NAMESPACE};
use crate::webdav::{BodyError, PropStat};

/// `CARDDAV:addressbook-description` (RFC 6352 §6.2.1): a description of
/// the address book for people, with an `xml:lang`.
pub const ADDRESSBOOK_DESCRIPTION: Name = name("addressbook-description");
/// `CARDDAV:supported-address-data` (RFC 6352 §6.2.2), read as
/// [`SupportedAddressData`].
pub const SUPPORTED_ADDRESS_DATA: Name = name("supported-address-data");
/// `CARDDAV:max-resource-size` (RFC 6352 §6.2.3): the largest address
/// object resource in octets, read with [`positive_integer`].
pub const MAX_RESOURCE_SIZE: Name = name("max-resource-size");
/// `CARDDAV:addressbook-home-set` (RFC 6352 §7.1.1): the collections that
/// hold a principal's address books, read with [`addressbook_home_set`].
pub const ADDRESSBOOK_HOME_SET: Name = name("addressbook-home-set");
/// `CARDDAV:principal-address` (RFC 6352 §7.1.2): the address object
/// resource of the person a principal stands for, read with
/// [`principal_address`].
pub const PRINCIPAL_ADDRESS: Name = name("principal-address");
/// `CARDDAV:supported-collation-set` (RFC 6352 §8.3.1), read as
/// [`SupportedCollationSet`].
pub const SUPPORTED_COLLATION_SET: Name = name("supported-collation-set");
/// `CARDDAV:address-data` (RFC 6352 §10.4): not a property, but requested
/// and returned in `DAV:prop` as one ([`AddressData`],
/// [`AddressDataRequest`](super::AddressDataRequest)).
pub const ADDRESS_DATA: Name = name("address-data");

/// Checks that a property element is named `expected`.
fn expect_name(element: &Element, expected: &Name, what: &'static str) -> Result<(), BodyError> {
    if element.name == *expected {
        Ok(())
    } else {
        Err(BodyError::Invalid(what))
    }
}

fn is_card(element: &Element, local: &str) -> bool {
    super::is_carddav(&element.name, local)
}

/// A media type of address data: the `content-type` and `version`
/// attributes of `CARDDAV:address-data-type` and `CARDDAV:address-data`
/// (RFC 6352 §6.2.2, §10.4). The default is vCard 3.0, `text/vcard`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AddressDataType {
    /// The media type, such as `text/vcard`.
    pub content_type: String,
    /// The version, such as `3.0`.
    pub version: String,
}

impl Default for AddressDataType {
    fn default() -> Self {
        Self::new(vcard::MEDIA_TYPE, "3.0")
    }
}

impl AddressDataType {
    /// A media type and version.
    pub fn new(content_type: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            content_type: content_type.into(),
            version: version.into(),
        }
    }

    /// vCard of `version`, `text/vcard`.
    pub fn vcard(version: vcard::Version) -> Self {
        Self::new(vcard::MEDIA_TYPE, version.as_str())
    }

    /// Reads the attributes of an element, with the defaults for those it
    /// lacks.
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

/// The value of `CARDDAV:supported-address-data` (RFC 6352 §6.2.2): the
/// media types that a collection accepts for its address object
/// resources. Without the property, only vCard 3.0 is, as the
/// [`Default`] has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupportedAddressData {
    /// The media types, in order.
    pub types: Vec<AddressDataType>,
}

impl Default for SupportedAddressData {
    fn default() -> Self {
        Self {
            types: alloc::vec![AddressDataType::default()],
        }
    }
}

impl SupportedAddressData {
    /// Whether `data_type` is one of the types
    /// ([`AddressDataType::matches`]).
    pub fn supports(&self, data_type: &AddressDataType) -> bool {
        self.types.iter().any(|t| t.matches(data_type))
    }

    /// Reads the property element: at least one
    /// `CARDDAV:address-data-type`.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect_name(element, &SUPPORTED_ADDRESS_DATA, "supported-address-data")?;
        let types: Vec<_> = element
            .elements()
            .filter(|e| is_card(e, "address-data-type"))
            .map(AddressDataType::from_attributes)
            .collect();
        if types.is_empty() {
            return Err(BodyError::Invalid("supported-address-data"));
        }
        Ok(Self { types })
    }

    /// The property element, each type with both attributes.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(SUPPORTED_ADDRESS_DATA);
        for data_type in &self.types {
            element.children.push(Node::Element(
                data_type.write(Element::new(name("address-data-type")), true),
            ));
        }
        element
    }
}

/// The value of `CARDDAV:supported-collation-set` (RFC 6352 §8.3.1): the
/// collations that text matches may use. Servers must support
/// `i;ascii-casemap` and `i;unicode-casemap`; the [`Default`] holds the
/// three collations that this module applies, as the example of §8.3.1
/// lists them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupportedCollationSet {
    /// The collations, in order.
    pub collations: Vec<Collation>,
}

impl Default for SupportedCollationSet {
    fn default() -> Self {
        Self {
            collations: alloc::vec![
                Collation::AsciiCasemap,
                Collation::Octet,
                Collation::UnicodeCasemap,
            ],
        }
    }
}

impl SupportedCollationSet {
    /// Whether `collation` is in the set.
    pub fn supports(&self, collation: &Collation) -> bool {
        self.collations.contains(collation)
    }

    /// Reads the property element: its `CARDDAV:supported-collation`s,
    /// none or more.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect_name(element, &SUPPORTED_COLLATION_SET, "supported-collation-set")?;
        Ok(Self {
            collations: element
                .elements()
                .filter(|e| is_card(e, "supported-collation"))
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

/// Reads `CARDDAV:addressbook-home-set` (RFC 6352 §7.1.1): the URLs of its
/// `DAV:href`s, in order, none or more.
pub fn addressbook_home_set(element: &Element) -> Result<Vec<String>, BodyError> {
    expect_name(element, &ADDRESSBOOK_HOME_SET, "addressbook-home-set")?;
    Ok(crate::webdav::body::hrefs(element))
}

/// The `CARDDAV:addressbook-home-set` property element for `hrefs`.
pub fn addressbook_home_set_element<S: AsRef<str>>(hrefs: &[S]) -> Element {
    let mut element = Element::new(ADDRESSBOOK_HOME_SET);
    for uri in hrefs {
        element
            .children
            .push(Node::Element(crate::webdav::body::href(uri.as_ref())));
    }
    element
}

/// Reads `CARDDAV:principal-address` (RFC 6352 §7.1.2): the URL of its one
/// `DAV:href`.
pub fn principal_address(element: &Element) -> Result<String, BodyError> {
    expect_name(element, &PRINCIPAL_ADDRESS, "principal-address")?;
    let href = crate::webdav::body::required(element, "href")?;
    Ok(crate::webdav::body::value_text(href))
}

/// The `CARDDAV:principal-address` property element for `href`.
pub fn principal_address_element(href: &str) -> Element {
    Element::new(PRINCIPAL_ADDRESS).with_child(crate::webdav::body::href(href))
}

/// Reads a property whose value is a positive integer
/// ([`MAX_RESOURCE_SIZE`]), digits only, without the whitespace around
/// them. A value too large for `u64` is read as `u64::MAX`, which no size
/// reaches.
pub fn positive_integer(element: &Element) -> Result<u64, BodyError> {
    let text = element.text();
    match unsigned(&text) {
        Some(0) | None => Err(BodyError::Invalid("positive integer")),
        Some(n) => Ok(n),
    }
}

/// Reads unsigned decimal digits without the whitespace around them, a
/// value too large for `u64` as `u64::MAX`.
pub(crate) fn unsigned(text: &str) -> Option<u64> {
    let digits = trim(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(digits.parse::<u64>().unwrap_or(u64::MAX))
}

/// A property element named `property` holding `value`, such as
/// `<C:max-resource-size>102400</C:max-resource-size>`.
pub fn positive_integer_element(property: Name, value: u64) -> Element {
    Element::new(property).with_text(alloc::format!("{value}"))
}

/// The `CARDDAV:addressbook-description` property element, with `xml:lang`
/// when `language` is given (RFC 6352 §6.2.1 allows one).
pub fn addressbook_description_element(text: &str, language: Option<&str>) -> Element {
    let mut element = Element::new(ADDRESSBOOK_DESCRIPTION);
    if let Some(language) = language {
        element = element.with_attribute(Name::new(XML_NAMESPACE, "lang"), language);
    }
    element.with_text(text)
}

/// The `CARDDAV:address-data` of a report response (RFC 6352 §10.4): an
/// address object resource, or the parts of it that the request asked
/// for, in a media type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressData {
    /// The `content-type` and `version` attributes.
    pub data_type: AddressDataType,
    /// The address data, as written. XML turns CRLF into LF (§10.4 lets
    /// the CR be left out), so line breaks may be either.
    pub text: String,
}

impl AddressData {
    /// vCard 3.0 data, the default type.
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            data_type: AddressDataType::default(),
            text: text.into(),
        }
    }

    /// Reads a `CARDDAV:address-data` property element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect_name(element, &ADDRESS_DATA, "address-data")?;
        Ok(Self {
            data_type: AddressDataType::from_attributes(element),
            text: element.text(),
        })
    }

    /// The address data among the properties of `propstat`, if any.
    pub fn from_propstat(propstat: &PropStat) -> Option<Self> {
        propstat
            .properties
            .iter()
            .find(|p| p.name == ADDRESS_DATA)
            .and_then(|p| Self::from_element(p).ok())
    }

    /// The `CARDDAV:address-data` property element; the attributes with
    /// their default value are left out.
    pub fn to_element(&self) -> Element {
        self.data_type
            .write(Element::new(ADDRESS_DATA), false)
            .with_text(self.text.as_str())
    }

    /// Parses the data as one vCard, without the whitespace around it.
    /// The data of a partial retrieval may lack properties that a vCard
    /// needs (§10.4), but keeps its `VERSION`
    /// ([`AddressDataRequest::shape`](super::AddressDataRequest::shape)).
    pub fn vcard(&self, limits: &vcard::Limits) -> Result<VCard, ParseError> {
        VCard::parse(trim(&self.text).as_bytes(), limits)
    }
}
