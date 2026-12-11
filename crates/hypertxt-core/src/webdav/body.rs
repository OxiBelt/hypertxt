//! What the WebDAV body types share: errors and element helpers.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::xml::{self, Attribute, Element, Limits, Name, XML_NAMESPACE, XmlError};

/// Why a request or response body was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyError {
    /// The body is not well-formed XML, or exceeds the parsing limits.
    Xml(XmlError),
    /// The body is XML but not the element WebDAV expects there, or the
    /// element lacks content it needs; the string names what is wrong.
    Invalid(&'static str),
}

impl From<XmlError> for BodyError {
    fn from(error: XmlError) -> Self {
        Self::Xml(error)
    }
}

impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xml(error) => write!(f, "invalid XML body: {error}"),
            Self::Invalid(what) => write!(f, "invalid WebDAV body: {what}"),
        }
    }
}

impl core::error::Error for BodyError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Xml(error) => Some(error),
            Self::Invalid(_) => None,
        }
    }
}

/// Parses `body` and checks that its root is `DAV:<root>`.
pub(super) fn parse_root(
    body: &[u8],
    limits: &Limits,
    root: &'static str,
) -> Result<Element, BodyError> {
    let element = xml::parse(body, limits)?;
    expect(&element, root)?;
    Ok(element)
}

/// Checks that `element` is `DAV:<local>`.
pub(super) fn expect(element: &Element, local: &'static str) -> Result<(), BodyError> {
    if element.name.is_dav(local) {
        Ok(())
    } else {
        Err(BodyError::Invalid(local))
    }
}

/// The only `DAV:<local>` child of `element`, if any: a second one is an
/// error, since WebDAV defines at most one there.
pub(super) fn single<'e>(
    element: &'e Element,
    local: &'static str,
) -> Result<Option<&'e Element>, BodyError> {
    let mut found = element.elements().filter(|e| e.name.is_dav(local));
    let first = found.next();
    if found.next().is_some() {
        return Err(BodyError::Invalid(local));
    }
    Ok(first)
}

/// `property` with the `xml:lang` in scope where it was found: its own,
/// or the one of the nearest of `ancestors` (innermost last) that has one
/// (RFC 4918 §4.3: the language applies to the property value).
pub(super) fn with_language(property: &Element, ancestors: &[&Element]) -> Element {
    let lang = Name::new(XML_NAMESPACE, "lang");
    let mut property = property.clone();
    if property.attribute(&lang).is_none()
        && let Some(value) = ancestors.iter().rev().find_map(|a| a.attribute(&lang))
    {
        property.attributes.push(Attribute {
            name: lang,
            value: String::from(value),
        });
    }
    property
}

/// The `DAV:<local>` child of `element`, which must be there, once.
pub(super) fn required<'e>(
    element: &'e Element,
    local: &'static str,
) -> Result<&'e Element, BodyError> {
    single(element, local)?.ok_or(BodyError::Invalid(local))
}

/// The text of an element whose content is a value, such as `DAV:href`,
/// without the whitespace around it.
pub(super) fn value_text(element: &Element) -> String {
    String::from(
        element
            .text()
            .trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r')),
    )
}

/// The `DAV:href` children of `element`, in order.
pub(super) fn hrefs(element: &Element) -> Vec<String> {
    element
        .elements()
        .filter(|e| e.name.is_dav("href"))
        .map(value_text)
        .collect()
}

/// A `DAV:<local>` element holding `text`.
pub(super) fn text_element(local: &'static str, text: impl Into<String>) -> Element {
    Element::new(Name::dav(local)).with_text(text)
}

/// A `DAV:href` element.
pub(super) fn href(uri: impl Into<String>) -> Element {
    text_element("href", uri)
}

/// A `DAV:<local>` element holding `DAV:<child>`, such as
/// `<D:lockscope><D:exclusive/></D:lockscope>`.
pub(super) fn wrapping(local: &'static str, child: &'static str) -> Element {
    Element::new(Name::dav(local)).with_child(Element::new(Name::dav(child)))
}
