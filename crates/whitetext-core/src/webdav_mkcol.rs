//! Extended `MKCOL` (RFC 5689), without I/O: creating a collection and
//! setting its properties, its resource type included, in one request.
//!
//! The request body is a `DAV:mkcol` element with one or more `DAV:set`
//! instructions ([`ExtendedMkcol`]). The server applies them in document
//! order, all or none: if one fails, the collection is not created, and
//! the answer is a `DAV:mkcol-response` with the status of each property
//! ([`MkcolResponse`]), the failing one with its error (such as
//! [`VALID_RESOURCETYPE`]) and the others with 424 (Failed Dependency). A
//! success may have an empty body; with `Prefer: return=minimal` it should
//! (RFC 8144 §2.3).
//!
//! Servers advertise the extension with the [`EXTENDED_MKCOL`] compliance
//! class. CalDAV's `MKCALENDAR` has the same body shape under another
//! root element, so the readers and writers here take the root name.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use crate::webdav::body::{BodyError, required, with_language};
use crate::webdav::xml::{self, Element, Limits, Name, Node};
use crate::webdav::{ComplianceClass, PropStat};

/// `extended-mkcol`, the compliance class of servers that support
/// extended `MKCOL` (RFC 5689 §3.1).
pub const EXTENDED_MKCOL: ComplianceClass = ComplianceClass::Token(Cow::Borrowed("extended-mkcol"));
/// `DAV:valid-resourcetype`: the server supports the requested resource
/// type for the collection (RFC 5689 §3.3), typically with 403
/// (Forbidden).
pub const VALID_RESOURCETYPE: Name = Name::dav("valid-resourcetype");
/// `DAV:mkcol`, the root of the request body.
pub const MKCOL: Name = Name::dav("mkcol");
/// `DAV:mkcol-response`, the root of the response body.
pub const MKCOL_RESPONSE: Name = Name::dav("mkcol-response");
/// `DAV:resourcetype` (RFC 4918 §15.9).
const RESOURCETYPE: Name = Name::dav("resourcetype");

/// An extended `MKCOL` request body (RFC 5689 §3, §5.1): the properties
/// to set on the new collection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedMkcol {
    /// The property elements to set, in document order, each named as
    /// the property and holding its value, with the `xml:lang` in scope
    /// for it (as in `PROPPATCH`).
    pub properties: Vec<Element>,
}

impl ExtendedMkcol {
    /// Parses a `DAV:mkcol` request body.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::parse_as(body, limits, &MKCOL)
    }

    /// Parses a request body of the same shape under the root `root`,
    /// such as CalDAV's `MKCALENDAR` body.
    pub fn parse_as(body: &[u8], limits: &Limits, root: &Name) -> Result<Self, BodyError> {
        Self::from_element(&xml::parse(body, limits)?, root)
    }

    /// Reads a request element whose name must be `root`. It must hold at
    /// least one `DAV:set` (RFC 5689 §5.1), each with a `DAV:prop`;
    /// elements that WebDAV does not define there are ignored.
    pub fn from_element(element: &Element, root: &Name) -> Result<Self, BodyError> {
        if element.name != *root {
            return Err(BodyError::Invalid(root_label(root)));
        }
        let mut sets = 0usize;
        let mut properties = Vec::new();
        for set in element.elements().filter(|e| e.name.is_dav("set")) {
            sets += 1;
            let prop = required(set, "prop")?;
            for property in prop.elements() {
                properties.push(with_language(property, &[element, set, prop]));
            }
        }
        if sets == 0 {
            return Err(BodyError::Invalid("set"));
        }
        Ok(Self { properties })
    }

    /// The `DAV:mkcol` element, with every property in one `DAV:set`.
    pub fn to_element(&self) -> Element {
        self.to_element_as(MKCOL)
    }

    /// The request element under the root `root`.
    pub fn to_element_as(&self, root: Name) -> Element {
        let mut prop = Element::new(Name::dav("prop"));
        for property in &self.properties {
            prop.children.push(Node::Element(property.clone()));
        }
        Element::new(root).with_child(Element::new(Name::dav("set")).with_child(prop))
    }

    /// The names in the `DAV:resourcetype` to set, if the body sets one
    /// (the last one, if set more than once, since instructions apply in
    /// order). Without one, the new collection is a plain collection.
    pub fn resource_type(&self) -> Option<Vec<Name>> {
        self.properties
            .iter()
            .rev()
            .find(|p| p.name == RESOURCETYPE)
            .map(|p| p.elements().map(|e| e.name.clone()).collect())
    }

    /// Whether the resource type, if the body sets one, includes
    /// `DAV:collection`, as RFC 5689 §3 requires; a server answers 403
    /// (Forbidden) with [`VALID_RESOURCETYPE`] when it does not.
    pub fn is_collection_type(&self) -> bool {
        self.resource_type()
            .is_none_or(|names| names.iter().any(|n| n.is_dav("collection")))
    }

    /// The properties other than `DAV:resourcetype`, in order: what a
    /// server sets as for `PROPPATCH` once the collection exists.
    pub fn other_properties(&self) -> impl Iterator<Item = &Element> {
        self.properties.iter().filter(|p| p.name != RESOURCETYPE)
    }
}

/// An extended `MKCOL` response body (RFC 5689 §5.2): the status of each
/// property of the request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MkcolResponse {
    /// The properties, grouped by status, with their errors.
    pub propstats: Vec<PropStat>,
}

impl MkcolResponse {
    /// Parses a `DAV:mkcol-response` body.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::parse_as(body, limits, &MKCOL_RESPONSE)
    }

    /// Parses a response body of the same shape under the root `root`,
    /// such as CalDAV's `MKCALENDAR` response.
    pub fn parse_as(body: &[u8], limits: &Limits, root: &Name) -> Result<Self, BodyError> {
        Self::from_element(&xml::parse(body, limits)?, root)
    }

    /// Reads a response element whose name must be `root`; it must hold
    /// at least one `DAV:propstat`.
    pub fn from_element(element: &Element, root: &Name) -> Result<Self, BodyError> {
        if element.name != *root {
            return Err(BodyError::Invalid(root_label(root)));
        }
        let propstats: Vec<PropStat> = element
            .elements()
            .filter(|e| e.name.is_dav("propstat"))
            .map(PropStat::from_element)
            .collect::<Result<_, _>>()?;
        if propstats.is_empty() {
            return Err(BodyError::Invalid("propstat"));
        }
        Ok(Self { propstats })
    }

    /// The `DAV:mkcol-response` element; fails without a propstat.
    pub fn to_element(&self) -> Result<Element, BodyError> {
        self.to_element_as(MKCOL_RESPONSE)
    }

    /// The response element under the root `root`; fails without a
    /// propstat.
    pub fn to_element_as(&self, root: Name) -> Result<Element, BodyError> {
        if self.propstats.is_empty() {
            return Err(BodyError::Invalid("propstat"));
        }
        let mut element = Element::new(root);
        for propstat in &self.propstats {
            element.children.push(Node::Element(propstat.to_element()));
        }
        Ok(element)
    }

    /// Whether every property was set: every propstat has 200 (OK).
    pub fn succeeded(&self) -> bool {
        self.propstats
            .iter()
            .all(|p| p.status == crate::StatusCode::OK)
    }
}

/// The name of `root` for an error: its local name when static (such as
/// `mkcol` or `mkcalendar`).
fn root_label(root: &Name) -> &'static str {
    match root.local {
        Cow::Borrowed(local) => local,
        Cow::Owned(_) => "root element",
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::{String, ToString};
    use alloc::vec;

    use super::*;
    use crate::StatusCode;
    use crate::webdav::Condition;

    const LIMITS: Limits = Limits::DEFAULT;

    const RFC_REQUEST: &str = "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\
        <D:mkcol xmlns:D=\"DAV:\" xmlns:E=\"http://example.com/ns/\">\
          <D:set><D:prop>\
            <D:resourcetype><D:collection/><E:special-resource/></D:resourcetype>\
            <D:displayname>Special Resource</D:displayname>\
          </D:prop></D:set>\
        </D:mkcol>";

    #[test]
    fn rfc_request() {
        // RFC 5689 §3.4.
        let request = ExtendedMkcol::parse(RFC_REQUEST.as_bytes(), &LIMITS).unwrap();
        assert_eq!(request.properties.len(), 2);
        assert_eq!(
            request.resource_type(),
            Some(vec![
                Name::dav("collection"),
                Name::new("http://example.com/ns/", "special-resource"),
            ])
        );
        assert!(request.is_collection_type());
        let others: Vec<&Element> = request.other_properties().collect();
        assert_eq!(others.len(), 1);
        assert_eq!(others[0].text(), "Special Resource");
        let xml = request.to_element().to_document().unwrap();
        assert_eq!(ExtendedMkcol::parse(xml.as_bytes(), &LIMITS), Ok(request));
    }

    #[test]
    fn resource_types_and_errors() {
        let plain = "<mkcol xmlns='DAV:'><set><prop><displayname>x</displayname></prop></set>\
            <set><prop/></set></mkcol>";
        let request = ExtendedMkcol::parse(plain.as_bytes(), &LIMITS).unwrap();
        assert_eq!(request.resource_type(), None);
        assert!(request.is_collection_type());
        let wrong = "<mkcol xmlns='DAV:' xmlns:E='urn:e'><set><prop>\
            <resourcetype><E:thing/></resourcetype></prop></set></mkcol>";
        let request = ExtendedMkcol::parse(wrong.as_bytes(), &LIMITS).unwrap();
        assert!(!request.is_collection_type());
        for bad in [
            "<mkcol xmlns='DAV:'/>",
            "<mkcol xmlns='DAV:'><remove><prop><x/></prop></remove></mkcol>",
            "<mkcol xmlns='DAV:'><set/></mkcol>",
            "<propertyupdate xmlns='DAV:'><set><prop><x/></prop></set></propertyupdate>",
        ] {
            assert!(
                ExtendedMkcol::parse(bad.as_bytes(), &LIMITS).is_err(),
                "{bad}"
            );
        }
        // The same shape under another root (CalDAV's MKCALENDAR).
        let calendar = Name::new("urn:ietf:params:xml:ns:caldav", "mkcalendar");
        let body = "<C:mkcalendar xmlns:D='DAV:' xmlns:C='urn:ietf:params:xml:ns:caldav'>\
            <D:set><D:prop><D:displayname xml:lang='en'>Lisa's Events</D:displayname>\
            </D:prop></D:set></C:mkcalendar>";
        let request = ExtendedMkcol::parse_as(body.as_bytes(), &LIMITS, &calendar).unwrap();
        assert_eq!(request.properties[0].attributes.len(), 1);
        assert_eq!(
            ExtendedMkcol::parse(body.as_bytes(), &LIMITS),
            Err(BodyError::Invalid("mkcol"))
        );
        assert_eq!(
            ExtendedMkcol::parse_as(b"<D:mkcol xmlns:D='DAV:'/>", &LIMITS, &calendar),
            Err(BodyError::Invalid("mkcalendar"))
        );
        let xml = request.to_element_as(calendar.clone()).to_xml().unwrap();
        assert_eq!(
            ExtendedMkcol::parse_as(xml.as_bytes(), &LIMITS, &calendar),
            Ok(request)
        );
    }

    #[test]
    fn rfc_failure_response() {
        // RFC 5689 §3.5.
        let body = "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\
            <D:mkcol-response xmlns:D=\"DAV:\">\
              <D:propstat><D:prop><D:resourcetype/></D:prop>\
                <D:status>HTTP/1.1 403 Forbidden</D:status>\
                <D:error><D:valid-resourcetype /></D:error>\
                <D:responsedescription>Resource type is not\n       supported by this server\
                </D:responsedescription>\
              </D:propstat>\
              <D:propstat><D:prop><D:displayname/></D:prop>\
                <D:status>HTTP/1.1 424 Failed Dependency</D:status>\
              </D:propstat>\
            </D:mkcol-response>";
        let response = MkcolResponse::parse(body.as_bytes(), &LIMITS).unwrap();
        assert!(!response.succeeded());
        assert_eq!(response.propstats[0].status, StatusCode::FORBIDDEN);
        assert_eq!(
            response.propstats[0].error,
            vec![Condition::new(VALID_RESOURCETYPE)]
        );
        assert_eq!(response.propstats[1].status, StatusCode::FAILED_DEPENDENCY);
        let xml = response.to_element().unwrap().to_document().unwrap();
        assert_eq!(MkcolResponse::parse(xml.as_bytes(), &LIMITS), Ok(response));
        let ok = MkcolResponse {
            propstats: vec![PropStat::new(
                vec![Element::new(Name::dav("displayname"))],
                StatusCode::OK,
            )],
        };
        assert!(ok.succeeded());
        assert!(MkcolResponse::default().to_element().is_err());
        assert!(MkcolResponse::parse(b"<mkcol-response xmlns='DAV:'/>", &LIMITS).is_err());
        assert_eq!(EXTENDED_MKCOL.to_string(), String::from("extended-mkcol"));
    }
}
