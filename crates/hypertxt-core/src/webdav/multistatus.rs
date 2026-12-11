//! The 207 (Multi-Status) response body (RFC 4918 §13, §14.16, §14.24).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::body::{BodyError, expect, href, hrefs, parse_root, required, text_element, value_text};
use super::xml::{Element, Limits, Name, Node};
use crate::StatusCode;

/// A `DAV:multistatus` body: one response per resource.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiStatus {
    /// The responses.
    pub responses: Vec<Response>,
    /// `DAV:responsedescription`, text for people.
    pub description: Option<String>,
}

/// The result for one or more resources: a status for each, or the
/// properties of one grouped by status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The resources: one for [`Outcome::PropStat`], one or more for
    /// [`Outcome::Status`].
    pub hrefs: Vec<String>,
    /// What happened.
    pub outcome: Outcome,
    /// `DAV:error`: the preconditions or postconditions that failed.
    pub error: Option<Element>,
    /// `DAV:responsedescription`.
    pub description: Option<String>,
    /// `DAV:location`: where the resource is now, for a 3xx status.
    pub location: Option<String>,
}

/// The two forms of a response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// One status for all the resources.
    Status(StatusCode),
    /// Properties of the resource, grouped by status.
    PropStat(Vec<PropStat>),
}

/// Properties with the same status (RFC 4918 §14.22).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropStat {
    /// The property elements: with their values, or empty when only names
    /// are reported or the status is an error.
    pub properties: Vec<Element>,
    /// The status of these properties.
    pub status: StatusCode,
    /// `DAV:error`.
    pub error: Option<Element>,
    /// `DAV:responsedescription`.
    pub description: Option<String>,
}

impl MultiStatus {
    /// Parses a 207 response body. Unknown elements are ignored (RFC 4918
    /// §17).
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "multistatus")?)
    }

    /// Reads a `DAV:multistatus` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "multistatus")?;
        let mut responses = Vec::new();
        for child in element.elements().filter(|e| e.name.is_dav("response")) {
            responses.push(Response::from_element(child)?);
        }
        Ok(Self {
            responses,
            description: element.dav_child("responsedescription").map(Element::text),
        })
    }

    /// The `DAV:multistatus` element.
    pub fn to_element(&self) -> Element {
        let mut root = Element::new(Name::dav("multistatus"));
        for response in &self.responses {
            root.children.push(Node::Element(response.to_element()));
        }
        if let Some(text) = &self.description {
            root = root.with_child(text_element("responsedescription", text.as_str()));
        }
        root
    }
}

impl Response {
    /// A response with one status for `hrefs`.
    pub fn status(hrefs: Vec<String>, status: StatusCode) -> Self {
        Self {
            hrefs,
            outcome: Outcome::Status(status),
            error: None,
            description: None,
            location: None,
        }
    }

    /// A response with the properties of `href`.
    pub fn propstat(href: String, propstats: Vec<PropStat>) -> Self {
        Self {
            hrefs: alloc::vec![href],
            outcome: Outcome::PropStat(propstats),
            error: None,
            description: None,
            location: None,
        }
    }

    /// Reads a `DAV:response` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "response")?;
        let hrefs = hrefs(element);
        if hrefs.is_empty() {
            return Err(BodyError::Invalid("href"));
        }
        let propstats: Vec<PropStat> = element
            .elements()
            .filter(|e| e.name.is_dav("propstat"))
            .map(PropStat::from_element)
            .collect::<Result<_, _>>()?;
        let outcome = match element.dav_child("status") {
            Some(status) if propstats.is_empty() => Outcome::Status(parse_status(status)?),
            None if !propstats.is_empty() && hrefs.len() == 1 => Outcome::PropStat(propstats),
            _ => return Err(BodyError::Invalid("response")),
        };
        Ok(Self {
            hrefs,
            outcome,
            error: element.dav_child("error").cloned(),
            description: element.dav_child("responsedescription").map(Element::text),
            location: element
                .dav_child("location")
                .and_then(|l| l.dav_child("href"))
                .map(value_text),
        })
    }

    /// The `DAV:response` element.
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(Name::dav("response"));
        // A propstat response names one resource.
        let count = match self.outcome {
            Outcome::PropStat(_) => 1,
            Outcome::Status(_) => self.hrefs.len(),
        };
        for uri in self.hrefs.iter().take(count) {
            element = element.with_child(href(uri.as_str()));
        }
        match &self.outcome {
            Outcome::Status(status) => element = element.with_child(status_element(*status)),
            Outcome::PropStat(propstats) => {
                for propstat in propstats {
                    element = element.with_child(propstat.to_element());
                }
            }
        }
        if let Some(error) = &self.error {
            element = element.with_child(error.clone());
        }
        if let Some(text) = &self.description {
            element = element.with_child(text_element("responsedescription", text.as_str()));
        }
        if let Some(location) = &self.location {
            element = element.with_child(
                Element::new(Name::dav("location")).with_child(href(location.as_str())),
            );
        }
        element
    }
}

impl PropStat {
    /// Properties with a status.
    pub fn new(properties: Vec<Element>, status: StatusCode) -> Self {
        Self {
            properties,
            status,
            error: None,
            description: None,
        }
    }

    /// Reads a `DAV:propstat` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        expect(element, "propstat")?;
        let properties = required(element, "prop")?.elements().cloned().collect();
        Ok(Self {
            properties,
            status: parse_status(required(element, "status")?)?,
            error: element.dav_child("error").cloned(),
            description: element.dav_child("responsedescription").map(Element::text),
        })
    }

    /// The `DAV:propstat` element.
    pub fn to_element(&self) -> Element {
        let mut prop = Element::new(Name::dav("prop"));
        for property in &self.properties {
            prop.children.push(Node::Element(property.clone()));
        }
        let mut element = Element::new(Name::dav("propstat"))
            .with_child(prop)
            .with_child(status_element(self.status));
        if let Some(error) = &self.error {
            element = element.with_child(error.clone());
        }
        if let Some(text) = &self.description {
            element = element.with_child(text_element("responsedescription", text.as_str()));
        }
        element
    }
}

/// The status code of a `DAV:status` element, a status line such as
/// `HTTP/1.1 200 OK` (RFC 4918 §14.28). The protocol version and reason
/// phrase are not checked: they carry no meaning here.
fn parse_status(element: &Element) -> Result<StatusCode, BodyError> {
    let text = value_text(element);
    let mut parts = text.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") {
        return Err(BodyError::Invalid("status"));
    }
    StatusCode::from_bytes(code.as_bytes()).map_err(|_| BodyError::Invalid("status"))
}

/// A `DAV:status` element for `status`.
fn status_element(status: StatusCode) -> Element {
    let line = match status.canonical_reason() {
        Some(reason) => format!("HTTP/1.1 {} {reason}", status.as_u16()),
        None => format!("HTTP/1.1 {} ", status.as_u16()),
    };
    text_element("status", line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4918_example() {
        // RFC 4918 §9.1.3, abridged.
        let body = "<?xml version='1.0' encoding='utf-8' ?>\
            <D:multistatus xmlns:D='DAV:'>\
            <D:response xmlns:R='http://ns.example.com/boxschema/'>\
            <D:href>http://www.example.com/file</D:href>\
            <D:propstat><D:prop><R:bigbox><R:BoxType>Box type A</R:BoxType></R:bigbox>\
            <R:author><R:Name>J.J. Johnson</R:Name></R:author></D:prop>\
            <D:status>HTTP/1.1 200 OK</D:status></D:propstat>\
            <D:propstat><D:prop><R:DingALing/><R:Random/></D:prop>\
            <D:status>HTTP/1.1 403 Forbidden</D:status>\
            <D:responsedescription> The user does not have access to the \
            DingALing property. </D:responsedescription></D:propstat>\
            </D:response>\
            <D:responsedescription> There has been an access violation error.\
            </D:responsedescription></D:multistatus>";
        let ms = MultiStatus::parse(body.as_bytes(), &Limits::DEFAULT).unwrap();
        assert_eq!(ms.responses.len(), 1);
        let response = &ms.responses[0];
        assert_eq!(response.hrefs, ["http://www.example.com/file"]);
        let Outcome::PropStat(propstats) = &response.outcome else {
            panic!("{response:?}");
        };
        assert_eq!(propstats[0].status, StatusCode::OK);
        assert_eq!(propstats[0].properties.len(), 2);
        assert_eq!(propstats[1].status, StatusCode::FORBIDDEN);
        assert!(
            ms.description
                .as_deref()
                .unwrap()
                .contains("access violation")
        );
        let again = ms.to_element().to_document().unwrap();
        assert_eq!(
            MultiStatus::parse(again.as_bytes(), &Limits::DEFAULT),
            Ok(ms)
        );
    }

    #[test]
    fn status_responses() {
        let mut locked = Response::status(
            alloc::vec![String::from("/a"), String::from("/b")],
            StatusCode::LOCKED,
        );
        locked.error = Some(
            Element::new(Name::dav("error"))
                .with_child(Element::new(Name::dav("lock-token-submitted"))),
        );
        let mut moved = Response::status(alloc::vec![String::from("/c")], StatusCode::FOUND);
        moved.location = Some(String::from("/d"));
        let ms = MultiStatus {
            responses: alloc::vec![locked, moved],
            description: None,
        };
        let xml = ms.to_element().to_document().unwrap();
        assert!(xml.contains("<D:status>HTTP/1.1 423 Locked</D:status>"));
        assert_eq!(MultiStatus::parse(xml.as_bytes(), &Limits::DEFAULT), Ok(ms));
        assert!(MultiStatus::parse(b"<multistatus xmlns='DAV:'/>", &Limits::DEFAULT).is_ok());
    }

    #[test]
    fn invalid_responses() {
        for bad in [
            "<response><status>HTTP/1.1 200 OK</status></response>",
            "<response><href>/a</href></response>",
            "<response><href>/a</href><status>200 OK</status></response>",
            "<response><href>/a</href><status>HTTP/1.1 2000</status></response>",
            "<response><href>/a</href><href>/b</href>\
             <propstat><prop/><status>HTTP/1.1 200 OK</status></propstat></response>",
            "<response><href>/a</href><status>HTTP/1.1 200 OK</status>\
             <propstat><prop/><status>HTTP/1.1 200 OK</status></propstat></response>",
            "<response><href>/a</href><propstat><prop/></propstat></response>",
        ] {
            let body = format!("<multistatus xmlns='DAV:'>{bad}</multistatus>");
            let parsed = MultiStatus::parse(body.as_bytes(), &Limits::DEFAULT);
            assert!(matches!(parsed, Err(BodyError::Invalid(_))), "{bad}");
        }
    }
}
