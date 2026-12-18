//! The `CALDAV:schedule-response` body of a `POST` to a scheduling Outbox
//! (RFC 6638 §5, §10).

use alloc::string::String;
use alloc::vec::Vec;

use super::param::ItipStatus;
use crate::caldav::CalendarData;
use crate::caldav::name;
use crate::caldav::xml::{parse_root, required, single, trim};
use crate::webdav::body::{href, value_text};
use crate::webdav::xml::{Element, Limits, Name, Node};
use crate::webdav::{BodyError, Condition};

/// `CALDAV:schedule-response` (§10.1), the root of the body.
pub const SCHEDULE_RESPONSE: Name = name("schedule-response");

/// The answer for one recipient, a `CALDAV:response` (§10.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientResponse {
    /// The recipient's calendar user address (`CALDAV:recipient`).
    pub recipient: String,
    /// The `REQUEST-STATUS` value (`CALDAV:request-status`), such as
    /// `2.0;Success`.
    pub request_status: String,
    /// The busy time, a `VFREEBUSY` with `METHOD:REPLY`, on success.
    pub calendar_data: Option<CalendarData>,
    /// The conditions of a `DAV:error`, if any.
    pub error: Vec<Condition>,
    /// A `DAV:responsedescription`, if any.
    pub description: Option<String>,
}

impl RecipientResponse {
    /// An answer with `status` and its description, without data.
    pub fn new(recipient: impl Into<String>, status: ItipStatus) -> Self {
        Self {
            recipient: recipient.into(),
            request_status: status.request_status(),
            calendar_data: None,
            error: Vec::new(),
            description: None,
        }
    }

    /// The code of the request status, if it starts with one.
    pub fn status(&self) -> Option<ItipStatus> {
        ItipStatus::of_request_status(&self.request_status)
    }

    fn from_element(element: &Element) -> Result<Self, BodyError> {
        let recipient = required(element, "recipient").map_err(BodyError::Invalid)?;
        let recipient = crate::webdav::body::required(recipient, "href")?;
        let status = required(element, "request-status").map_err(BodyError::Invalid)?;
        let calendar_data = single(element, "calendar-data")
            .map_err(BodyError::Invalid)?
            .map(CalendarData::from_element)
            .transpose()?;
        let error = crate::webdav::body::single(element, "error")?
            .map(Condition::from_error)
            .unwrap_or_default();
        let description =
            crate::webdav::body::single(element, "responsedescription")?.map(Element::text);
        Ok(Self {
            recipient: value_text(recipient),
            request_status: String::from(trim(&status.text())),
            calendar_data,
            error,
            description,
        })
    }

    fn to_element(&self) -> Element {
        let mut element = Element::new(name("response"))
            .with_child(Element::new(name("recipient")).with_child(href(self.recipient.as_str())))
            .with_child(
                Element::new(name("request-status")).with_text(self.request_status.as_str()),
            );
        if let Some(data) = &self.calendar_data {
            element.children.push(Node::Element(data.to_element()));
        }
        if !self.error.is_empty() {
            element
                .children
                .push(Node::Element(Condition::to_error(&self.error)));
        }
        if let Some(description) = &self.description {
            element.children.push(Node::Element(
                Element::new(Name::dav("responsedescription")).with_text(description.as_str()),
            ));
        }
        element
    }
}

/// The `CALDAV:schedule-response` body (§10.1): one answer per recipient.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScheduleResponse {
    /// The answers, in order.
    pub responses: Vec<RecipientResponse>,
}

impl ScheduleResponse {
    /// Parses the body. Elements that RFC 6638 does not define are
    /// ignored.
    pub fn parse(body: &[u8], limits: &Limits) -> Result<Self, BodyError> {
        Self::from_element(&parse_root(body, limits, "schedule-response")?)
    }

    /// Reads a `CALDAV:schedule-response` element.
    pub fn from_element(element: &Element) -> Result<Self, BodyError> {
        if element.name != SCHEDULE_RESPONSE {
            return Err(BodyError::Invalid("schedule-response"));
        }
        Ok(Self {
            responses: element
                .elements()
                .filter(|e| crate::caldav::is_caldav(&e.name, "response"))
                .map(RecipientResponse::from_element)
                .collect::<Result<_, _>>()?,
        })
    }

    /// The element, to write with
    /// [`Element::to_document`](crate::webdav::xml::Element::to_document).
    pub fn to_element(&self) -> Element {
        let mut element = Element::new(SCHEDULE_RESPONSE);
        for response in &self.responses {
            element.children.push(Node::Element(response.to_element()));
        }
        element
    }
}
