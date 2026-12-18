//! Scheduling extensions to CalDAV (RFC 6638) on [`DavClient`]: the
//! Outbox of a principal and busy time requests to it.

use whitetext_core::caldav_scheduling::property::{
    SCHEDULE_INBOX_URL, SCHEDULE_OUTBOX_URL, href_property,
};
use whitetext_core::caldav_scheduling::{FreeBusyRequest, Limits, ScheduleResponse, ScheduleTag};
use whitetext_core::icalendar::Component;
use whitetext_core::webdav::xml::Name;

use super::caldav::CALENDAR;
use super::{DavClient, DavError};
use crate::{Body, HeaderMap, HeaderName, Method, Response};

impl DavClient {
    /// The URL of the scheduling Outbox of the principal `uri`, its
    /// `CALDAV:schedule-outbox-URL` (RFC 6638 §2.1.1), to which busy time
    /// requests go; `None` when it has none.
    pub async fn schedule_outbox_url(&self, uri: &str) -> Result<Option<String>, DavError> {
        self.href_property(uri, &SCHEDULE_OUTBOX_URL).await
    }

    /// The URL of the scheduling Inbox of the principal `uri`, its
    /// `CALDAV:schedule-inbox-URL` (RFC 6638 §2.2.1), where the messages
    /// for the user arrive; `None` when it has none.
    pub async fn schedule_inbox_url(&self, uri: &str) -> Result<Option<String>, DavError> {
        self.href_property(uri, &SCHEDULE_INBOX_URL).await
    }

    /// A busy time request (RFC 6638 §5, RFC 5546 §3.3.2): `POST` of
    /// `calendar`, a `VCALENDAR` with `METHOD:REQUEST` and one
    /// `VFREEBUSY` that lists the `ATTENDEE`s, to the Outbox `outbox`.
    /// The answer, with 200 (OK), holds a `CALDAV:response` for each
    /// recipient: its request status and, on success, its busy time.
    ///
    /// The request is checked first as a server checks it
    /// ([`FreeBusyRequest::from_calendar`], with the default
    /// [`Limits`]): one that is not a valid busy time request is
    /// [`DavError::Invalid`] and is not sent. A server refuses an
    /// `ORGANIZER` that is not the Outbox owner's with 403 (Forbidden)
    /// and
    /// [`VALID_ORGANIZER`](whitetext_core::caldav_scheduling::condition::VALID_ORGANIZER),
    /// as [`DavError::Status`].
    ///
    /// `POST` is not idempotent, so a request is not sent again when a
    /// pooled connection turns out to be closed.
    pub async fn request_free_busy(
        &self,
        outbox: &str,
        calendar: &Component,
    ) -> Result<ScheduleResponse, DavError> {
        FreeBusyRequest::from_calendar(calendar, &Limits::DEFAULT)
            .map_err(|_| DavError::Invalid("busy time request"))?;
        let text = calendar
            .to_text()
            .map_err(|_| DavError::Invalid("calendar data"))?;
        let mut headers = HeaderMap::new();
        headers.insert(HeaderName::CONTENT_TYPE, CALENDAR);
        let response = self
            .send_body(Method::POST, outbox, headers, Body::full(text))
            .await?;
        let response = self.expect(response, &[200]).await?;
        let body = self.read(response).await?;
        Ok(ScheduleResponse::parse(&body, self.limits())?)
    }

    /// The URL of the property `name` of `uri`, which holds one
    /// `DAV:href`.
    async fn href_property(&self, uri: &str, name: &Name) -> Result<Option<String>, DavError> {
        match self.own_property(uri, name).await? {
            Some(property) => Ok(Some(href_property(&property)?)),
            None => Ok(None),
        }
    }
}

/// The `Schedule-Tag` field of `response`, if it holds a tag.
pub(crate) fn schedule_tag(response: &Response<Body>) -> Option<ScheduleTag> {
    let value = response.headers().get(HeaderName::SCHEDULE_TAG)?;
    ScheduleTag::parse(value.as_bytes()).ok()
}
