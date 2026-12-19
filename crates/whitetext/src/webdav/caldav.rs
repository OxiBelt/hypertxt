//! CalDAV (RFC 4791) on [`DavClient`]: `MKCALENDAR`, the reports, the
//! calendar object resources and the calendar home set.

use whitetext_core::caldav::property::{CALENDAR_HOME_SET, calendar_home_set};
use whitetext_core::caldav::{
    CalendarMultiget, CalendarQuery, FreeBusyQuery, MkCalendar, MkCalendarResponse,
};
#[cfg(feature = "caldav-scheduling")]
use whitetext_core::caldav_scheduling::ScheduleTag;
use whitetext_core::etag::EntityTag;
use whitetext_core::icalendar::{self, Component};
use whitetext_core::webdav::{Depth, IfHeader, MultiStatus, Response as DavResponse};

use super::{DavClient, DavError};
use crate::{Body, HeaderMap, HeaderName, HeaderValue, Method, Response};

/// The media type of calendar object resources sent with `PUT` (RFC 4791
/// §4.1, RFC 5545 §8.1).
pub(crate) const CALENDAR: HeaderValue = HeaderValue::from_static("text/calendar; charset=utf-8");

/// A calendar object resource read with [`DavClient::get_calendar_object`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CalendarObject {
    /// The iCalendar object, a `VCALENDAR`.
    pub calendar: Component,
    /// The `ETag` field, for [`ObjectCondition::Match`]; `None` without
    /// one, or one that cannot be read.
    pub etag: Option<EntityTag>,
    /// The `Schedule-Tag` field of a scheduling object resource (RFC 6638
    /// §3.2.10), for [`ObjectCondition::ScheduleTag`]; `None` without one,
    /// or one that cannot be read.
    #[cfg(feature = "caldav-scheduling")]
    pub schedule_tag: Option<ScheduleTag>,
}

/// What [`DavClient::put_calendar_object`] reports of a stored object.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stored {
    /// Whether the request created the resource (201) rather than
    /// replaced it.
    pub created: bool,
    /// The `ETag` field. A server sends a strong one only when it stored
    /// the body as it was sent (RFC 4791 §5.3.4); without one, or with a
    /// weak one (which [`ObjectCondition::Match`] cannot match), the
    /// client reads the object again to learn what was stored and its
    /// entity tag.
    pub etag: Option<EntityTag>,
    /// The `Schedule-Tag` field of a scheduling object resource (RFC 6638
    /// §3.2.10).
    #[cfg(feature = "caldav-scheduling")]
    pub schedule_tag: Option<ScheduleTag>,
}

/// The condition of a write to a calendar object resource
/// ([`DavClient::put_calendar_object`],
/// [`DavClient::delete_calendar_object`]); a server answers 412
/// (Precondition Failed) when it does not hold.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ObjectCondition {
    /// None: the write creates, replaces or removes whatever is there.
    #[default]
    Any,
    /// `If-None-Match: *` (RFC 9110 §13.1.2): only if nothing is at the
    /// URI, so that a new object does not replace another.
    Absent,
    /// `If-Match` (RFC 9110 §13.1.1): only if the resource still has
    /// this entity tag, as read with it. Weak tags never match.
    Match(EntityTag),
    /// `If-Schedule-Tag-Match` (RFC 6638 §3.2.10, §8.3): only if the
    /// scheduling object resource still has this schedule tag. Unlike
    /// `If-Match`, it holds across the changes that a server makes to
    /// the `PARTSTAT` of other attendees, which a `PUT` keeps.
    #[cfg(feature = "caldav-scheduling")]
    ScheduleTag(ScheduleTag),
}

impl ObjectCondition {
    fn add_to(&self, headers: &mut HeaderMap) -> Result<(), DavError> {
        match self {
            Self::Any => {}
            Self::Absent => {
                headers.insert(HeaderName::IF_NONE_MATCH, HeaderValue::from_static("*"));
            }
            Self::Match(tag) => {
                headers.insert(HeaderName::IF_MATCH, tag.to_header_value());
            }
            #[cfg(feature = "caldav-scheduling")]
            Self::ScheduleTag(tag) => {
                let value = HeaderValue::from_vec(tag.to_string().into_bytes())
                    .map_err(|_| DavError::Invalid("schedule tag"))?;
                headers.insert(HeaderName::IF_SCHEDULE_TAG_MATCH, value);
            }
        }
        Ok(())
    }
}

impl DavClient {
    /// `MKCALENDAR` (RFC 4791 §5.3.1): creates a calendar collection at
    /// `uri` with the properties of `request`, all or none.
    ///
    /// Returns the `CALDAV:mkcalendar-response` that a server may send
    /// with 201 (Created), or an empty one; a body that is not one is
    /// ignored, since the calendar was created. When a property cannot
    /// be set the server creates nothing and answers 207 (Multi-Status),
    /// which comes back as [`DavError::Partial`]: a `DAV:multistatus`,
    /// or a `CALDAV:mkcalendar-response` as one response for `uri`.
    /// Other statuses are [`DavError::Status`], with the conditions of
    /// the body, such as
    /// [`CALENDAR_COLLECTION_LOCATION_OK`](whitetext_core::caldav::condition::CALENDAR_COLLECTION_LOCATION_OK)
    /// with 403 (Forbidden).
    pub async fn mkcalendar(
        &self,
        uri: &str,
        request: &MkCalendar,
        condition: Option<&IfHeader>,
    ) -> Result<MkCalendarResponse, DavError> {
        let mut headers = HeaderMap::new();
        if let Some(condition) = condition {
            let value = HeaderValue::from_vec(condition.to_string().into_bytes())
                .map_err(|_| DavError::Invalid("field value"))?;
            headers.insert(HeaderName::IF, value);
        }
        // A request without properties needs no body (RFC 4791 §5.3.1).
        let body = (!request.properties.is_empty()).then(|| request.to_element());
        let response = self.send(Method::MKCALENDAR, uri, headers, body).await?;
        match response.status().as_u16() {
            201 => {
                let body = self.read(response).await.unwrap_or_default();
                if is_blank(&body) {
                    return Ok(MkCalendarResponse::default());
                }
                Ok(MkCalendarResponse::parse(&body, self.limits()).unwrap_or_default())
            }
            207 => {
                let body = self.read(response).await?;
                if let Ok(answer) = MultiStatus::parse(&body, self.limits()) {
                    return Err(DavError::Partial(answer));
                }
                let answer = MkCalendarResponse::parse(&body, self.limits())?;
                let mut multistatus = MultiStatus::default();
                if !answer.propstats.is_empty() {
                    multistatus
                        .responses
                        .push(DavResponse::propstat(uri.to_owned(), answer.propstats));
                }
                Err(DavError::Partial(multistatus))
            }
            _ => Err(self.error(response).await),
        }
    }

    /// The `CALDAV:calendar-query` report (RFC 4791 §7.8) on `uri`: the
    /// calendar object resources within `depth` that match the filter,
    /// with the properties the request names. Each response holds its
    /// calendar data, if asked for, in `CALDAV:calendar-data`, which
    /// [`CalendarData::from_propstat`](whitetext_core::caldav::CalendarData::from_propstat)
    /// reads.
    ///
    /// A server refuses filters it does not support with 403 (Forbidden)
    /// and
    /// [`SUPPORTED_FILTER`](whitetext_core::caldav::condition::SUPPORTED_FILTER),
    /// and may truncate the result with a 507 (Insufficient Storage)
    /// response for `uri` (RFC 4791 §7.8).
    pub async fn calendar_query(
        &self,
        uri: &str,
        depth: Depth,
        request: &CalendarQuery,
    ) -> Result<MultiStatus, DavError> {
        let body = self
            .report_body(uri, Some(depth), request.to_element())
            .await?;
        Ok(MultiStatus::parse(&body, self.limits())?)
    }

    /// The `CALDAV:calendar-multiget` report (RFC 4791 §7.9) on `uri`: the
    /// properties and calendar data of the resources that `request`
    /// lists, at least one ([`DavError::Invalid`] otherwise), in one
    /// response each; those that fail have their status, such as 404
    /// (Not Found). The report is sent without `Depth`, as §7.9 asks.
    pub async fn calendar_multiget(
        &self,
        uri: &str,
        request: &CalendarMultiget,
    ) -> Result<MultiStatus, DavError> {
        if request.hrefs.is_empty() {
            return Err(DavError::Invalid("href"));
        }
        let body = self.report_body(uri, None, request.to_element()).await?;
        Ok(MultiStatus::parse(&body, self.limits())?)
    }

    /// The `CALDAV:free-busy-query` report (RFC 4791 §7.10) on the
    /// collection `uri`: the busy time of the calendar data within
    /// `depth` in the time range, a `VCALENDAR` with one `VFREEBUSY`,
    /// answered with 200 (OK). Calendar data that cannot be parsed with
    /// the default limits of [`icalendar::Limits`] is
    /// [`DavError::Invalid`].
    ///
    /// A server answers 404 (Not Found) when the user may not read the
    /// busy time, and 403 (Forbidden) for a resource that is not a
    /// collection.
    pub async fn free_busy_query(
        &self,
        uri: &str,
        depth: Depth,
        request: &FreeBusyQuery,
    ) -> Result<Component, DavError> {
        let mut headers = HeaderMap::new();
        headers.insert(HeaderName::DEPTH, HeaderValue::from_static(depth.as_str()));
        let response = self
            .send(Method::REPORT, uri, headers, Some(request.to_element()))
            .await?;
        let response = self.expect(response, &[200]).await?;
        self.calendar(response).await
    }

    /// The URLs of the collections that hold the calendars of the
    /// principal `uri`: its `CALDAV:calendar-home-set` (RFC 4791 §6.2.1),
    /// as the server wrote them; empty when it has none.
    pub async fn calendar_home_set(&self, uri: &str) -> Result<Vec<String>, DavError> {
        match self.own_property(uri, &CALENDAR_HOME_SET).await? {
            Some(property) => Ok(calendar_home_set(&property)?),
            None => Ok(Vec::new()),
        }
    }

    /// `GET` of the calendar object resource `uri`, with its entity tag
    /// (and schedule tag) to make later writes conditional. The body is
    /// read up to the size limit and parsed with the default limits of
    /// [`icalendar::Limits`]; one that is not a single iCalendar object
    /// is [`DavError::Invalid`].
    pub async fn get_calendar_object(&self, uri: &str) -> Result<CalendarObject, DavError> {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::ACCEPT,
            HeaderValue::from_static(icalendar::MEDIA_TYPE),
        );
        let response = self.send(Method::GET, uri, headers, None).await?;
        let response = self.expect(response, &[200]).await?;
        let etag = etag(&response);
        #[cfg(feature = "caldav-scheduling")]
        let schedule_tag = super::schedule::schedule_tag(&response);
        Ok(CalendarObject {
            calendar: self.calendar(response).await?,
            etag,
            #[cfg(feature = "caldav-scheduling")]
            schedule_tag,
        })
    }

    /// `PUT` of `calendar`, an iCalendar object, at `uri` (RFC 4791
    /// §5.3.2) if `condition` holds.
    ///
    /// A server refuses objects that break its rules with 403 (Forbidden)
    /// or 409 (Conflict) and a precondition (RFC 4791 §5.3.2.1), such as
    /// [`NO_UID_CONFLICT`](whitetext_core::caldav::condition::NO_UID_CONFLICT)
    /// with the URL of the object that has the `UID` already; they come
    /// back as [`DavError::Status`]. A calendar with an invalid name is
    /// [`DavError::Invalid`].
    pub async fn put_calendar_object(
        &self,
        uri: &str,
        calendar: &Component,
        condition: &ObjectCondition,
    ) -> Result<Stored, DavError> {
        let text = calendar
            .to_text()
            .map_err(|_| DavError::Invalid("calendar data"))?;
        let mut headers = HeaderMap::new();
        headers.insert(HeaderName::CONTENT_TYPE, CALENDAR);
        condition.add_to(&mut headers)?;
        let response = self
            .send_body(Method::PUT, uri, headers, Body::full(text))
            .await?;
        let response = self.expect(response, &[200, 201, 204]).await?;
        Ok(Stored {
            created: response.status().as_u16() == 201,
            etag: etag(&response),
            #[cfg(feature = "caldav-scheduling")]
            schedule_tag: super::schedule::schedule_tag(&response),
        })
    }

    /// `DELETE` of the calendar object resource `uri` if `condition`
    /// holds.
    pub async fn delete_calendar_object(
        &self,
        uri: &str,
        condition: &ObjectCondition,
    ) -> Result<(), DavError> {
        let mut headers = HeaderMap::new();
        condition.add_to(&mut headers)?;
        let response = self.send(Method::DELETE, uri, headers, None).await?;
        self.expect(response, &[200, 202, 204]).await.map(drop)
    }

    /// Reads a body that holds one iCalendar object.
    async fn calendar(&self, response: Response<Body>) -> Result<Component, DavError> {
        let body = self.read(response).await?;
        let calendar = Component::parse(&body, &icalendar::Limits::DEFAULT)
            .map_err(|_| DavError::Invalid("calendar data"))?;
        if !calendar.name.eq_ignore_ascii_case("VCALENDAR") {
            return Err(DavError::Invalid("calendar data"));
        }
        Ok(calendar)
    }
}

/// The `ETag` field of `response`, if it holds one entity tag.
fn etag(response: &Response<Body>) -> Option<EntityTag> {
    let value = response.headers().get(HeaderName::ETAG)?;
    EntityTag::parse(value.as_bytes()).ok()
}

/// Whether a body holds only whitespace.
fn is_blank(body: &[u8]) -> bool {
    body.iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
}
