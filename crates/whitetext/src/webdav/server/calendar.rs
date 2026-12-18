//! The CalDAV reports (RFC 4791 §7.8–§7.10): `calendar-query`,
//! `calendar-multiget` and `free-busy-query`.
//!
//! Each report evaluates its objects within one
//! [`EvalBudget::for_report`], of which each object takes a share capped
//! at [`EvalBudget::DEFAULT`]; when the budget runs out the report fails
//! with 507 (Insufficient Storage) and
//! `DAV:number-of-matches-within-limits`, rather than answer from part of
//! the data. A query that finds more objects than the report limits
//! allow is truncated, with a 507 response for the request URI. The
//! objects a report reads and parses count against
//! `with_max_report_input`: a query that reaches it is truncated in the
//! same way, a multiget or `free-busy-query` fails with 507.

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use whitetext_core::caldav::condition::{
    SUPPORTED_CALENDAR_DATA, SUPPORTED_COLLATION, VALID_CALENDAR_DATA, VALID_FILTER,
};
use whitetext_core::caldav::property::CALENDAR_DATA;
use whitetext_core::caldav::{
    CalendarData, CalendarDataRequest, CalendarMultiget, CalendarQuery, EvalBudget, EvalError,
    Filter, FreeBusy, FreeBusyQuery, SupportedCalendarData, SupportedCollationSet, TimeRange,
};
use whitetext_core::icalendar::{self, Component, LocalDateTime, TimeZone, Timezones};
use whitetext_core::webdav::Condition;
use whitetext_core::webdav::xml::{Element, Name};

use super::collection::Kind;
use super::live::Parents;
use super::path::DavPath;
use super::report::{Answer, Input, Target, names, properties, too_many};
use super::{Found, Inner, error, status};
use crate::{Body, HeaderName, HeaderValue, Response, ResponseHead, StatusCode};

/// The `PRODID` of the busy time the server computes.
const PRODID: &str = "-//whitetext//CalDAV server//EN";

/// How far a busy time query without an end reaches: a year after its
/// start, which the answer's `DTEND` reports (RFC 4791 §7.10).
const FREE_BUSY_HORIZON: i64 = 366 * 86_400;

impl Inner {
    /// `CALDAV:calendar-query` (RFC 4791 §7.8).
    pub(super) async fn calendar_query(
        &self,
        target: &Target,
        root: &Element,
    ) -> Result<Response<Body>, Response<Body>> {
        let query =
            CalendarQuery::from_element(root).map_err(|failure| match failure.condition() {
                Some(condition) => forbidden(condition),
                None => status(StatusCode::BAD_REQUEST),
            })?;
        check_request(query.calendar_data.as_ref(), Some(&query.filter))?;
        let (collection, objects) = self.query_scope(target, Kind::Calendar).await?;
        let floating = match query.zone(&icalendar::Limits::DEFAULT) {
            Ok(Some(zone)) => Some(zone),
            Ok(None) => collection.timezone(),
            Err(_) => return Err(forbidden(VALID_CALENDAR_DATA)),
        };
        let wants_data = names(query.properties.as_ref(), &CALENDAR_DATA);
        let request = properties(query.properties.as_ref());
        let mut budget = EvalBudget::for_report(objects.len());
        let mut input = Input::new(self);
        let mut answer = Answer::new(self);
        let mut parents = Parents::default();
        parents.known(&target.path, Some(Kind::Calendar));
        for (path, _) in objects {
            let Some(object) = self.read_object(&path).await? else {
                continue;
            };
            if !input.charge(object.data.len()) {
                answer.truncate(target.href());
                break;
            }
            let Ok(calendar) = Component::parse(&object.data, &icalendar::Limits::DEFAULT) else {
                continue;
            };
            let mut share = budget.take(EvalBudget::DEFAULT);
            let evaluated = evaluate(
                Some(&query.filter),
                &calendar,
                floating.as_ref(),
                wants_data.then_some(query.calendar_data.as_ref()),
                &object.data,
                &mut share,
            );
            budget.restore(share);
            let Some(data) = evaluated.map_err(failed)? else {
                continue;
            };
            let size = data.as_ref().map_or(0, |d| d.text().len());
            if answer.full(size) {
                answer.truncate(target.href());
                break;
            }
            let response = self
                .describe(
                    &path,
                    &object.metadata,
                    &request,
                    data.into_iter().collect(),
                    &mut parents,
                )
                .await?;
            answer.push(response, size);
        }
        answer.into_response()
    }

    /// `CALDAV:calendar-multiget` (RFC 4791 §7.9) on a calendar or one
    /// of its objects: the objects the request lists, each once, which
    /// must be below the request URI (or be it); others get 403
    /// (Forbidden). More than the report limits allow, or than the bytes
    /// of objects a report reads, fail with 507.
    pub(super) async fn calendar_multiget(
        &self,
        target: &Target,
        root: &Element,
    ) -> Result<Response<Body>, Response<Body>> {
        let request =
            CalendarMultiget::from_element(root).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        check_request(request.calendar_data.as_ref(), None)?;
        if request.hrefs.len() > self.ext.max_report_results {
            return Err(too_many());
        }
        self.multiget_scope(target, Kind::Calendar).await?;
        let wants_data = names(request.properties.as_ref(), &CALENDAR_DATA);
        let properties = properties(request.properties.as_ref());
        let mut budget = EvalBudget::for_report(request.hrefs.len());
        let mut input = Input::new(self);
        let mut answer = Answer::new(self);
        let mut parents = Parents::default();
        // The floating zone of each calendar, read once.
        let mut zones: HashMap<DavPath, Option<Option<TimeZone>>> = HashMap::new();
        // Each resource is answered once, however often it is named.
        let mut seen: HashSet<Result<DavPath, &str>> = HashSet::new();
        for href in &request.hrefs {
            let path = target.resolve(href);
            if !seen.insert(path.clone().ok_or(href.as_str())) {
                continue;
            }
            let Some(path) = path else {
                answer.not_found(href.clone());
                continue;
            };
            if !target.holds(&path) {
                answer.status(href.clone(), StatusCode::FORBIDDEN);
                continue;
            }
            let metadata = match self.find(&path).await {
                Ok(Found::File(metadata) | Found::Collection(metadata)) => metadata,
                _ => {
                    answer.not_found(href.clone());
                    continue;
                }
            };
            let mut data = None;
            let mut metadata = metadata;
            if metadata.is_file()
                && wants_data
                && let Some(parent) = path.parent()
            {
                if !zones.contains_key(&parent) {
                    let calendar = self
                        .collection(&parent)
                        .await?
                        .filter(|c| c.kind == Kind::Calendar);
                    parents.known(&parent, calendar.as_ref().map(|c| c.kind));
                    zones.insert(parent.clone(), calendar.map(|c| c.timezone()));
                }
                let object = match zones.get(&parent) {
                    Some(Some(_)) => self.read_object(&path).await?,
                    _ => None,
                };
                if object
                    .as_ref()
                    .is_some_and(|object| !input.charge(object.data.len()))
                {
                    return Err(too_many());
                }
                let calendar = object.as_ref().and_then(|object| {
                    Component::parse(&object.data, &icalendar::Limits::DEFAULT).ok()
                });
                if let (Some(object), Some(calendar)) = (&object, &calendar) {
                    let floating = zones.get(&parent).cloned().flatten().flatten();
                    let mut share = budget.take(EvalBudget::DEFAULT);
                    let evaluated = evaluate(
                        None,
                        calendar,
                        floating.as_ref(),
                        Some(request.calendar_data.as_ref()),
                        &object.data,
                        &mut share,
                    );
                    budget.restore(share);
                    data = evaluated.map_err(failed)?.flatten();
                    metadata = object.metadata.clone();
                }
            }
            let size = data.as_ref().map_or(0, |d| d.text().len());
            if answer.full(size) {
                return Err(too_many());
            }
            let extra = data.into_iter().collect();
            let response = self
                .describe(&path, &metadata, &properties, extra, &mut parents)
                .await?;
            answer.push(response, size);
        }
        answer.into_response()
    }

    /// `CALDAV:free-busy-query` (RFC 4791 §7.10): the busy time of the
    /// objects in scope, in a `VCALENDAR` answered with 200 (OK). The
    /// server has no access control, so everyone may read busy time
    /// (`CALDAV:read-free-busy`).
    pub(super) async fn free_busy_query(
        &self,
        target: &Target,
        root: &Element,
    ) -> Result<Response<Body>, Response<Body>> {
        let request =
            FreeBusyQuery::from_element(root).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        let (collection, objects) = self.query_scope(target, Kind::Calendar).await?;
        let mut range = request.time_range;
        if let (Some(start), None) = (range.start, range.end) {
            let end =
                LocalDateTime::from_seconds(start.seconds().saturating_add(FREE_BUSY_HORIZON));
            range = TimeRange::new(Some(start), end).unwrap_or(range);
        }
        let floating = collection.timezone();
        let mut busy = FreeBusy::new(range);
        let mut budget = EvalBudget::for_report(objects.len());
        let mut input = Input::new(self);
        for (path, _) in objects {
            let Some(object) = self.read_object(&path).await? else {
                continue;
            };
            if !input.charge(object.data.len()) {
                return Err(too_many());
            }
            let Ok(calendar) = Component::parse(&object.data, &icalendar::Limits::DEFAULT) else {
                continue;
            };
            let mut share = budget.take(EvalBudget::DEFAULT);
            let added = Timezones::from_calendar_metered(&calendar, &mut share).and_then(|zones| {
                let zones = zones.unwrap_or_default().with_floating(floating.clone());
                busy.add(&calendar, &zones, &mut share)
            });
            budget.restore(share);
            added.map_err(failed)?;
        }
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
        let now = LocalDateTime::from_seconds(seconds)
            .ok_or_else(|| status(StatusCode::INTERNAL_SERVER_ERROR))?;
        let text = busy
            .to_calendar(PRODID, now)
            .to_text()
            .map_err(|_| status(StatusCode::INTERNAL_SERVER_ERROR))?;
        let mut response = Response::new(ResponseHead::new(StatusCode::OK), Body::full(text));
        response.headers_mut().insert(
            HeaderName::CONTENT_TYPE,
            HeaderValue::from_static("text/calendar; charset=utf-8"),
        );
        Ok(response)
    }
}

/// 403 (Forbidden) with the precondition `name`.
fn forbidden(name: Name) -> Response<Body> {
    error(StatusCode::FORBIDDEN, &[Condition::new(name)])
}

/// The answer to an evaluation that failed.
fn failed(failure: EvalError) -> Response<Body> {
    match failure {
        EvalError::Exhausted => too_many(),
        EvalError::UnsupportedCollation(_) => forbidden(SUPPORTED_COLLATION),
        EvalError::TooDeep => forbidden(VALID_FILTER),
    }
}

/// Checks what a report asks for before it reads data: the media type of
/// the calendar data (`CALDAV:supported-calendar-data`) and the
/// collations of the filter (`CALDAV:supported-collation`).
fn check_request(
    data: Option<&CalendarDataRequest>,
    filter: Option<&Filter>,
) -> Result<(), Response<Body>> {
    if let Some(data) = data
        && !SupportedCalendarData::default().supports(&data.data_type)
    {
        return Err(forbidden(SUPPORTED_CALENDAR_DATA));
    }
    if filter.is_some_and(|f| {
        f.unsupported_collation(&SupportedCollationSet::default())
            .is_some()
    }) {
        return Err(forbidden(SUPPORTED_COLLATION));
    }
    Ok(())
}

/// Evaluates `filter` (none matches all) against `calendar`, its
/// floating times in `floating`, within `budget`: `None` if it does not
/// match, or else the `CALDAV:calendar-data` if `data` asks for it
/// (`Some`, with the request's element if it has one).
fn evaluate(
    filter: Option<&Filter>,
    calendar: &Component,
    floating: Option<&TimeZone>,
    data: Option<Option<&CalendarDataRequest>>,
    raw: &[u8],
    budget: &mut EvalBudget,
) -> Result<Option<Option<Element>>, EvalError> {
    // Zones that cannot be read leave their `TZID`s unknown.
    let zones = Timezones::from_calendar_metered(calendar, budget)?
        .unwrap_or_default()
        .with_floating(floating.cloned());
    if let Some(filter) = filter
        && !filter.matches(calendar, &zones, budget)?
    {
        return Ok(None);
    }
    let Some(request) = data else {
        return Ok(Some(None));
    };
    let shaping = request
        .filter(|r| r.comp.is_some() || r.recurrence.is_some() || r.limit_freebusy_set.is_some());
    let stored = || String::from_utf8_lossy(raw).into_owned();
    let text = match shaping {
        Some(request) => request
            .shape(calendar, &zones, budget)?
            .to_text()
            .unwrap_or_else(|_| stored()),
        // As stored, so that it has the entity tag's content.
        None => stored(),
    };
    Ok(Some(Some(CalendarData::new(text).to_element())))
}
