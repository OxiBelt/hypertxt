//! Busy time requests (RFC 6638 §5): a `POST` of a `VFREEBUSY` with
//! `METHOD:REQUEST` to the Outbox of a calendar user, answered with a
//! `CALDAV:schedule-response` that holds the busy time of each recipient
//! that is a calendar user of the server, from the objects of its
//! calendars.

use whitetext_core::caldav::condition::SUPPORTED_CALENDAR_DATA;
use whitetext_core::caldav::{EvalBudget, FreeBusy};
use whitetext_core::caldav_scheduling::property::SCHEDULE_CALENDAR_TRANSP;
use whitetext_core::caldav_scheduling::{
    FreeBusyRequest, ItipStatus, ScheduleCalendarTransp, ScheduleResponse,
};
use whitetext_core::icalendar::{self, Component, Timezones};

use super::path::DavPath;
use super::plan::refusal;
use super::report::too_many;
use super::scheduling::{PRODID, forbidden, too_large, utc_now};
use super::{ALLOW_FIELD, Exchange, Found, Inner, status, xml};
use crate::{Body, HeaderName, Response, StatusCode};

/// The objects of a recipient's calendars to read, with the floating
/// zone of their calendar.
type Objects = Vec<(DavPath, Option<icalendar::TimeZone>)>;

impl Inner {
    /// `POST` (RFC 6638 §5): a busy time request to an Outbox; other
    /// resources get 405 (Method Not Allowed).
    pub(super) async fn post(
        &self,
        mut exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        let Some((user, false)) = self.scheduling().mailbox(&exchange.path) else {
            let mut response = status(StatusCode::METHOD_NOT_ALLOWED);
            response.headers_mut().insert(ALLOW_FIELD, self.allow());
            return Err(response);
        };
        if !matches!(self.find(&exchange.path).await?, Found::Collection(_)) {
            return Err(status(StatusCode::NOT_FOUND));
        }
        self.check_if(&exchange).await?;
        let content_type = exchange
            .head
            .headers
            .get(HeaderName::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let essence = content_type.split(';').next().unwrap_or("").trim();
        if !essence.eq_ignore_ascii_case(icalendar::MEDIA_TYPE) {
            return Err(forbidden(SUPPORTED_CALENDAR_DATA));
        }
        let max = usize::try_from(self.ext.max_object_size).unwrap_or(usize::MAX);
        let body = exchange
            .take_body()
            .collect_limited(max)
            .await
            .map_err(|_| too_large())?;
        let scheduling = self.scheduling();
        let limits = scheduling.limits;
        let request =
            FreeBusyRequest::parse(&body, &icalendar::Limits::DEFAULT, &limits).map_err(refusal)?;
        if let Some(owner) = scheduling.user(user) {
            request.check_organizer(&owner.addresses).map_err(refusal)?;
        }
        // The objects of each recipient, listed before any is read, so
        // that the budget is shared among them all.
        let mut recipients = Vec::with_capacity(request.attendees.len());
        let mut total = 0usize;
        for attendee in &request.attendees {
            let objects = match scheduling.user_of(&attendee.value) {
                Some(user) => Some(self.busy_objects(user).await?),
                None => None,
            };
            total = total.saturating_add(objects.as_ref().map_or(0, Vec::len));
            if total > self.ext.max_report_results {
                return Err(too_many());
            }
            recipients.push(objects);
        }
        let now = utc_now()?;
        let mut budget = EvalBudget::for_report(total);
        let mut input = 0u64;
        let mut output = 0usize;
        let mut answer = ScheduleResponse::default();
        for (attendee, objects) in request.attendees.iter().zip(recipients) {
            let busy = match objects {
                Some(objects) => {
                    let mut busy = FreeBusy::new(request.range);
                    for (path, floating) in objects {
                        let Some(object) = self.read_object(&path).await? else {
                            continue;
                        };
                        input = input.saturating_add(object.data.len() as u64);
                        if input > self.ext.max_report_input {
                            return Err(too_many());
                        }
                        let Ok(calendar) =
                            Component::parse(&object.data, &icalendar::Limits::DEFAULT)
                        else {
                            continue;
                        };
                        let mut share = budget.take(EvalBudget::DEFAULT);
                        let added = Timezones::from_calendar_metered(&calendar, &mut share)
                            .and_then(|zones| {
                                let zones = zones.unwrap_or_default().with_floating(floating);
                                busy.add(&calendar, &zones, &mut share)
                            });
                        budget.restore(share);
                        added.map_err(|_| too_many())?;
                    }
                    Ok(busy)
                }
                None => Err(ItipStatus::INVALID_USER),
            };
            let response = request.response(attendee, busy.as_ref().map_err(|s| *s), PRODID, now);
            output = output.saturating_add(
                response
                    .calendar_data
                    .as_ref()
                    .map_or(0, |data| data.text.len())
                    .saturating_add(response.recipient.len() + 256),
            );
            if output > self.ext.max_report_bytes {
                return Err(too_many());
            }
            answer.responses.push(response);
        }
        Ok(xml(StatusCode::OK, &answer.to_element()))
    }

    /// The objects of the calendars of `user` that count in its busy
    /// time: of those whose `CALDAV:schedule-calendar-transp` is not
    /// transparent (RFC 6638 §9.1).
    async fn busy_objects(&self, user: usize) -> Result<Objects, Response<Body>> {
        let mut objects = Vec::new();
        for (path, collection) in self.user_calendars(user).await? {
            let transp = collection
                .property(&SCHEDULE_CALENDAR_TRANSP)
                .and_then(|p| ScheduleCalendarTransp::from_element(p).ok())
                .unwrap_or_default();
            if transp == ScheduleCalendarTransp::Transparent {
                continue;
            }
            let floating = collection.timezone();
            for member in self.members(&path, true).await?.members {
                if member.metadata.is_file() {
                    objects.push((path.join(&member.name), floating.clone()));
                }
                if objects.len() > self.ext.max_report_results {
                    return Err(too_many());
                }
            }
        }
        Ok(objects)
    }
}
