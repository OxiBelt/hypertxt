//! The CalDAV client of the peer (RFC 4791), with collection
//! synchronization (RFC 6578).
//!
//! `caldav-client <protocol> <base> <peer>` runs these steps against the
//! server at `base` and prints the name of each that passed, one per
//! line, stopping at the first that fails: `principal` and `home` find
//! the calendar home from the root (`DAV:current-user-principal`,
//! `CALDAV:calendar-home-set`); `mkcalendar` makes [`CALENDAR`] in it;
//! `put` stores a single event, a weekly one with a `VTIMEZONE` and one
//! outside the time range, each with `If-None-Match: *`, which
//! `put-exists` then sees refused with 412; `sync-initial` lists the
//! three; `get` reads the single event back and `put-match` changes it
//! with `If-Match`, which `put-stale` sends again with the old tag (412);
//! `calendar-query` finds the two events in the time range,
//! `expand` reads the weekly one as its three instances there,
//! `multiget` reads both and gets 404 for a missing one, `free-busy`
//! reads the four busy periods; `delete-stale` (412) and `delete` remove
//! the third event with `If-Match`; `sync-incremental` reports the
//! changed and the removed event from the first token, and
//! `delete-calendar` removes the calendar.

use whitetext::caldav::{
    CalendarData, CalendarMultiget, CalendarQuery, FreeBusyQuery, MkCalendar, ObjectCondition,
};
use whitetext::icalendar::{self, Component};
use whitetext::webdav::xml::Limits;
use whitetext::webdav::{Depth, MultiStatus, Outcome, property};
use whitetext::webdav_sync::{SyncCollection, SyncLevel};

use crate::groupware::{Peer, Session, TIMEOUT, expect_status, expected, member_statuses};
use crate::webdav::{Failure, fail};

/// The name of the calendar the steps make in the home.
const CALENDAR: &str = "whitetext-e2e";

/// The time range of the queries: the single event, and three of the six
/// instances of the weekly one.
const START: &str = "20260105T000000Z";
const END: &str = "20260121T000000Z";

/// The starts of the busy periods in the time range, in UTC.
const BUSY: [&str; 4] = [
    "20260105T100000Z",
    "20260106T080000Z",
    "20260113T080000Z",
    "20260120T080000Z",
];

const SINGLE: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//whitetext-e2e//EN\r\n\
BEGIN:VEVENT\r\nUID:e2e-single@whitetext.example\r\nDTSTAMP:20260101T000000Z\r\n\
DTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\nSUMMARY:Single\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n";

/// Weekly on Tuesdays at 09:00 in Berlin (08:00 UTC in winter), six
/// times from 6 January 2026.
const WEEKLY: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//whitetext-e2e//EN\r\n\
BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\n\
BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nRRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\n\
TZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nTZNAME:CET\r\nEND:STANDARD\r\n\
BEGIN:DAYLIGHT\r\nDTSTART:19700329T020000\r\nRRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\n\
TZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nTZNAME:CEST\r\nEND:DAYLIGHT\r\n\
END:VTIMEZONE\r\n\
BEGIN:VEVENT\r\nUID:e2e-weekly@whitetext.example\r\nDTSTAMP:20260101T000000Z\r\n\
DTSTART;TZID=Europe/Berlin:20260106T090000\r\nDTEND;TZID=Europe/Berlin:20260106T093000\r\n\
RRULE:FREQ=WEEKLY;COUNT=6\r\nSUMMARY:Weekly\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

const LATER: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//whitetext-e2e//EN\r\n\
BEGIN:VEVENT\r\nUID:e2e-later@whitetext.example\r\nDTSTAMP:20260101T000000Z\r\n\
DTSTART:20260301T100000Z\r\nDTEND:20260301T110000Z\r\nSUMMARY:Later\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n";

/// The namespaces of the report bodies.
const NAMESPACES: &str = r#"xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav""#;

/// Runs the steps against `base`; the names of the steps that passed
/// are in `passed`.
pub(crate) async fn client(
    http2: bool,
    base: &str,
    peer: Peer,
    passed: &mut Vec<&'static str>,
) -> Result<(), Failure> {
    let mut session = Session::new(http2, base, peer)?;
    let result = match tokio::time::timeout(TIMEOUT, run(&mut session)).await {
        Ok(result) => result,
        Err(_) => Err(fail("all", format!("not done within {TIMEOUT:?}"))),
    };
    passed.append(&mut session.passed);
    result
}

pub(crate) fn parse_calendar(step: &'static str, text: &str) -> Result<Component, Failure> {
    Component::parse(text.as_bytes(), &icalendar::Limits::DEFAULT)
        .map_err(|error| fail(step, format!("{error:?}")))
}

async fn run(s: &mut Session) -> Result<(), Failure> {
    let home = s
        .discover(|dav, principal| async move { dav.calendar_home_set(&principal).await })
        .await?;
    let calendar = format!("{}/{CALENDAR}/", home.trim_end_matches('/'));
    let mkcalendar = MkCalendar::parse(
        format!(
            r#"<C:mkcalendar {NAMESPACES}><D:set><D:prop>
            <D:displayname>whitetext-e2e</D:displayname>
            <C:supported-calendar-component-set><C:comp name="VEVENT"/>
            </C:supported-calendar-component-set></D:prop></D:set></C:mkcalendar>"#
        )
        .as_bytes(),
        &Limits::DEFAULT,
    )
    .map_err(|error| fail("mkcalendar", error))?;
    s.dav
        .mkcalendar(&calendar, &mkcalendar, None)
        .await
        .map_err(|error| fail("mkcalendar", error))?;
    s.pass("mkcalendar");

    let single_url = format!("{calendar}single.ics");
    let later_url = format!("{calendar}later.ics");
    let mut later_tag = None;
    for (name, text) in [("single", SINGLE), ("weekly", WEEKLY), ("later", LATER)] {
        let stored = s
            .dav
            .put_calendar_object(
                &format!("{calendar}{name}.ics"),
                &parse_calendar("put", text)?,
                &ObjectCondition::Absent,
            )
            .await
            .map_err(|error| fail("put", error))?;
        if !stored.created {
            return Err(fail(
                "put",
                format!("{name}.ics replaced, expected created"),
            ));
        }
        if name == "later" {
            later_tag = stored.etag;
        }
    }
    s.pass("put");
    let again = s
        .dav
        .put_calendar_object(
            &single_url,
            &parse_calendar("put-exists", SINGLE)?,
            &ObjectCondition::Absent,
        )
        .await;
    expect_status("put-exists", again, 412)?;
    s.pass("put-exists");

    let request = SyncCollection {
        sync_token: None,
        level: Some(SyncLevel::One),
        limit: None,
        properties: vec![property::GETETAG],
    };
    let initial = s
        .dav
        .sync_collection(&calendar, &request)
        .await
        .map_err(|error| fail("sync-initial", error))?;
    let members = member_statuses(&initial.multistatus, &calendar);
    let all = expected(&[("later.ics", 200), ("single.ics", 200), ("weekly.ics", 200)]);
    if members != all {
        return Err(fail(
            "sync-initial",
            format!("{members:?}, expected {all:?}"),
        ));
    }
    s.pass("sync-initial");

    let object = s
        .dav
        .get_calendar_object(&single_url)
        .await
        .map_err(|error| fail("get", error))?;
    let uid = object
        .calendar
        .components_named("VEVENT")
        .next()
        .and_then(|event| event.property("UID"))
        .map(|uid| uid.value.clone());
    if uid.as_deref() != Some("e2e-single@whitetext.example") {
        return Err(fail("get", format!("UID {uid:?}")));
    }
    let old = object
        .etag
        .ok_or_else(|| fail("get", "no strong entity tag"))?;
    s.pass("get");
    let changed = parse_calendar(
        "put-match",
        &SINGLE.replace("SUMMARY:Single", "SUMMARY:Changed"),
    )?;
    s.dav
        .put_calendar_object(&single_url, &changed, &ObjectCondition::Match(old.clone()))
        .await
        .map_err(|error| fail("put-match", error))?;
    s.pass("put-match");
    let stale = s
        .dav
        .put_calendar_object(&single_url, &changed, &ObjectCondition::Match(old))
        .await;
    expect_status("put-stale", stale, 412)?;
    s.pass("put-stale");

    let time_range = format!(
        r#"<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">
        <C:time-range start="{START}" end="{END}"/></C:comp-filter></C:comp-filter>
        </C:filter>"#
    );
    let query = calendar_query(
        "calendar-query",
        &format!(r#"<D:prop><D:getetag/></D:prop>{time_range}"#),
    )?;
    let found = s
        .dav
        .calendar_query(&calendar, Depth::One, &query)
        .await
        .map_err(|error| fail("calendar-query", error))?;
    let members = member_statuses(&found, &calendar);
    let wanted = expected(&[("single.ics", 200), ("weekly.ics", 200)]);
    if members != wanted {
        return Err(fail(
            "calendar-query",
            format!("{members:?}, expected {wanted:?}"),
        ));
    }
    s.pass("calendar-query");

    let query = calendar_query(
        "expand",
        &format!(
            r#"<D:prop><C:calendar-data><C:expand start="{START}" end="{END}"/>
            </C:calendar-data></D:prop>{time_range}"#
        ),
    )?;
    let found = s
        .dav
        .calendar_query(&calendar, Depth::One, &query)
        .await
        .map_err(|error| fail("expand", error))?;
    let weekly = calendar_data(&found, "weekly.ics")
        .ok_or_else(|| fail("expand", "no calendar data for weekly.ics"))?;
    let weekly = parse_calendar("expand", &weekly)?;
    let instances: Vec<String> = weekly
        .components_named("VEVENT")
        .filter_map(|event| event.property("RECURRENCE-ID"))
        .map(|id| id.value.clone())
        .collect();
    let rules = weekly
        .components_named("VEVENT")
        .filter(|event| event.property("RRULE").is_some())
        .count();
    if instances != BUSY[1..] || rules != 0 {
        return Err(fail(
            "expand",
            format!(
                "instances {instances:?} and {rules} rules, expected {:?}",
                &BUSY[1..]
            ),
        ));
    }
    s.pass("expand");

    let path = s.path(&calendar);
    let multiget = CalendarMultiget::parse(
        format!(
            r#"<C:calendar-multiget {NAMESPACES}><D:prop><D:getetag/><C:calendar-data/>
            </D:prop><D:href>{path}single.ics</D:href><D:href>{path}weekly.ics</D:href>
            <D:href>{path}missing.ics</D:href></C:calendar-multiget>"#
        )
        .as_bytes(),
        &Limits::DEFAULT,
    )
    .map_err(|error| fail("multiget", error))?;
    let found = s
        .dav
        .calendar_multiget(&calendar, &multiget)
        .await
        .map_err(|error| fail("multiget", error))?;
    let members = member_statuses(&found, &calendar);
    let wanted = expected(&[
        ("missing.ics", 404),
        ("single.ics", 200),
        ("weekly.ics", 200),
    ]);
    let single = calendar_data(&found, "single.ics").unwrap_or_default();
    if members != wanted || !single.contains("SUMMARY:Changed") {
        return Err(fail(
            "multiget",
            format!("{members:?} {single:?}, expected {wanted:?} and the change"),
        ));
    }
    s.pass("multiget");

    let free_busy = FreeBusyQuery::parse(
        format!(
            r#"<C:free-busy-query {NAMESPACES}><C:time-range start="{START}" end="{END}"/>
            </C:free-busy-query>"#
        )
        .as_bytes(),
        &Limits::DEFAULT,
    )
    .map_err(|error| fail("free-busy", error))?;
    let busy = s
        .dav
        .free_busy_query(&calendar, Depth::One, &free_busy)
        .await
        .map_err(|error| fail("free-busy", error))?;
    let starts = busy_starts(&busy);
    if starts != BUSY {
        return Err(fail(
            "free-busy",
            format!("busy from {starts:?}, expected {BUSY:?}"),
        ));
    }
    s.pass("free-busy");

    let later_tag = later_tag.ok_or_else(|| fail("delete-stale", "no entity tag of later.ics"))?;
    let stale_tag = whitetext::etag::EntityTag::parse(b"\"whitetext-e2e-stale\"")
        .map_err(|_| fail("delete-stale", "invalid entity tag"))?;
    let stale = s
        .dav
        .delete_calendar_object(&later_url, &ObjectCondition::Match(stale_tag))
        .await;
    expect_status("delete-stale", stale, 412)?;
    s.pass("delete-stale");
    s.dav
        .delete_calendar_object(&later_url, &ObjectCondition::Match(later_tag))
        .await
        .map_err(|error| fail("delete", error))?;
    s.pass("delete");

    let request = SyncCollection {
        sync_token: Some(initial.sync_token),
        ..request
    };
    let changes = s
        .dav
        .sync_collection(&calendar, &request)
        .await
        .map_err(|error| fail("sync-incremental", error))?;
    let members = member_statuses(&changes.multistatus, &calendar);
    let wanted = expected(&[("later.ics", 404), ("single.ics", 200)]);
    if members != wanted {
        return Err(fail(
            "sync-incremental",
            format!("{members:?}, expected {wanted:?}"),
        ));
    }
    s.pass("sync-incremental");

    s.dav
        .delete(&calendar, None)
        .await
        .map_err(|error| fail("delete-calendar", error))?;
    s.pass("delete-calendar");
    Ok(())
}

/// A `CALDAV:calendar-query` with `content` in its root element.
fn calendar_query(step: &'static str, content: &str) -> Result<CalendarQuery, Failure> {
    let body = format!("<C:calendar-query {NAMESPACES}>{content}</C:calendar-query>");
    CalendarQuery::parse(body.as_bytes(), &Limits::DEFAULT)
        .map_err(|error| fail(step, format!("{error:?}")))
}

/// The calendar data of the response for the member `name`.
fn calendar_data(answer: &MultiStatus, name: &str) -> Option<String> {
    answer
        .responses
        .iter()
        .filter(|response| {
            response
                .hrefs
                .iter()
                .any(|href| crate::groupware::member_name(href) == name)
        })
        .find_map(|response| match &response.outcome {
            Outcome::PropStat(propstats) => propstats
                .iter()
                .filter(|propstat| propstat.status.is_success())
                .find_map(CalendarData::from_propstat)
                .map(|data| data.text),
            Outcome::Status(_) => None,
        })
}

/// The starts of the `FREEBUSY` periods of a `VFREEBUSY`, sorted.
pub(crate) fn busy_starts(calendar: &Component) -> Vec<String> {
    let mut starts: Vec<String> = calendar
        .components_named("VFREEBUSY")
        .flat_map(|busy| busy.properties_named("FREEBUSY"))
        .flat_map(|property| property.value.split(','))
        .filter_map(|period| period.split('/').next())
        .map(str::to_owned)
        .collect();
    starts.sort();
    starts
}
