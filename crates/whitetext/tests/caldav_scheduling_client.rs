//! The scheduling side of the WebDAV client (RFC 6638) against a scripted
//! server: schedule tags, the Outbox and busy time requests (Appendix
//! B.5).

#![cfg(all(feature = "h1", feature = "caldav-scheduling"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_script;

use dav_script::{XML, start};
use whitetext::Method;
use whitetext::caldav::ObjectCondition;
use whitetext::caldav_scheduling::{ItipStatus, ScheduleTag};
use whitetext::icalendar::{self, Component};
use whitetext::webdav::DavError;

/// The request of RFC 6638 Appendix B.5.
const REQUEST: &str = "BEGIN:VCALENDAR\r
VERSION:2.0\r
PRODID:-//Example Corp.//CalDAV Client//EN\r
METHOD:REQUEST\r
BEGIN:VFREEBUSY\r
UID:4FD3AD926350\r
DTSTAMP:20090602T190420Z\r
DTSTART:20090602T000000Z\r
DTEND:20090604T000000Z\r
ORGANIZER;CN=\"Cyrus Daboo\":mailto:cyrus@example.com\r
ATTENDEE;CN=\"Wilfredo Sanchez Vega\":mailto:wilfredo@example.com\r
ATTENDEE;CN=\"Bernard Desruisseaux\":mailto:bernard@example.net\r
ATTENDEE;CN=\"Mike Douglass\":mailto:mike@example.org\r
END:VFREEBUSY\r
END:VCALENDAR\r
";

/// The answer of RFC 6638 Appendix B.5, with two of its recipients.
const ANSWER: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:schedule-response xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
<C:response>
<C:recipient>
<D:href>mailto:wilfredo@example.com</D:href>
</C:recipient>
<C:request-status>2.0;Success</C:request-status>
<C:calendar-data>BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Example Corp.//CalDAV Server//EN
METHOD:REPLY
BEGIN:VFREEBUSY
UID:4FD3AD926350
DTSTAMP:20090602T200733Z
DTSTART:20090602T000000Z
DTEND:20090604T000000Z
ORGANIZER;CN="Cyrus Daboo":mailto:cyrus@example.com
ATTENDEE;CN="Wilfredo Sanchez Vega":mailto:wilfredo@example.com
FREEBUSY;FBTYPE=BUSY:20090602T110000Z/20090602T120000Z
FREEBUSY;FBTYPE=BUSY:20090603T170000Z/20090603T180000Z
END:VFREEBUSY
END:VCALENDAR
</C:calendar-data>
</C:response>
<C:response>
<C:recipient>
<D:href>mailto:mike@example.org</D:href>
</C:recipient>
<C:request-status>3.7;Invalid calendar user</C:request-status>
</C:response>
</C:schedule-response>"#;

const EVENT: &str = "BEGIN:VCALENDAR\r
VERSION:2.0\r
PRODID:-//Example Corp.//CalDAV Client//EN\r
BEGIN:VEVENT\r
UID:3504F926D3AD\r
DTSTAMP:20090602T190221Z\r
DTSTART:20090602T230000Z\r
DTEND:20090603T000000Z\r
SUMMARY:Dinner\r
ORGANIZER:mailto:wilfredo@example.com\r
ATTENDEE;PARTSTAT=ACCEPTED:mailto:wilfredo@example.com\r
ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bernard@example.net\r
END:VEVENT\r
END:VCALENDAR\r
";

fn parse(text: &str) -> Component {
    Component::parse(text.as_bytes(), &icalendar::Limits::DEFAULT).unwrap()
}

#[tokio::test]
async fn busy_time_requests_go_to_the_outbox() {
    let (dav, script, base) = start().await;
    script.answer(
        207,
        XML,
        r#"<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response><D:href>/principals/users/cyrus/</D:href>
  <D:propstat><D:prop><C:schedule-outbox-URL>
    <D:href>/home/cyrus/calendars/outbox/</D:href>
  </C:schedule-outbox-URL></D:prop>
  <D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#,
    );
    let outbox = dav
        .schedule_outbox_url(&format!("{base}/principals/users/cyrus/"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outbox, "/home/cyrus/calendars/outbox/");
    assert!(script.last().text().contains("schedule-outbox-URL"));

    script.answer(200, XML, ANSWER);
    let answer = dav
        .request_free_busy(&format!("{base}{outbox}"), &parse(REQUEST))
        .await
        .unwrap();
    assert_eq!(answer.responses.len(), 2);
    let wilfredo = &answer.responses[0];
    assert_eq!(wilfredo.recipient, "mailto:wilfredo@example.com");
    assert_eq!(wilfredo.status(), Some(ItipStatus::SUCCESS));
    let reply = wilfredo
        .calendar_data
        .as_ref()
        .unwrap()
        .component(&icalendar::Limits::DEFAULT)
        .unwrap();
    assert_eq!(reply.components[0].properties_named("FREEBUSY").count(), 2);
    assert_eq!(answer.responses[1].status(), Some(ItipStatus::INVALID_USER));

    let seen = script.last();
    assert_eq!(seen.method, Method::POST);
    assert_eq!(seen.path, "/home/cyrus/calendars/outbox/");
    assert!(
        seen.field("content-type")
            .unwrap()
            .starts_with("text/calendar")
    );
    assert_eq!(parse(seen.text()), parse(REQUEST));
}

#[tokio::test]
async fn busy_time_request_errors() {
    let (dav, script, base) = start().await;
    let outbox = format!("{base}/home/cyrus/calendars/outbox/");

    // Not a busy time request: not sent.
    let error = dav.request_free_busy(&outbox, &parse(EVENT)).await;
    assert!(matches!(error, Err(DavError::Invalid("busy time request"))));
    assert_eq!(script.count(), 0);

    script.answer(
        403,
        XML,
        r#"<D:error xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <C:valid-organizer/></D:error>"#,
    );
    let error = dav
        .request_free_busy(&outbox, &parse(REQUEST))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        DavError::Status { status, conditions }
            if status.as_u16() == 403
                && conditions[0].name == whitetext::caldav_scheduling::condition::VALID_ORGANIZER
    ));

    script.answer(200, XML, r#"<D:multistatus xmlns:D="DAV:"/>"#);
    let error = dav.request_free_busy(&outbox, &parse(REQUEST)).await;
    assert!(matches!(error, Err(DavError::Body(_))));
}

#[tokio::test]
async fn schedule_tags_make_writes_conditional() {
    let (dav, script, base) = start().await;
    let uri = format!("{base}/home/bernard/calendars/work/def456.ics");

    script.answer(
        200,
        &[("etag", "\"1\""), ("schedule-tag", "\"s-12\"")],
        EVENT,
    );
    let object = dav.get_calendar_object(&uri).await.unwrap();
    let tag = object.schedule_tag.unwrap();
    assert_eq!(tag, ScheduleTag::new("s-12").unwrap());

    script.answer(204, &[("schedule-tag", "\"s-13\"")], "");
    let stored = dav
        .put_calendar_object(&uri, &object.calendar, &ObjectCondition::ScheduleTag(tag))
        .await
        .unwrap();
    assert_eq!(stored.schedule_tag, Some(ScheduleTag::new("s-13").unwrap()));
    assert_eq!(stored.etag, None);
    let seen = script.last();
    assert_eq!(seen.field("if-schedule-tag-match"), Some("\"s-12\""));
    assert_eq!(seen.field("if-match"), None);

    // RFC 6638 §3.2.10.2: 412 when the tag changed.
    script.answer(412, &[], "");
    let error = dav
        .delete_calendar_object(
            &uri,
            &ObjectCondition::ScheduleTag(ScheduleTag::new("s-12").unwrap()),
        )
        .await;
    assert!(matches!(error, Err(DavError::Status { status, .. }) if status.as_u16() == 412));
    assert_eq!(
        script.last().field("if-schedule-tag-match"),
        Some("\"s-12\"")
    );

    // A malformed tag is left out.
    script.answer(200, &[("schedule-tag", "s-12")], EVENT);
    let object = dav.get_calendar_object(&uri).await.unwrap();
    assert_eq!(object.schedule_tag, None);
}
