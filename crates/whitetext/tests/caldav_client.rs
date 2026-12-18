//! The CalDAV methods of the WebDAV client (RFC 4791) against a scripted
//! server, with the examples of RFC 4791.

#![cfg(all(feature = "h1", feature = "caldav"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_script;

use dav_script::{XML, start};
use whitetext::caldav::condition::{CALENDAR_COLLECTION_LOCATION_OK, NO_UID_CONFLICT};
use whitetext::caldav::property::CALENDAR_DESCRIPTION;
use whitetext::caldav::{
    CalendarData, CalendarMultiget, CalendarQuery, FreeBusyQuery, MkCalendar, ObjectCondition,
};
use whitetext::etag::EntityTag;
use whitetext::icalendar::{self, Component};
use whitetext::webdav::xml::Limits;
use whitetext::webdav::{DavError, Depth, Outcome, property};
use whitetext::{ErrorKind, Method};

/// The request body of RFC 4791 §5.3.1.2.
const MKCALENDAR: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:set>
    <D:prop>
      <D:displayname>Lisa's Events</D:displayname>
      <C:calendar-description xml:lang="en"
>Calendar restricted to events.</C:calendar-description>
      <C:supported-calendar-component-set>
        <C:comp name="VEVENT"/>
      </C:supported-calendar-component-set>
    </D:prop>
  </D:set>
</C:mkcalendar>"#;

/// The request body of RFC 4791 §7.8.1, shortened.
const QUERY: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:getetag/>
    <C:calendar-data>
      <C:comp name="VCALENDAR">
        <C:prop name="VERSION"/>
        <C:comp name="VEVENT">
          <C:prop name="SUMMARY"/>
          <C:prop name="UID"/>
          <C:prop name="DTSTART"/>
          <C:prop name="DURATION"/>
        </C:comp>
      </C:comp>
    </C:calendar-data>
  </D:prop>
  <C:filter>
    <C:comp-filter name="VCALENDAR">
      <C:comp-filter name="VEVENT">
        <C:time-range start="20060104T000000Z" end="20060105T000000Z"/>
      </C:comp-filter>
    </C:comp-filter>
  </C:filter>
</C:calendar-query>"#;

/// An answer in the form of RFC 4791 §7.8.1, shortened.
const QUERY_ANSWER: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response>
    <D:href>http://cal.example.com/bernard/work/abcd2.ics</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>"fffff-abcd2"</D:getetag>
        <C:calendar-data>BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
DTSTART:20060104T140000Z
DURATION:PT1H
SUMMARY:Event #2 bis
UID:00959BC664CA650E933C892C@example.com
END:VEVENT
END:VCALENDAR
</C:calendar-data>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

/// The request body of RFC 4791 §7.9.1.
const MULTIGET: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:getetag/>
    <C:calendar-data/>
  </D:prop>
  <D:href>/bernard/work/abcd1.ics</D:href>
  <D:href>/bernard/work/mtg1.ics</D:href>
</C:calendar-multiget>"#;

/// The answer of RFC 4791 §7.9.1, shortened.
const MULTIGET_ANSWER: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response>
    <D:href>http://cal.example.com/bernard/work/abcd1.ics</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>"fffff-abcd1"</D:getetag>
        <C:calendar-data>BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
DTSTAMP:20060206T001102Z
DTSTART:20060102T100000Z
DURATION:PT1H
SUMMARY:Event #1
UID:74855313FA803DA593CD579A@example.com
END:VEVENT
END:VCALENDAR
</C:calendar-data>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>http://cal.example.com/bernard/work/mtg1.ics</D:href>
    <D:status>HTTP/1.1 404 Not Found</D:status>
  </D:response>
</D:multistatus>"#;

/// The request body and answer of RFC 4791 §7.10.1.
const FREE_BUSY: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">
  <C:time-range start="20060104T140000Z" end="20060105T220000Z"/>
</C:free-busy-query>"#;

const BUSY: &str = "BEGIN:VCALENDAR\r
VERSION:2.0\r
PRODID:-//Example Corp.//CalDAV Server//EN\r
BEGIN:VFREEBUSY\r
DTSTAMP:20050125T090000Z\r
DTSTART:20060104T140000Z\r
DTEND:20060105T220000Z\r
FREEBUSY;FBTYPE=BUSY-TENTATIVE:20060104T150000Z/PT1H\r
FREEBUSY:20060104T190000Z/PT1H\r
END:VFREEBUSY\r
END:VCALENDAR\r
";

const EVENT: &str = "BEGIN:VCALENDAR\r
VERSION:2.0\r
PRODID:-//Example Corp.//CalDAV Client//EN\r
BEGIN:VEVENT\r
UID:20010712T182145Z-123401@example.com\r
DTSTAMP:20060712T182145Z\r
DTSTART:20060714T170000Z\r
DTEND:20060715T040000Z\r
SUMMARY:Bastille Day Party\r
END:VEVENT\r
END:VCALENDAR\r
";

fn event() -> Component {
    Component::parse(EVENT.as_bytes(), &icalendar::Limits::DEFAULT).unwrap()
}

#[tokio::test]
async fn mkcalendar_sends_the_properties() {
    let (dav, script, base) = start().await;
    let request = MkCalendar::parse(MKCALENDAR.as_bytes(), &Limits::DEFAULT).unwrap();
    script.answer(201, &[], "");
    let answer = dav
        .mkcalendar(
            &format!("{base}/home/lisa/calendars/events/"),
            &request,
            None,
        )
        .await
        .unwrap();
    assert!(answer.propstats.is_empty());
    let seen = script.last();
    assert_eq!(seen.method, Method::MKCALENDAR);
    assert_eq!(seen.path, "/home/lisa/calendars/events/");
    assert!(
        seen.field("content-type")
            .unwrap()
            .starts_with("application/xml")
    );
    let sent = MkCalendar::parse(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(sent, request);
    assert!(sent.property(&CALENDAR_DESCRIPTION).is_some());

    // Without properties there is no body.
    script.answer(201, &[], "");
    dav.mkcalendar(&format!("{base}/c/"), &MkCalendar::default(), None)
        .await
        .unwrap();
    assert!(script.last().body.is_empty());
}

#[tokio::test]
async fn mkcalendar_reads_its_answers() {
    let (dav, script, base) = start().await;
    let request = MkCalendar::parse(MKCALENDAR.as_bytes(), &Limits::DEFAULT).unwrap();
    let uri = format!("{base}/c/");
    script.answer(
        201,
        XML,
        r#"<C:mkcalendar-response xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:propstat><D:prop><D:displayname/></D:prop>
  <D:status>HTTP/1.1 200 OK</D:status></D:propstat>
</C:mkcalendar-response>"#,
    );
    let answer = dav.mkcalendar(&uri, &request, None).await.unwrap();
    assert_eq!(answer.propstats.len(), 1);

    // The calendar was created whatever the body says.
    script.answer(
        201,
        &[("content-type", "text/html")],
        "<html>Created</html>",
    );
    let answer = dav.mkcalendar(&uri, &request, None).await.unwrap();
    assert!(answer.propstats.is_empty());

    // RFC 4791 §5.3.1.1: 207 when a property cannot be set.
    script.answer(
        207,
        XML,
        r#"<C:mkcalendar-response xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:propstat><D:prop><C:calendar-description/></D:prop>
  <D:status>HTTP/1.1 409 Conflict</D:status></D:propstat>
  <D:propstat><D:prop><D:displayname/></D:prop>
  <D:status>HTTP/1.1 424 Failed Dependency</D:status></D:propstat>
</C:mkcalendar-response>"#,
    );
    let error = dav.mkcalendar(&uri, &request, None).await.unwrap_err();
    let DavError::Partial(answer) = error else {
        panic!("{error:?}");
    };
    assert_eq!(answer.responses[0].hrefs, std::slice::from_ref(&uri));
    let Outcome::PropStat(propstats) = &answer.responses[0].outcome else {
        panic!("{answer:?}");
    };
    assert_eq!(propstats[0].status.as_u16(), 409);

    script.answer(
        207,
        XML,
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/c/</D:href>
  <D:status>HTTP/1.1 403 Forbidden</D:status></D:response></D:multistatus>"#,
    );
    let error = dav.mkcalendar(&uri, &request, None).await.unwrap_err();
    assert!(matches!(error, DavError::Partial(a) if a.responses.len() == 1));

    script.answer(
        403,
        XML,
        r#"<D:error xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <C:calendar-collection-location-ok/></D:error>"#,
    );
    let error = dav.mkcalendar(&uri, &request, None).await.unwrap_err();
    assert!(matches!(
        error,
        DavError::Status { status, conditions }
            if status.as_u16() == 403 && conditions[0].name == CALENDAR_COLLECTION_LOCATION_OK
    ));
}

#[tokio::test]
async fn calendar_query_reads_calendar_data() {
    let (dav, script, base) = start().await;
    let request = CalendarQuery::parse(QUERY.as_bytes(), &Limits::DEFAULT).unwrap();
    script.answer(207, XML, QUERY_ANSWER);
    let answer = dav
        .calendar_query(&format!("{base}/bernard/work/"), Depth::One, &request)
        .await
        .unwrap();
    let response = &answer.responses[0];
    assert_eq!(
        response.hrefs,
        ["http://cal.example.com/bernard/work/abcd2.ics"]
    );
    let Outcome::PropStat(propstats) = &response.outcome else {
        panic!("{response:?}");
    };
    let data = CalendarData::from_propstat(&propstats[0]).unwrap();
    let calendar = data.component(&icalendar::Limits::DEFAULT).unwrap();
    assert_eq!(
        calendar.components[0].property("SUMMARY").unwrap().value,
        "Event #2 bis"
    );
    assert!(
        propstats[0]
            .properties
            .iter()
            .any(|p| p.name == property::GETETAG)
    );

    let seen = script.last();
    assert_eq!(seen.method.as_str(), "REPORT");
    assert_eq!(seen.path, "/bernard/work/");
    assert_eq!(seen.field("depth"), Some("1"));
    let sent = CalendarQuery::parse(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(sent, request);
}

#[tokio::test]
async fn calendar_query_errors() {
    let (dav, script, base) = start().await;
    let request = CalendarQuery::parse(QUERY.as_bytes(), &Limits::DEFAULT).unwrap();
    let uri = format!("{base}/bernard/work/");
    script.answer(
        403,
        XML,
        r#"<D:error xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <C:supported-filter><C:prop-filter name="X-ABC-GUID"/></C:supported-filter>
</D:error>"#,
    );
    let error = dav
        .calendar_query(&uri, Depth::One, &request)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        DavError::Status { conditions, .. }
            if conditions[0].name == whitetext::caldav::condition::SUPPORTED_FILTER
    ));

    let dav = dav.with_max_body(256);
    script.answer(207, XML, QUERY_ANSWER);
    let error = dav
        .calendar_query(&uri, Depth::One, &request)
        .await
        .unwrap_err();
    assert!(matches!(error, DavError::Http(e) if matches!(e.kind(), ErrorKind::BodyTooLarge)));
}

#[tokio::test]
async fn calendar_multiget_sends_no_depth() {
    let (dav, script, base) = start().await;
    let request = CalendarMultiget::parse(MULTIGET.as_bytes(), &Limits::DEFAULT).unwrap();
    script.answer(207, XML, MULTIGET_ANSWER);
    let answer = dav
        .calendar_multiget(&format!("{base}/bernard/work/"), &request)
        .await
        .unwrap();
    assert_eq!(answer.responses.len(), 2);
    assert!(matches!(
        answer.responses[1].outcome,
        Outcome::Status(status) if status.as_u16() == 404
    ));
    let seen = script.last();
    assert_eq!(seen.method.as_str(), "REPORT");
    assert_eq!(seen.field("depth"), None);
    let sent = CalendarMultiget::parse(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(sent.hrefs, request.hrefs);

    let empty = CalendarMultiget {
        hrefs: Vec::new(),
        ..request
    };
    let error = dav.calendar_multiget(&format!("{base}/c/"), &empty).await;
    assert!(matches!(error, Err(DavError::Invalid("href"))));
    assert_eq!(script.count(), 0);
}

#[tokio::test]
async fn free_busy_query_returns_the_calendar() {
    let (dav, script, base) = start().await;
    let request = FreeBusyQuery::parse(FREE_BUSY.as_bytes(), &Limits::DEFAULT).unwrap();
    let uri = format!("{base}/bernard/work/");
    script.answer(200, &[("content-type", "text/calendar")], BUSY);
    let calendar = dav
        .free_busy_query(&uri, Depth::One, &request)
        .await
        .unwrap();
    let busy = &calendar.components[0];
    assert_eq!(busy.name, "VFREEBUSY");
    assert_eq!(busy.properties_named("FREEBUSY").count(), 2);
    let seen = script.last();
    assert_eq!(seen.method.as_str(), "REPORT");
    assert_eq!(seen.field("depth"), Some("1"));
    let sent = FreeBusyQuery::parse(&seen.body, &Limits::DEFAULT).unwrap();
    assert_eq!(sent, request);

    script.answer(200, &[("content-type", "text/calendar")], "BEGIN:VCALENDAR");
    let error = dav.free_busy_query(&uri, Depth::One, &request).await;
    assert!(matches!(error, Err(DavError::Invalid("calendar data"))));

    // RFC 4791 §7.10: 404 without the privilege.
    script.answer(404, &[], "");
    let error = dav.free_busy_query(&uri, Depth::Zero, &request).await;
    assert!(matches!(error, Err(DavError::Status { status, .. }) if status.as_u16() == 404));
    assert_eq!(script.last().field("depth"), Some("0"));
}

#[tokio::test]
async fn calendar_objects_are_written_conditionally() {
    let (dav, script, base) = start().await;
    let uri = format!("{base}/home/lisa/calendars/events/qwue23489.ics");

    script.answer(201, &[("etag", "\"123-abc\"")], "");
    let stored = dav
        .put_calendar_object(&uri, &event(), &ObjectCondition::Absent)
        .await
        .unwrap();
    assert!(stored.created);
    assert_eq!(stored.etag, Some(EntityTag::strong("123-abc").unwrap()));
    let seen = script.last();
    assert_eq!(seen.method, Method::PUT);
    assert_eq!(seen.field("if-none-match"), Some("*"));
    assert_eq!(seen.field("if-match"), None);
    assert!(
        seen.field("content-type")
            .unwrap()
            .starts_with("text/calendar")
    );
    let sent = Component::parse(&seen.body, &icalendar::Limits::DEFAULT).unwrap();
    assert_eq!(sent, event());

    // A server that changed the object sends no entity tag (§5.3.4).
    script.answer(204, &[], "");
    let tag = EntityTag::strong("123-abc").unwrap();
    let stored = dav
        .put_calendar_object(&uri, &event(), &ObjectCondition::Match(tag.clone()))
        .await
        .unwrap();
    assert!(!stored.created);
    assert_eq!(stored.etag, None);
    assert_eq!(script.last().field("if-match"), Some("\"123-abc\""));

    script.answer(412, &[], "");
    let error = dav
        .put_calendar_object(&uri, &event(), &ObjectCondition::Match(tag.clone()))
        .await;
    assert!(matches!(error, Err(DavError::Status { status, .. }) if status.as_u16() == 412));

    // RFC 4791 §5.3.2.1: the UID is taken.
    script.answer(
        403,
        XML,
        r#"<D:error xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <C:no-uid-conflict><D:href>/home/lisa/calendars/events/a.ics</D:href></C:no-uid-conflict>
</D:error>"#,
    );
    let error = dav
        .put_calendar_object(&uri, &event(), &ObjectCondition::Any)
        .await
        .unwrap_err();
    let DavError::Status { conditions, .. } = error else {
        panic!("{error:?}");
    };
    assert_eq!(conditions[0].name, NO_UID_CONFLICT);
    assert_eq!(conditions[0].hrefs, ["/home/lisa/calendars/events/a.ics"]);
    let seen = script.last();
    assert_eq!(seen.field("if-match"), None);
    assert_eq!(seen.field("if-none-match"), None);

    script.answer(204, &[], "");
    dav.delete_calendar_object(&uri, &ObjectCondition::Match(tag))
        .await
        .unwrap();
    let seen = script.last();
    assert_eq!(seen.method, Method::DELETE);
    assert_eq!(seen.field("if-match"), Some("\"123-abc\""));
}

#[tokio::test]
async fn calendar_objects_are_read_with_their_tag() {
    let (dav, script, base) = start().await;
    let uri = format!("{base}/c/a.ics");
    script.answer(
        200,
        &[("content-type", "text/calendar"), ("etag", "W/\"7\"")],
        EVENT,
    );
    let object = dav.get_calendar_object(&uri).await.unwrap();
    assert_eq!(object.calendar, event());
    assert_eq!(object.etag, Some(EntityTag::weak("7").unwrap()));
    let seen = script.last();
    assert_eq!(seen.method, Method::GET);
    assert_eq!(seen.field("accept"), Some("text/calendar"));

    // A malformed entity tag is left out.
    script.answer(200, &[("etag", "7")], EVENT);
    let object = dav.get_calendar_object(&uri).await.unwrap();
    assert_eq!(object.etag, None);

    script.answer(200, &[], "not a calendar");
    let error = dav.get_calendar_object(&uri).await;
    assert!(matches!(error, Err(DavError::Invalid("calendar data"))));

    let dav = dav.with_max_body(64);
    script.answer(200, &[], EVENT);
    let error = dav.get_calendar_object(&uri).await;
    assert!(matches!(error, Err(DavError::Http(e)) if matches!(e.kind(), ErrorKind::BodyTooLarge)));
}

#[tokio::test]
async fn discovery_of_the_calendar_home() {
    let (dav, script, base) = start().await;
    // RFC 5397 §3 and RFC 4791 §6.2.1.
    script.answer(
        207,
        XML,
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/</D:href>
  <D:propstat><D:prop><D:current-user-principal>
    <D:href> /principals/users/cdaboo/ </D:href>
  </D:current-user-principal></D:prop>
  <D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#,
    );
    let principal = dav.current_user_principal(&format!("{base}/")).await;
    assert_eq!(
        principal.unwrap().as_deref(),
        Some("/principals/users/cdaboo/")
    );
    let seen = script.last();
    assert_eq!(seen.method, Method::PROPFIND);
    assert_eq!(seen.field("depth"), Some("0"));
    assert!(seen.text().contains("current-user-principal"));

    script.answer(
        207,
        XML,
        r#"<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response><D:href>/principals/users/cdaboo/</D:href>
  <D:propstat><D:prop><C:calendar-home-set>
    <D:href>http://cal.example.com/home/bernard/calendars/</D:href>
  </C:calendar-home-set></D:prop>
  <D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#,
    );
    let homes = dav
        .calendar_home_set(&format!("{base}/principals/users/cdaboo/"))
        .await
        .unwrap();
    assert_eq!(homes, ["http://cal.example.com/home/bernard/calendars/"]);
    assert!(script.last().text().contains("calendar-home-set"));

    // Unauthenticated, and a property the resource lacks.
    script.answer(
        207,
        XML,
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/</D:href>
  <D:propstat><D:prop><D:current-user-principal><D:unauthenticated/>
  </D:current-user-principal></D:prop>
  <D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#,
    );
    let principal = dav.current_user_principal(&format!("{base}/")).await;
    assert_eq!(principal.unwrap(), None);
    script.answer(
        207,
        XML,
        r#"<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response><D:href>/p/</D:href>
  <D:propstat><D:prop><C:calendar-home-set/></D:prop>
  <D:status>HTTP/1.1 404 Not Found</D:status></D:propstat></D:response></D:multistatus>"#,
    );
    let homes = dav.calendar_home_set(&format!("{base}/p/")).await.unwrap();
    assert!(homes.is_empty());
}
