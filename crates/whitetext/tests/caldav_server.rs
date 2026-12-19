//! The CalDAV side of the WebDAV file system server (RFC 4791), driven by
//! the CalDAV methods of the WebDAV client, with the examples of RFC 4791
//! and its Appendix B.

#![cfg(all(feature = "h1", feature = "caldav"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_server;
#[allow(dead_code)]
#[path = "dav_server/rfc4791.rs"]
mod rfc4791;

use std::time::Duration;

use dav_server::{Fixture, failure, names, property, start, with_status};
use rfc4791::*;
use whitetext::caldav::condition::{
    CALENDAR_COLLECTION_LOCATION_OK, MAX_RESOURCE_SIZE, NO_UID_CONFLICT,
    SUPPORTED_CALENDAR_COMPONENT, SUPPORTED_CALENDAR_DATA, SUPPORTED_COLLATION,
    VALID_CALENDAR_DATA, VALID_CALENDAR_OBJECT_RESOURCE, VALID_FILTER,
};
use whitetext::caldav::property::{
    CALENDAR_DESCRIPTION, CALENDAR_TIMEZONE, SUPPORTED_CALENDAR_COMPONENT_SET,
};
use whitetext::caldav::{
    CALENDAR, CalendarData, CalendarMultiget, CalendarQuery, FreeBusyQuery, MkCalendar,
    ObjectCondition,
};
use whitetext::icalendar::{self, Component};
use whitetext::webdav::xml::{Element, Limits, Name};
use whitetext::webdav::{ComplianceClass, Depth, Outcome, PropFind, PropPatch, Transfer, property};

const ICS: &str = "text/calendar; charset=utf-8";

/// A server that serves calendars, with `/bernard/work/` a calendar of
/// any component (the collection of RFC 4791 Appendix B).
async fn calendars() -> Fixture {
    let fx = start(|fs| fs.with_caldav()).await;
    fx.mkcol("/bernard/").await;
    let request = MkCalendar {
        properties: vec![Element::new(property::DISPLAYNAME).with_text("Work")],
    };
    fx.dav
        .mkcalendar(&fx.url("/bernard/work/"), &request, None)
        .await
        .unwrap();
    fx
}

/// [`calendars`] with the objects of Appendix B, stored as sent.
async fn appendix_b() -> Fixture {
    let fx = calendars().await;
    for (name, data) in APPENDIX_B {
        let answer = fx.put(&format!("/bernard/work/{name}"), ICS, data).await;
        assert_eq!(answer.status.as_u16(), 201, "{name}: {}", answer.text());
    }
    fx
}

fn query(body: &str) -> CalendarQuery {
    CalendarQuery::parse(body.as_bytes(), &Limits::DEFAULT).unwrap()
}

async fn query_names(fx: &Fixture, body: &str) -> Vec<String> {
    let answer = fx
        .dav
        .calendar_query(&fx.url("/bernard/work/"), Depth::One, &query(body))
        .await
        .unwrap();
    names(&answer)
}

fn calendar_data(answer: &whitetext::webdav::MultiStatus, href_end: &str) -> String {
    let response = answer
        .responses
        .iter()
        .find(|r| r.hrefs[0].ends_with(href_end))
        .unwrap();
    let Outcome::PropStat(stats) = &response.outcome else {
        panic!("{response:?}");
    };
    CalendarData::from_propstat(&stats[0]).unwrap().text
}

#[tokio::test]
async fn options_and_properties() {
    let fx = calendars().await;
    let classes = fx.dav.options(&fx.url("/")).await.unwrap();
    assert!(classes.contains(&ComplianceClass::Token("calendar-access".into())));
    let answer = fx.send("OPTIONS", "/", &[], b"").await;
    let allow = answer.field("allow").unwrap();
    assert!(allow.contains("MKCALENDAR") && allow.contains("REPORT"));

    let names = vec![
        property::RESOURCETYPE,
        property::DISPLAYNAME,
        Name::dav("supported-report-set"),
        whitetext::caldav::property::SUPPORTED_CALENDAR_DATA,
        whitetext::caldav::property::MAX_RESOURCE_SIZE,
    ];
    let answer = fx
        .dav
        .propfind(
            &fx.url("/bernard/work/"),
            Depth::Zero,
            &PropFind::Prop(names),
        )
        .await
        .unwrap();
    let resourcetype = property(&answer, &property::RESOURCETYPE).unwrap();
    assert!(resourcetype.child(&CALENDAR).is_some());
    assert_eq!(
        property(&answer, &property::DISPLAYNAME).unwrap().text(),
        "Work"
    );
    // The three reports of CalDAV and expand-property.
    let reports = property(&answer, &Name::dav("supported-report-set")).unwrap();
    assert_eq!(reports.elements().count(), 4);
    let size = property(&answer, &whitetext::caldav::property::MAX_RESOURCE_SIZE).unwrap();
    assert_eq!(size.text(), "1048576");
    // A plain collection is no calendar.
    let answer = fx
        .dav
        .propfind(
            &fx.url("/bernard/"),
            Depth::Zero,
            &PropFind::Prop(vec![property::RESOURCETYPE]),
        )
        .await
        .unwrap();
    assert!(
        property(&answer, &property::RESOURCETYPE)
            .unwrap()
            .child(&CALENDAR)
            .is_none()
    );
    // The type file is hidden and out of reach.
    assert!(
        fx.dir
            .0
            .join("bernard/work/.~whitetext-collection")
            .is_file()
    );
    let listing = fx
        .dav
        .resources(&fx.url("/bernard/work/"), Depth::One)
        .await
        .unwrap();
    assert_eq!(listing.len(), 1);
    let answer = fx
        .send("GET", "/bernard/work/.~whitetext-collection", &[], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 400);
}

#[tokio::test]
async fn mkcalendar_example_and_restart() {
    // RFC 4791 §5.3.1.2.
    let fx = start(|fs| fs.with_caldav()).await;
    fx.mkcol("/home/").await;
    let request = MkCalendar::parse(MKCALENDAR.as_bytes(), &Limits::DEFAULT).unwrap();
    fx.dav
        .mkcalendar(&fx.url("/home/lisa/"), &request, None)
        .await
        .unwrap();
    // Not again, nor inside a calendar.
    let error = fx
        .dav
        .mkcalendar(&fx.url("/home/lisa/"), &request, None)
        .await;
    assert_eq!(failure(error.unwrap_err()).0, 403);
    let error = fx
        .dav
        .mkcalendar(&fx.url("/home/lisa/inner/"), &request, None)
        .await;
    assert_eq!(
        failure(error.unwrap_err()),
        (403, vec![CALENDAR_COLLECTION_LOCATION_OK])
    );
    // An invalid time zone sets nothing.
    let bad = MkCalendar {
        properties: vec![Element::new(CALENDAR_TIMEZONE).with_text("BEGIN:VCALENDAR")],
    };
    let error = fx.dav.mkcalendar(&fx.url("/home/bad/"), &bad, None).await;
    assert!(matches!(
        error,
        Err(whitetext::webdav::DavError::Partial(_))
    ));
    assert!(!fx.dir.0.join("home/bad").exists());

    // The type and properties outlive the server.
    let again = fx.restart(|fs| fs.with_caldav()).await;
    let names = vec![
        property::RESOURCETYPE,
        property::DISPLAYNAME,
        CALENDAR_DESCRIPTION,
        SUPPORTED_CALENDAR_COMPONENT_SET,
    ];
    let answer = again
        .dav
        .propfind(
            &again.url("/home/lisa/"),
            Depth::Zero,
            &PropFind::Prop(names),
        )
        .await
        .unwrap();
    assert!(
        property(&answer, &property::RESOURCETYPE)
            .unwrap()
            .child(&CALENDAR)
            .is_some()
    );
    assert_eq!(
        property(&answer, &property::DISPLAYNAME).unwrap().text(),
        "Lisa's Events"
    );
    let description = property(&answer, &CALENDAR_DESCRIPTION).unwrap();
    assert_eq!(description.text(), "Calendar restricted to events.");
    assert!(property(&answer, &SUPPORTED_CALENDAR_COMPONENT_SET).is_some());
    // The component set still holds after the restart.
    let todo = APPENDIX_B[3].1;
    let answer = again.put("/home/lisa/t.ics", ICS, todo).await;
    assert_eq!(answer.status.as_u16(), 403);
    assert_eq!(answer.conditions(), [SUPPORTED_CALENDAR_COMPONENT]);
    // `PROPPATCH` changes the kept properties on disk; the component set
    // is protected.
    let patch = vec![PropPatch::Set(
        Element::new(property::DISPLAYNAME).with_text("Renamed"),
    )];
    again
        .dav
        .proppatch(&again.url("/home/lisa/"), &patch, None)
        .await
        .unwrap();
    let patch = vec![PropPatch::Set(Element::new(
        SUPPORTED_CALENDAR_COMPONENT_SET,
    ))];
    assert!(
        again
            .dav
            .proppatch(&again.url("/home/lisa/"), &patch, None)
            .await
            .is_err()
    );
    let third = fx.restart(|fs| fs.with_caldav()).await;
    let answer = third
        .dav
        .propfind(
            &third.url("/home/lisa/"),
            Depth::Zero,
            &PropFind::Prop(vec![property::DISPLAYNAME]),
        )
        .await
        .unwrap();
    assert_eq!(
        property(&answer, &property::DISPLAYNAME).unwrap().text(),
        "Renamed"
    );
    // Without CalDAV the server serves a plain collection.
    let plain = fx.restart(|fs| fs).await;
    assert_eq!(
        plain
            .put("/home/lisa/t.ics", ICS, todo)
            .await
            .status
            .as_u16(),
        201
    );
}

#[tokio::test]
async fn calendar_queries_of_appendix_b() {
    let fx = appendix_b().await;
    // RFC 4791 §7.8.1 to §7.8.10; the expected resources are those of
    // the data of Appendix B, as in the tests of `whitetext-core`.
    assert_eq!(
        query_names(&fx, QUERY_7_8_1).await,
        ["abcd2.ics", "abcd3.ics"]
    );
    assert_eq!(
        query_names(&fx, QUERY_7_8_2).await,
        ["abcd2.ics", "abcd3.ics"]
    );
    assert_eq!(
        query_names(&fx, QUERY_7_8_3).await,
        ["abcd2.ics", "abcd3.ics"]
    );
    assert_eq!(query_names(&fx, QUERY_7_8_4).await, ["abcd8.ics"]);
    assert!(query_names(&fx, QUERY_7_8_5).await.is_empty());
    assert_eq!(query_names(&fx, QUERY_7_8_6).await, ["abcd3.ics"]);
    assert_eq!(query_names(&fx, QUERY_7_8_7).await, ["abcd3.ics"]);
    assert_eq!(
        query_names(&fx, QUERY_7_8_8).await,
        ["abcd1.ics", "abcd2.ics", "abcd3.ics"]
    );
    assert_eq!(
        query_names(&fx, QUERY_7_8_9).await,
        ["abcd4.ics", "abcd5.ics"]
    );
    assert!(query_names(&fx, QUERY_7_8_10).await.is_empty());

    // §7.8.1 returns the properties asked for; §7.8.3 expands into UTC.
    let answer = fx
        .dav
        .calendar_query(&fx.url("/bernard/work/"), Depth::One, &query(QUERY_7_8_1))
        .await
        .unwrap();
    let data = calendar_data(&answer, "abcd2.ics");
    assert!(data.contains("SUMMARY:Event #2 bis") && !data.contains("DTSTAMP"));
    let answer = fx
        .dav
        .calendar_query(&fx.url("/bernard/work/"), Depth::One, &query(QUERY_7_8_3))
        .await
        .unwrap();
    let data = calendar_data(&answer, "abcd2.ics");
    assert!(data.contains("DTSTART:20060103T170000Z") && !data.contains("RRULE"));
    // Calendar data as stored; Depth 0 on the object.
    let answer = fx
        .dav
        .calendar_query(
            &fx.url("/bernard/work/abcd3.ics"),
            Depth::Zero,
            &query(QUERY_7_8_8),
        )
        .await
        .unwrap();
    assert_eq!(names(&answer), ["abcd3.ics"]);
    assert_eq!(
        calendar_data(&answer, "abcd3.ics").replace("\r\n", "\n"),
        APPENDIX_B[2].1
    );
    // Depth 0 on the collection finds no object.
    let answer = fx
        .dav
        .calendar_query(&fx.url("/bernard/work/"), Depth::Zero, &query(QUERY_7_8_8))
        .await
        .unwrap();
    assert!(answer.responses.is_empty());

    // With the collection's time zone, floating times are read in New
    // York: abcd5 is due at 05:00 UTC, its alarm at 04:50.
    let timezone = MkCalendar::parse(MKCALENDAR.as_bytes(), &Limits::DEFAULT)
        .unwrap()
        .property(&CALENDAR_TIMEZONE)
        .unwrap()
        .clone();
    let alarms = r#"<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav">
        <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VTODO">
        <C:comp-filter name="VALARM">
        <C:time-range start="20060106T044500Z" end="20060106T045500Z"/>
        </C:comp-filter></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#;
    assert!(query_names(&fx, alarms).await.is_empty());
    let patch = vec![PropPatch::Set(timezone)];
    fx.dav
        .proppatch(&fx.url("/bernard/work/"), &patch, None)
        .await
        .unwrap();
    assert_eq!(query_names(&fx, alarms).await, ["abcd5.ics"]);
    assert!(query_names(&fx, QUERY_7_8_5).await.is_empty());
}

#[tokio::test]
async fn query_errors() {
    let fx = appendix_b().await;
    let send = |body: &'static str| {
        fx.send(
            "REPORT",
            "/bernard/work/",
            &[("depth", "1")],
            body.as_bytes(),
        )
    };
    // An invalid filter: VEVENT at the top.
    let answer = send(
        r#"<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:filter>
        <C:comp-filter name="VEVENT"/></C:filter></C:calendar-query>"#,
    )
    .await;
    assert_eq!(
        (answer.status.as_u16(), answer.conditions()),
        (403, vec![VALID_FILTER])
    );
    let answer = send(
        r#"<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:filter>
        <C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">
        <C:prop-filter name="SUMMARY"><C:text-match collation="i;x">a</C:text-match>
        </C:prop-filter></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#,
    )
    .await;
    assert_eq!(
        (answer.status.as_u16(), answer.conditions()),
        (403, vec![SUPPORTED_COLLATION])
    );
    let answer = send(
        r#"<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">
        <D:prop><C:calendar-data content-type="application/calendar+json"/></D:prop>
        <C:filter><C:comp-filter name="VCALENDAR"/></C:filter></C:calendar-query>"#,
    )
    .await;
    assert_eq!(
        (answer.status.as_u16(), answer.conditions()),
        (403, vec![SUPPORTED_CALENDAR_DATA])
    );
    // A report the server does not know, and one on a plain collection.
    let answer = send(r#"<x:report xmlns:x="urn:x"/>"#).await;
    assert_eq!(
        (answer.status.as_u16(), answer.conditions()),
        (403, vec![Name::dav("supported-report")])
    );
    let answer = fx
        .send(
            "REPORT",
            "/bernard/",
            &[("depth", "1")],
            QUERY_7_8_8.as_bytes(),
        )
        .await;
    assert_eq!(answer.status.as_u16(), 403);
    assert_eq!(send("<not xml").await.status.as_u16(), 400);
}

#[tokio::test]
async fn multiget_and_free_busy() {
    let fx = appendix_b().await;
    // RFC 4791 §7.9.1: one object and one that does not exist.
    let request = CalendarMultiget::parse(MULTIGET_7_9_1.as_bytes(), &Limits::DEFAULT).unwrap();
    let answer = fx
        .dav
        .calendar_multiget(&fx.url("/bernard/work/"), &request)
        .await
        .unwrap();
    assert_eq!(names(&answer), ["abcd1.ics"]);
    assert_eq!(with_status(&answer, 404), ["mtg1.ics"]);
    assert_eq!(calendar_data(&answer, "abcd1.ics"), APPENDIX_B[0].1);
    let etag = property(&answer, &property::GETETAG).unwrap().text();
    let object = fx
        .dav
        .get_calendar_object(&fx.url("/bernard/work/abcd1.ics"))
        .await
        .unwrap();
    assert_eq!(object.etag.unwrap().to_string(), etag);

    // RFC 4791 §7.10.1, with the end its text means (as in the tests of
    // `whitetext-core`).
    let request = FreeBusyQuery::parse(
        br#"<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">
        <C:time-range start="20060104T140000Z" end="20060104T220000Z"/>
        </C:free-busy-query>"#,
        &Limits::DEFAULT,
    )
    .unwrap();
    let busy = fx
        .dav
        .free_busy_query(&fx.url("/bernard/work/"), Depth::One, &request)
        .await
        .unwrap();
    let text = busy.to_text().unwrap();
    assert!(text.contains("FREEBUSY;FBTYPE=BUSY-TENTATIVE:20060104T150000Z/PT1H\r\n"));
    assert!(text.contains("FREEBUSY:20060104T190000Z/PT1H\r\n"));
    assert!(text.contains("DTEND:20060104T220000Z"));
    let request = FreeBusyQuery::parse(FREE_BUSY_7_10_1.as_bytes(), &Limits::DEFAULT).unwrap();
    assert!(
        fx.dav
            .free_busy_query(&fx.url("/bernard/work/"), Depth::One, &request)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn preconditions_of_put() {
    let fx = appendix_b().await;
    let event = APPENDIX_B[0].1;
    // Another resource with the UID of abcd1.
    let answer = fx.put("/bernard/work/copy.ics", ICS, event).await;
    assert_eq!(answer.status.as_u16(), 403);
    assert_eq!(answer.conditions(), [NO_UID_CONFLICT]);
    assert!(answer.text().contains("/bernard/work/abcd1.ics"));
    // Replacing abcd1 itself is fine.
    assert_eq!(
        fx.put("/bernard/work/abcd1.ics", ICS, event)
            .await
            .status
            .as_u16(),
        204
    );
    let cases = [
        ("BEGIN:VCALENDAR\nVERSION:2.0\n", ICS, VALID_CALENDAR_DATA),
        ("BEGIN:VCARD\nEND:VCARD\n", ICS, VALID_CALENDAR_DATA),
        (event, "text/plain", SUPPORTED_CALENDAR_DATA),
        (
            "BEGIN:VCALENDAR\nVERSION:2.0\nMETHOD:PUBLISH\nBEGIN:VEVENT\nUID:m\n\
             DTSTART:20060101T000000Z\nEND:VEVENT\nEND:VCALENDAR\n",
            ICS,
            VALID_CALENDAR_OBJECT_RESOURCE,
        ),
        (
            "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nUID:a\nEND:VEVENT\n\
             BEGIN:VEVENT\nUID:b\nEND:VEVENT\nEND:VCALENDAR\n",
            ICS,
            VALID_CALENDAR_OBJECT_RESOURCE,
        ),
    ];
    for (data, media_type, condition) in cases {
        let answer = fx.put("/bernard/work/new.ics", media_type, data).await;
        assert_eq!(answer.status.as_u16(), 403, "{data}");
        assert_eq!(answer.conditions(), [condition], "{data}");
    }
    let large = format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nUID:big\nDESCRIPTION:{}\nEND:VEVENT\nEND:VCALENDAR\n",
        "x".repeat(2 * 1024 * 1024)
    );
    let answer = fx.put("/bernard/work/big.ics", ICS, &large).await;
    assert_eq!(
        (answer.status.as_u16(), answer.conditions()),
        (403, vec![MAX_RESOURCE_SIZE])
    );
    assert!(!fx.dir.0.join("bernard/work/new.ics").exists());

    // Conditional writes with the strong entity tag of what was stored.
    let calendar = Component::parse(event.as_bytes(), &icalendar::Limits::DEFAULT).unwrap();
    let error = fx
        .dav
        .put_calendar_object(
            &fx.url("/bernard/work/abcd1.ics"),
            &calendar,
            &ObjectCondition::Absent,
        )
        .await
        .unwrap_err();
    assert_eq!(failure(error).0, 412);
    let stored = fx
        .dav
        .get_calendar_object(&fx.url("/bernard/work/abcd1.ics"))
        .await
        .unwrap();
    let tag = stored.etag.unwrap();
    assert!(!tag.is_weak());
    let written = fx
        .dav
        .put_calendar_object(
            &fx.url("/bernard/work/abcd1.ics"),
            &calendar,
            &ObjectCondition::Match(tag.clone()),
        )
        .await
        .unwrap();
    let error = fx
        .dav
        .delete_calendar_object(
            &fx.url("/bernard/work/abcd1.ics"),
            &ObjectCondition::Match(tag),
        )
        .await
        .unwrap_err();
    assert_eq!(failure(error).0, 412);
    fx.dav
        .delete_calendar_object(
            &fx.url("/bernard/work/abcd1.ics"),
            &ObjectCondition::Match(written.etag.unwrap()),
        )
        .await
        .unwrap();
    // Its UID is free again.
    assert_eq!(
        fx.put("/bernard/work/copy.ics", ICS, event)
            .await
            .status
            .as_u16(),
        201
    );
    // A lock does not make an empty object.
    let answer = fx
        .send(
            "LOCK",
            "/bernard/work/locked.ics",
            &[],
            br#"<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope>
            <D:locktype><D:write/></D:locktype></D:lockinfo>"#,
        )
        .await;
    assert_eq!(answer.status.as_u16(), 409);
}

#[tokio::test]
async fn copy_and_move() {
    let fx = appendix_b().await;
    let url = |p: &str| fx.url(p);
    // A copy in the same calendar would duplicate the UID.
    let error = fx
        .dav
        .copy(
            &url("/bernard/work/abcd1.ics"),
            &url("/bernard/work/x.ics"),
            Depth::Infinity,
            true,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(failure(error), (403, vec![NO_UID_CONFLICT]));
    // A move within it, or to another calendar, is fine.
    let moved = fx
        .dav
        .move_to(
            &url("/bernard/work/abcd1.ics"),
            &url("/bernard/work/y.ics"),
            true,
            None,
        )
        .await
        .unwrap();
    assert_eq!(moved, Transfer::Created);
    let request = MkCalendar {
        properties: vec![
            Element::new(SUPPORTED_CALENDAR_COMPONENT_SET).with_child(
                Element::new(whitetext::caldav::name("comp"))
                    .with_attribute(Name::local("name"), "VEVENT"),
            ),
        ],
    };
    fx.dav
        .mkcalendar(&url("/bernard/events/"), &request, None)
        .await
        .unwrap();
    fx.dav
        .copy(
            &url("/bernard/work/y.ics"),
            &url("/bernard/events/y.ics"),
            Depth::Infinity,
            true,
            None,
        )
        .await
        .unwrap();
    // Not a to-do into an events-only calendar, nor a collection into a
    // calendar.
    let error = fx
        .dav
        .copy(
            &url("/bernard/work/abcd4.ics"),
            &url("/bernard/events/t.ics"),
            Depth::Infinity,
            true,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(failure(error), (403, vec![SUPPORTED_CALENDAR_COMPONENT]));
    fx.mkcol("/plain/").await;
    let error = fx
        .dav
        .move_to(&url("/plain/"), &url("/bernard/work/plain/"), true, None)
        .await
        .unwrap_err();
    assert_eq!(failure(error), (403, vec![CALENDAR_COLLECTION_LOCATION_OK]));
    // A calendar moved or copied stays a calendar.
    fx.dav
        .copy(
            &url("/bernard/events/"),
            &url("/copied/"),
            Depth::Infinity,
            true,
            None,
        )
        .await
        .unwrap();
    fx.dav
        .move_to(&url("/bernard/work/"), &url("/moved/"), true, None)
        .await
        .unwrap();
    for path in ["/copied/", "/moved/"] {
        let answer = fx
            .dav
            .propfind(
                &url(path),
                Depth::Zero,
                &PropFind::Prop(vec![property::RESOURCETYPE]),
            )
            .await
            .unwrap();
        assert!(
            property(&answer, &property::RESOURCETYPE)
                .unwrap()
                .child(&CALENDAR)
                .is_some()
        );
    }
    assert_eq!(
        query_names_at(&fx, "/moved/", QUERY_7_8_6).await,
        ["abcd3.ics"]
    );
}

async fn query_names_at(fx: &Fixture, path: &str, body: &str) -> Vec<String> {
    let answer = fx
        .dav
        .calendar_query(&fx.url(path), Depth::One, &query(body))
        .await
        .unwrap();
    names(&answer)
}

#[tokio::test]
async fn principal_discovery() {
    let fx = start(|fs| {
        fs.with_caldav()
            .with_principal("/principals/user/")
            .with_calendar_home("/calendars/user/")
    })
    .await;
    std::fs::create_dir_all(fx.dir.0.join("principals/user")).unwrap();
    std::fs::create_dir_all(fx.dir.0.join("calendars/user")).unwrap();
    let principal = fx.dav.current_user_principal(&fx.url("/")).await.unwrap();
    assert_eq!(principal.as_deref(), Some("/principals/user/"));
    let homes = fx
        .dav
        .calendar_home_set(&fx.url("/principals/user/"))
        .await
        .unwrap();
    assert_eq!(homes, ["/calendars/user/"]);
    let answer = fx
        .dav
        .propfind(
            &fx.url("/principals/user/"),
            Depth::Zero,
            &PropFind::Prop(vec![property::RESOURCETYPE]),
        )
        .await
        .unwrap();
    let resourcetype = property(&answer, &property::RESOURCETYPE).unwrap();
    assert!(resourcetype.dav_child("principal").is_some());
    fx.dav
        .mkcalendar(
            &fx.url("/calendars/user/default/"),
            &MkCalendar::default(),
            None,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn hostile_reports_are_bounded() {
    let fx = start(|fs| fs.with_caldav().with_max_report_results(3)).await;
    fx.dav
        .mkcalendar(&fx.url("/cal/"), &MkCalendar::default(), None)
        .await
        .unwrap();
    for i in 0..5 {
        let data = format!(
            "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nUID:{i}\n\
             DTSTART:20060101T000000Z\nEND:VEVENT\nEND:VCALENDAR\n"
        );
        assert_eq!(
            fx.put(&format!("/cal/{i}.ics"), ICS, &data)
                .await
                .status
                .as_u16(),
            201
        );
    }
    // More matches than the limit: truncated, with a 507 response.
    let answer = fx
        .dav
        .calendar_query(&fx.url("/cal/"), Depth::One, &query(QUERY_7_8_8))
        .await
        .unwrap();
    assert_eq!(names(&answer).len(), 3);
    assert_eq!(with_status(&answer, 507), ["cal"]);
    let hrefs = (0..5).map(|i| format!("/cal/{i}.ics")).collect();
    let request = CalendarMultiget {
        properties: Some(PropFind::Prop(vec![property::GETETAG])),
        calendar_data: None,
        hrefs,
    };
    let error = fx
        .dav
        .calendar_multiget(&fx.url("/cal/"), &request)
        .await
        .unwrap_err();
    assert_eq!(failure(error).0, 507);

    // A rule without end, expanded over decades: the evaluation runs out
    // of budget and the report fails rather than run on.
    let endless = "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nUID:endless\n\
         DTSTART:20000101T000000Z\nRRULE:FREQ=SECONDLY\nEND:VEVENT\nEND:VCALENDAR\n";
    assert_eq!(
        fx.put("/cal/endless.ics", ICS, endless)
            .await
            .status
            .as_u16(),
        201
    );
    let body = r#"<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">
        <D:prop><C:calendar-data><C:expand start="20000101T000000Z" end="20300101T000000Z"/>
        </C:calendar-data></D:prop><C:filter><C:comp-filter name="VCALENDAR">
        <C:comp-filter name="VEVENT"><C:prop-filter name="UID"><C:text-match>endless</C:text-match>
        </C:prop-filter></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#;
    let answer = tokio::time::timeout(
        Duration::from_secs(60),
        fx.send("REPORT", "/cal/", &[("depth", "1")], body.as_bytes()),
    )
    .await
    .unwrap();
    assert_eq!(answer.status.as_u16(), 507, "{}", answer.text());

    // A body past the XML body limit, and a filter nested too deep.
    let huge = format!("<a>{}</a>", "x".repeat(2 * 1024 * 1024));
    assert_eq!(
        fx.send("REPORT", "/cal/", &[], huge.as_bytes())
            .await
            .status
            .as_u16(),
        413
    );
    let mut deep =
        String::from(r#"<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:filter>"#);
    for _ in 0..40 {
        deep.push_str(r#"<C:comp-filter name="VCALENDAR">"#);
    }
    for _ in 0..40 {
        deep.push_str("</C:comp-filter>");
    }
    deep.push_str("</C:filter></C:calendar-query>");
    let status = fx
        .send("REPORT", "/cal/", &[("depth", "1")], deep.as_bytes())
        .await
        .status;
    assert!(matches!(status.as_u16(), 400 | 403), "{status}");
}

#[cfg(feature = "webdav-sync")]
#[tokio::test]
async fn calendars_synchronize() {
    use whitetext::webdav_sync::{SyncCollection, SyncLevel};
    let fx = start(|fs| fs.with_caldav().with_sync()).await;
    fx.dav
        .mkcalendar(&fx.url("/cal/"), &MkCalendar::default(), None)
        .await
        .unwrap();
    let mut request = SyncCollection {
        sync_token: None,
        level: Some(SyncLevel::One),
        limit: None,
        properties: vec![property::GETETAG],
    };
    let first = fx
        .dav
        .sync_collection(&fx.url("/cal/"), &request)
        .await
        .unwrap();
    assert!(first.multistatus.responses.is_empty());
    for (name, data) in &APPENDIX_B[..2] {
        fx.put(&format!("/cal/{name}"), ICS, data).await;
    }
    request.sync_token = Some(first.sync_token);
    let next = fx
        .dav
        .sync_collection(&fx.url("/cal/"), &request)
        .await
        .unwrap();
    assert_eq!(names(&next.multistatus), ["abcd1.ics", "abcd2.ics"]);
    let answer = fx
        .dav
        .propfind(
            &fx.url("/cal/"),
            Depth::Zero,
            &PropFind::Prop(vec![Name::dav("supported-report-set")]),
        )
        .await
        .unwrap();
    // The three reports of CalDAV, sync-collection and expand-property.
    let reports = property(&answer, &Name::dav("supported-report-set")).unwrap();
    assert_eq!(reports.elements().count(), 5);
}

/// Calendar objects count against the quota like other files.
#[cfg(feature = "webdav-quota")]
#[tokio::test]
async fn objects_keep_to_the_quota() {
    let (first, data) = APPENDIX_B[0];
    let (second, more) = APPENDIX_B[1];
    let limit = (data.len() + more.len() - 1) as u64;
    let fx = start(|fs| fs.with_caldav().with_quota(limit)).await;
    fx.mkcol("/bernard/").await;
    let request = MkCalendar {
        properties: Vec::new(),
    };
    fx.dav
        .mkcalendar(&fx.url("/bernard/work/"), &request, None)
        .await
        .unwrap();
    let answer = fx.put(&format!("/bernard/work/{first}"), ICS, data).await;
    assert_eq!(answer.status.as_u16(), 201, "{}", answer.text());
    let answer = fx.put(&format!("/bernard/work/{second}"), ICS, more).await;
    assert_eq!(answer.status.as_u16(), 507, "{}", answer.text());
    assert!(answer.text().contains("quota-not-exceeded"));
    // Replacing the object frees its own size.
    let answer = fx.put(&format!("/bernard/work/{first}"), ICS, data).await;
    assert_eq!(answer.status.as_u16(), 204, "{}", answer.text());
}

/// `POST` to a calendar would store an object unchecked: 405, with the
/// methods the calendar allows.
#[cfg(feature = "webdav-add-member")]
#[tokio::test]
async fn post_to_a_calendar_is_not_allowed() {
    let fx = calendars().await;
    let (_, data) = APPENDIX_B[0];
    let answer = fx
        .send(
            "POST",
            "/bernard/work/",
            &[("content-type", ICS)],
            data.as_bytes(),
        )
        .await;
    assert_eq!(answer.status.as_u16(), 405, "{}", answer.text());
    let allow = answer.headers.get("allow").unwrap().to_str().unwrap();
    assert!(allow.contains("PUT") || allow.contains("REPORT"), "{allow}");
    assert!(!allow.contains("POST"), "{allow}");
    // A plain collection takes it.
    let answer = fx.send("POST", "/bernard/", &[], b"note").await;
    assert_eq!(answer.status.as_u16(), 201, "{}", answer.text());
}
