//! The scheduling side of the WebDAV file system server (RFC 6638):
//! discovery, busy time requests (Appendix B.5), implicit scheduling
//! between the calendar users of the server (Appendix B.1 to B.4),
//! schedule tags, limits and hostile input.

#![cfg(all(feature = "h1", feature = "caldav-scheduling"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_server;
#[allow(dead_code)]
#[path = "dav_server/rfc6638.rs"]
mod rfc6638;

use dav_server::{Fixture, property};
use rfc6638::*;
use whitetext::caldav::condition::MAX_ATTENDEES_PER_INSTANCE;
use whitetext::caldav_scheduling::condition::{
    UNIQUE_SCHEDULING_OBJECT_RESOURCE, VALID_ORGANIZER, VALID_SCHEDULING_MESSAGE,
};
use whitetext::caldav_scheduling::property::{
    CALENDAR_USER_ADDRESS_SET, SCHEDULE_CALENDAR_TRANSP, SCHEDULE_DEFAULT_CALENDAR_URL,
    SCHEDULE_TAG, calendar_user_address_set, schedule_default_calendar_url,
};
use whitetext::caldav_scheduling::{
    ItipStatus, SCHEDULE_INBOX, SCHEDULE_OUTBOX, ScheduleCalendarTransp, ScheduleTag,
};
use whitetext::icalendar::{self, Component};
use whitetext::webdav::xml::Element;
use whitetext::webdav::{ComplianceClass, Depth, PropFind, PropPatch, property};

const LUNCH: &str = "/calendars/cyrus/calendar/lunch.ics";

/// The `Schedule-Tag` of an answer.
fn tag(answer: &dav_server::Answer) -> ScheduleTag {
    ScheduleTag::parse(answer.field("schedule-tag").unwrap().as_bytes()).unwrap()
}

/// The property `name` of `path`.
async fn prop(fx: &Fixture, path: &str, name: whitetext::webdav::xml::Name) -> Option<Element> {
    let answer = fx
        .dav
        .propfind(
            &fx.url(path),
            Depth::Zero,
            &PropFind::Prop(vec![name.clone()]),
        )
        .await
        .unwrap();
    property(&answer, &name)
}

/// The copy of Wilfredo, after B.1: its name and text.
async fn copy_of(fx: &Fixture, user: &str) -> (String, String) {
    let mut found = objects(fx, user).await;
    assert_eq!(found.len(), 1, "{found:?}");
    found.remove(0)
}

/// B.1: Cyrus invites; the tag of his object.
async fn invite(fx: &Fixture) -> ScheduleTag {
    let answer = fx.put(LUNCH, ICS, B1_CREATE).await;
    assert_eq!(answer.status.as_u16(), 201, "{}", answer.text());
    // What is stored is not the body: no entity tag, a schedule tag.
    assert!(answer.field("etag").is_none());
    tag(&answer)
}

#[tokio::test]
async fn discovery() {
    let fx = users(|fs| fs).await;
    let classes = fx.dav.options(&fx.url("/")).await.unwrap();
    assert!(classes.contains(&ComplianceClass::Token("calendar-auto-schedule".into())));
    let allow = fx.send("OPTIONS", "/", &[], b"").await.field("allow");
    assert!(allow.unwrap().contains("POST"));

    let principal = fx.url("/principals/cyrus/");
    let inbox = fx.dav.schedule_inbox_url(&principal).await.unwrap();
    assert_eq!(inbox.as_deref(), Some("/calendars/cyrus/inbox/"));
    let outbox = fx.dav.schedule_outbox_url(&principal).await.unwrap();
    assert_eq!(outbox.as_deref(), Some("/calendars/cyrus/outbox/"));
    let set = prop(&fx, "/principals/cyrus/", CALENDAR_USER_ADDRESS_SET)
        .await
        .unwrap();
    assert_eq!(
        calendar_user_address_set(&set).unwrap(),
        ["mailto:cyrus@example.com"]
    );

    let types = prop(&fx, "/calendars/cyrus/inbox/", property::RESOURCETYPE)
        .await
        .unwrap();
    assert!(types.child(&SCHEDULE_INBOX).is_some());
    assert!(types.dav_child("collection").is_some());
    let types = prop(&fx, "/calendars/cyrus/outbox/", property::RESOURCETYPE)
        .await
        .unwrap();
    assert!(types.child(&SCHEDULE_OUTBOX).is_some());
    let default = prop(
        &fx,
        "/calendars/cyrus/inbox/",
        SCHEDULE_DEFAULT_CALENDAR_URL,
    )
    .await
    .unwrap();
    // No default calendar (RFC 6638 §9.2), so none is kept from
    // removal (§4.3): the server chooses where new copies go.
    assert_eq!(schedule_default_calendar_url(&default).unwrap(), None);
    // Not settable.
    let patch = [PropPatch::Set(Element::new(SCHEDULE_DEFAULT_CALENDAR_URL))];
    let refused = fx
        .dav
        .proppatch(&fx.url("/calendars/cyrus/inbox/"), &patch, None)
        .await;
    assert!(refused.is_err());

    // A calendar's transparency is kept, and checked.
    let transparent = ScheduleCalendarTransp::Transparent.to_element();
    let patch = [PropPatch::Set(transparent.clone())];
    fx.dav
        .proppatch(&fx.url("/calendars/cyrus/calendar/"), &patch, None)
        .await
        .unwrap();
    let kept = prop(&fx, "/calendars/cyrus/calendar/", SCHEDULE_CALENDAR_TRANSP)
        .await
        .unwrap();
    assert_eq!(
        ScheduleCalendarTransp::from_element(&kept).unwrap(),
        ScheduleCalendarTransp::Transparent
    );
    let patch = [PropPatch::Set(Element::new(SCHEDULE_CALENDAR_TRANSP))];
    let refused = fx
        .dav
        .proppatch(&fx.url("/calendars/cyrus/calendar/"), &patch, None)
        .await;
    assert!(refused.is_err());
    // Left out of allprop (RFC 6638 §9.1).
    let all = fx
        .dav
        .propfind(
            &fx.url("/calendars/cyrus/calendar/"),
            Depth::Zero,
            &PropFind::AllProp {
                include: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(property(&all, &SCHEDULE_CALENDAR_TRANSP).is_none());
}

#[tokio::test]
async fn busy_time_of_appendix_b5() {
    let fx = users(|fs| fs).await;
    let events = [
        (
            "wilfredo",
            "calendar",
            "a",
            "20090602T110000Z",
            "20090602T120000Z",
            "",
        ),
        (
            "wilfredo",
            "calendar",
            "b",
            "20090603T170000Z",
            "20090603T180000Z",
            "",
        ),
        // Transparent, and outside the range: not busy.
        (
            "wilfredo",
            "calendar",
            "c",
            "20090602T130000Z",
            "20090602T140000Z",
            "TRANSP:TRANSPARENT\r\n",
        ),
        (
            "wilfredo",
            "calendar",
            "d",
            "20090610T130000Z",
            "20090610T140000Z",
            "",
        ),
        (
            "wilfredo",
            "holidays",
            "e",
            "20090602T150000Z",
            "20090602T160000Z",
            "",
        ),
    ];
    let holidays = "/calendars/wilfredo/holidays/";
    assert_eq!(
        fx.send("MKCALENDAR", holidays, &[], b"")
            .await
            .status
            .as_u16(),
        201
    );
    let patch = [PropPatch::Set(
        ScheduleCalendarTransp::Transparent.to_element(),
    )];
    fx.dav
        .proppatch(&fx.url(holidays), &patch, None)
        .await
        .unwrap();
    for (user, calendar, uid, start, end, extra) in events {
        let path = format!("/calendars/{user}/{calendar}/{uid}.ics");
        let answer = fx
            .put(&path, ICS, &busy_event(uid, start, end, extra))
            .await;
        assert_eq!(answer.status.as_u16(), 201);
    }
    let request = Component::parse(B5_REQUEST.as_bytes(), &icalendar::Limits::DEFAULT).unwrap();
    let outbox = fx.url("/calendars/cyrus/outbox/");
    let answer = fx.dav.request_free_busy(&outbox, &request).await.unwrap();
    let recipients: Vec<&str> = answer
        .responses
        .iter()
        .map(|r| r.recipient.as_str())
        .collect();
    assert_eq!(
        recipients,
        [
            "mailto:wilfredo@example.com",
            "mailto:bernard@example.net",
            "mailto:mike@example.org"
        ]
    );
    let wilfredo = &answer.responses[0];
    assert_eq!(wilfredo.status(), Some(ItipStatus::SUCCESS));
    let data = unfold(&wilfredo.calendar_data.as_ref().unwrap().text);
    assert!(data.contains("METHOD:REPLY"), "{data}");
    assert!(data.contains("UID:4FD3AD926350"), "{data}");
    let busy: Vec<&str> = data.lines().filter(|l| l.starts_with("FREEBUSY")).collect();
    assert_eq!(
        busy,
        [
            "FREEBUSY:20090602T110000Z/PT1H",
            "FREEBUSY:20090603T170000Z/PT1H"
        ],
        "{data}"
    );
    let bernard = &answer.responses[1];
    assert_eq!(bernard.status(), Some(ItipStatus::SUCCESS));
    assert_eq!(answer.responses[2].status(), Some(ItipStatus::INVALID_USER));
    assert!(answer.responses[2].calendar_data.is_none());

    // Errors: another organizer, an invalid message, other media, other
    // resources.
    let other = B5_REQUEST.replace(
        "ORGANIZER;CN=\"Cyrus Daboo\":mailto:cyrus@example.com",
        "ORGANIZER:mailto:bernard@example.net",
    );
    let post = |body: String, content_type: &'static str, path: &'static str| {
        let fx = &fx;
        async move {
            fx.send(
                "POST",
                path,
                &[("content-type", content_type)],
                body.as_bytes(),
            )
            .await
        }
    };
    let cyrus = "/calendars/cyrus/outbox/";
    let answer = post(other, ICS, cyrus).await;
    assert_eq!(answer.status.as_u16(), 403);
    assert_eq!(answer.conditions(), [VALID_ORGANIZER]);
    let invalid = B5_REQUEST.replace("METHOD:REQUEST", "METHOD:PUBLISH");
    let answer = post(invalid, ICS, cyrus).await;
    assert_eq!(answer.status.as_u16(), 400);
    assert_eq!(answer.conditions(), [VALID_SCHEDULING_MESSAGE]);
    let answer = post("not iCalendar".into(), ICS, cyrus).await;
    assert_eq!(answer.status.as_u16(), 403);
    let answer = post(B5_REQUEST.into(), "text/plain", cyrus).await;
    assert_eq!(answer.status.as_u16(), 403);
    let answer = post(B5_REQUEST.into(), ICS, "/calendars/cyrus/inbox/").await;
    assert_eq!(answer.status.as_u16(), 405);
    let answer = post(B5_REQUEST.into(), ICS, "/calendars/cyrus/calendar/").await;
    assert_eq!(answer.status.as_u16(), 405);
}

#[tokio::test]
async fn organizer_invites_and_attendee_replies() {
    let fx = users(|fs| fs).await;
    let first = invite(&fx).await;
    let answer = fx.send("GET", LUNCH, &[], b"").await;
    assert_eq!(tag(&answer), first);
    let stored = unfold(&answer.text());
    assert!(
        stored.contains("SCHEDULE-STATUS=1.2:mailto:wilfredo@example.com"),
        "{stored}"
    );
    assert!(
        stored.contains("SCHEDULE-STATUS=1.2:mailto:bernard@example.net"),
        "{stored}"
    );
    assert!(
        stored.contains("SCHEDULE-STATUS=3.7:mailto:mike@example.org"),
        "{stored}"
    );
    // The schedule tag property.
    let property = prop(&fx, LUNCH, SCHEDULE_TAG).await.unwrap();
    assert_eq!(property.text(), first.to_string());

    // B.2: the request reaches Wilfredo's Inbox and makes his copy.
    let messages = inbox(&fx, "wilfredo").await;
    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("METHOD:REQUEST"), "{}", messages[0]);
    assert!(inbox(&fx, "cyrus").await.is_empty());
    let (name, copy) = copy_of(&fx, "wilfredo").await;
    assert!(copy.contains("UID:9263504FD3AD") && !copy.contains("METHOD:"));
    let (_, bernard) = copy_of(&fx, "bernard").await;
    assert!(bernard.contains("PARTSTAT=NEEDS-ACTION"));

    // B.3: Wilfredo accepts.
    let path = format!("/calendars/wilfredo/calendar/{name}");
    let answer = fx.send("GET", &path, &[], b"").await;
    let wilfredo_tag = tag(&answer);
    let accepted = unfold(&answer.text()).replace(
        "PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:wilfredo",
        "PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:wilfredo",
    );
    assert!(accepted.contains("PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:wilfredo"));
    let answer = fx.put(&path, ICS, &accepted).await;
    assert_eq!(answer.status.as_u16(), 204, "{}", answer.text());
    assert_ne!(tag(&answer), wilfredo_tag);
    let mine = unfold(&fx.send("GET", &path, &[], b"").await.text());
    assert!(
        mine.contains("SCHEDULE-STATUS=1.2:mailto:cyrus@example.com"),
        "{mine}"
    );

    // B.4: the reply reaches Cyrus, whose copy keeps its tag.
    let messages = inbox(&fx, "cyrus").await;
    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("METHOD:REPLY"));
    let answer = fx.send("GET", LUNCH, &[], b"").await;
    assert_eq!(tag(&answer), first, "attendee changes keep the tag");
    let stored = unfold(&answer.text());
    let line = stored
        .lines()
        .find(|l| l.contains("mailto:wilfredo"))
        .unwrap();
    assert!(line.contains("PARTSTAT=ACCEPTED"), "{line}");
    assert!(line.contains("SCHEDULE-STATUS=2.0"), "{line}");
    // Bernard hears of it (§4.2); only a status changed, so his copy
    // keeps its tag.
    let (name, bernard) = copy_of(&fx, "bernard").await;
    assert!(bernard.contains("PARTSTAT=ACCEPTED"), "{bernard}");
    let bernard_path = format!("/calendars/bernard/calendar/{name}");
    let bernard_tag = tag(&fx.send("GET", &bernard_path, &[], b"").await);
    assert_eq!(inbox(&fx, "bernard").await.len(), 2);
    // Tags are kept on disk.
    let again = fx.restart(configured).await;
    assert_eq!(tag(&again.send("GET", LUNCH, &[], b"").await), first);

    // Cyrus writes with his stale copy and the matching tag: the reply
    // stays.
    let answer = fx
        .send(
            "PUT",
            LUNCH,
            &[
                ("content-type", ICS),
                ("if-schedule-tag-match", &first.to_string()),
            ],
            B1_CREATE
                .replace("SUMMARY:Lunch", "SUMMARY:Long lunch")
                .as_bytes(),
        )
        .await;
    assert_eq!(answer.status.as_u16(), 204, "{}", answer.text());
    let second = tag(&answer);
    assert_ne!(second, first);
    let stored = unfold(&fx.send("GET", LUNCH, &[], b"").await.text());
    assert!(stored.contains("SUMMARY:Long lunch"));
    let wilfredo_line = stored
        .lines()
        .find(|l| l.contains("mailto:wilfredo"))
        .unwrap();
    assert!(
        wilfredo_line.contains("PARTSTAT=ACCEPTED"),
        "{wilfredo_line}"
    );
    // The change reached the attendees, and changed their tags.
    let (_, copy) = copy_of(&fx, "wilfredo").await;
    assert!(copy.contains("SUMMARY:Long lunch"), "{copy}");
    let answer = fx.send("GET", &bernard_path, &[], b"").await;
    assert_ne!(tag(&answer), bernard_tag);

    // A stale tag fails, for writes and removals.
    let stale = [
        ("content-type", ICS),
        ("if-schedule-tag-match", "\"stale\""),
    ];
    let answer = fx.send("PUT", LUNCH, &stale, B1_CREATE.as_bytes()).await;
    assert_eq!(answer.status.as_u16(), 412);
    let answer = fx.send("DELETE", LUNCH, &stale[1..], b"").await;
    assert_eq!(answer.status.as_u16(), 412);
    let answer = fx
        .send("DELETE", LUNCH, &[("if-schedule-tag-match", "bad")], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 400);

    // Cyrus cancels: the copies go.
    let current = second.to_string();
    let answer = fx
        .send("DELETE", LUNCH, &[("if-schedule-tag-match", &current)], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 204);
    assert!(objects(&fx, "wilfredo").await.is_empty());
    assert!(objects(&fx, "bernard").await.is_empty());
    let messages = inbox(&fx, "bernard").await;
    assert!(
        messages.iter().any(|m| m.contains("METHOD:CANCEL")),
        "{messages:?}"
    );
    // The owner removes messages from the Inbox.
    let name = listing(&fx, "/calendars/bernard/inbox/").await.remove(0);
    let answer = fx
        .send(
            "DELETE",
            &format!("/calendars/bernard/inbox/{name}"),
            &[],
            b"",
        )
        .await;
    assert_eq!(answer.status.as_u16(), 204);
}

#[tokio::test]
async fn attendee_removal_declines() {
    let fx = users(|fs| fs).await;
    invite(&fx).await;
    // Bernard removes his copy without telling the organizer.
    let (name, _) = copy_of(&fx, "bernard").await;
    let path = format!("/calendars/bernard/calendar/{name}");
    let answer = fx
        .send("DELETE", &path, &[("schedule-reply", "F")], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 204);
    assert!(inbox(&fx, "cyrus").await.is_empty());
    // Wilfredo removes his: Cyrus learns that he declined.
    let (name, _) = copy_of(&fx, "wilfredo").await;
    let path = format!("/calendars/wilfredo/calendar/{name}");
    let answer = fx.send("DELETE", &path, &[], b"").await;
    assert_eq!(answer.status.as_u16(), 204);
    let messages = inbox(&fx, "cyrus").await;
    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("PARTSTAT=DECLINED"), "{}", messages[0]);
    let stored = unfold(&fx.send("GET", LUNCH, &[], b"").await.text());
    let line = stored
        .lines()
        .find(|l| l.contains("mailto:wilfredo"))
        .unwrap();
    assert!(line.contains("PARTSTAT=DECLINED"), "{line}");
    let answer = fx
        .send("DELETE", LUNCH, &[("schedule-reply", "maybe")], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 400);
}

#[tokio::test]
async fn client_scheduled_attendees_get_nothing() {
    let fx = users(|fs| fs).await;
    let data = invitation(
        "client-1",
        "ATTENDEE;SCHEDULE-AGENT=CLIENT:mailto:wilfredo@example.com\r\n\
         ATTENDEE:mailto:bernard@example.net\r\n",
    );
    let answer = fx.put("/calendars/cyrus/calendar/m.ics", ICS, &data).await;
    assert_eq!(answer.status.as_u16(), 201, "{}", answer.text());
    assert!(inbox(&fx, "wilfredo").await.is_empty());
    assert!(objects(&fx, "wilfredo").await.is_empty());
    assert_eq!(inbox(&fx, "bernard").await.len(), 1);
    // An object without organizer is no scheduling object: stored as
    // sent, with an entity tag and no schedule tag.
    let plain = busy_event("plain", "20090602T110000Z", "20090602T120000Z", "");
    let answer = fx.put("/calendars/cyrus/calendar/p.ics", ICS, &plain).await;
    assert_eq!(answer.status.as_u16(), 201);
    assert!(answer.field("etag").is_some());
    assert!(answer.field("schedule-tag").is_none());
    let answer = fx
        .send("GET", "/calendars/cyrus/calendar/p.ics", &[], b"")
        .await;
    assert_eq!(answer.text(), plain);
    assert!(answer.field("schedule-tag").is_none());
}

#[tokio::test]
async fn preconditions_and_mailboxes() {
    let fx = users(|fs| fs).await;
    invite(&fx).await;
    // The UID in another calendar of Cyrus.
    let other = "/calendars/cyrus/other/";
    assert_eq!(
        fx.send("MKCALENDAR", other, &[], b"").await.status.as_u16(),
        201
    );
    let answer = fx.put("/calendars/cyrus/other/x.ics", ICS, B1_CREATE).await;
    assert_eq!(answer.status.as_u16(), 403);
    assert_eq!(answer.conditions(), [UNIQUE_SCHEDULING_OBJECT_RESOURCE]);
    let answer = fx
        .send(
            "COPY",
            LUNCH,
            &[("destination", &fx.url("/calendars/cyrus/other/x.ics"))],
            b"",
        )
        .await;
    assert_eq!(answer.status.as_u16(), 403);
    assert_eq!(answer.conditions(), [UNIQUE_SCHEDULING_OBJECT_RESOURCE]);
    // A MOVE between Cyrus's calendars keeps one, with a new tag.
    let before = tag(&fx.send("GET", LUNCH, &[], b"").await);
    let answer = fx
        .send(
            "MOVE",
            LUNCH,
            &[("destination", &fx.url("/calendars/cyrus/other/x.ics"))],
            b"",
        )
        .await;
    assert_eq!(answer.status.as_u16(), 201);
    assert_ne!(tag(&answer), before);
    assert!(inbox(&fx, "wilfredo").await.len() == 1, "no new message");

    // Different organizers in one object.
    let data = invitation("two", "ATTENDEE:mailto:wilfredo@example.com\r\n").replace(
        "END:VCALENDAR",
        "BEGIN:VEVENT\r\nUID:two\r\nDTSTAMP:20090602T185254Z\r\n\
         RECURRENCE-ID:20090606T160000Z\r\nDTSTART:20090606T160000Z\r\n\
         ORGANIZER:mailto:bernard@example.net\r\nEND:VEVENT\r\nEND:VCALENDAR",
    );
    let answer = fx
        .put("/calendars/cyrus/calendar/two.ics", ICS, &data)
        .await;
    assert_eq!(answer.status.as_u16(), 403, "{}", answer.text());

    // Inboxes and Outboxes hold only what the server delivers.
    let event = busy_event("i", "20090602T110000Z", "20090602T120000Z", "");
    let answer = fx.put("/calendars/cyrus/inbox/x.ics", ICS, &event).await;
    assert_eq!(answer.status.as_u16(), 403);
    let answer = fx.put("/calendars/cyrus/outbox/x.ics", ICS, &event).await;
    assert_eq!(answer.status.as_u16(), 403);
    let answer = fx
        .send("MKCOL", "/calendars/cyrus/inbox/sub/", &[], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 403);
    let answer = fx
        .send("MKCALENDAR", "/calendars/cyrus/outbox/c/", &[], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 403);
    let answer = fx
        .send(
            "COPY",
            "/calendars/cyrus/other/x.ics",
            &[("destination", &fx.url("/calendars/cyrus/inbox/x.ics"))],
            b"",
        )
        .await;
    assert_eq!(answer.status.as_u16(), 403);
    // An unknown If-Schedule-Tag-Match on an object that is no scheduling
    // object.
    let answer = fx
        .send(
            "PUT",
            "/calendars/cyrus/calendar/n.ics",
            &[("content-type", ICS), ("if-schedule-tag-match", "\"x\"")],
            event.as_bytes(),
        )
        .await;
    assert_eq!(answer.status.as_u16(), 412);
}

#[tokio::test]
async fn removals_and_moves_cancel() {
    let fx = users(|fs| fs).await;
    invite(&fx).await;
    // A MOVE out of the calendars removes it: the attendees' copies go.
    fx.mkcol("/archive/").await;
    let answer = fx
        .send(
            "MOVE",
            LUNCH,
            &[("destination", &fx.url("/archive/l.ics"))],
            b"",
        )
        .await;
    assert_eq!(answer.status.as_u16(), 201);
    assert!(objects(&fx, "wilfredo").await.is_empty());
    // And back in: invited again.
    let answer = fx
        .send(
            "MOVE",
            "/archive/l.ics",
            &[("destination", &fx.url(LUNCH))],
            b"",
        )
        .await;
    assert_eq!(answer.status.as_u16(), 201);
    assert!(answer.field("schedule-tag").is_some());
    assert_eq!(objects(&fx, "wilfredo").await.len(), 1);
    // The removal of the calendar, which no default calendar keeps
    // (none is advertised), removes each of its objects.
    let answer = fx
        .send("DELETE", "/calendars/cyrus/calendar/", &[], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 204);
    assert!(objects(&fx, "wilfredo").await.is_empty());
    assert!(objects(&fx, "bernard").await.is_empty());
    let messages = inbox(&fx, "wilfredo").await;
    assert_eq!(messages.len(), 4, "{messages:?}");
}

#[tokio::test]
async fn limits_refuse() {
    let fx = users(|fs| fs.with_max_attendees(3).with_max_inbox_messages(1)).await;
    let answer = fx.put(LUNCH, ICS, B1_CREATE).await;
    assert_eq!(answer.status.as_u16(), 403);
    assert_eq!(answer.conditions(), [MAX_ATTENDEES_PER_INSTANCE]);
    let request = B5_REQUEST.replace(
        "END:VFREEBUSY",
        "ATTENDEE:mailto:a@example.org\r\nEND:VFREEBUSY",
    );
    let answer = fx
        .send(
            "POST",
            "/calendars/cyrus/outbox/",
            &[("content-type", ICS)],
            request.as_bytes(),
        )
        .await;
    assert_eq!(answer.status.as_u16(), 403);
    assert_eq!(answer.conditions(), [MAX_ATTENDEES_PER_INSTANCE]);

    // A full Inbox takes no more: 5.3.
    let first = invitation("one", "ATTENDEE:mailto:wilfredo@example.com\r\n");
    let answer = fx.put("/calendars/cyrus/calendar/1.ics", ICS, &first).await;
    assert_eq!(answer.status.as_u16(), 201, "{}", answer.text());
    let second = invitation("two", "ATTENDEE:mailto:wilfredo@example.com\r\n");
    let answer = fx
        .put("/calendars/cyrus/calendar/2.ics", ICS, &second)
        .await;
    assert_eq!(answer.status.as_u16(), 201);
    let stored = unfold(
        &fx.send("GET", "/calendars/cyrus/calendar/2.ics", &[], b"")
            .await
            .text(),
    );
    assert!(
        stored.contains("SCHEDULE-STATUS=5.3:mailto:wilfredo"),
        "{stored}"
    );
    assert_eq!(inbox(&fx, "wilfredo").await.len(), 1);
    assert_eq!(objects(&fx, "wilfredo").await.len(), 1);

    // An object within the limit as sent, past it as the server would
    // store it: nothing is stored or delivered.
    let max = B1_CREATE.len() as u64 + 8;
    let fx = users(|fs| fs.with_max_object_size(max)).await;
    let answer = fx.put(LUNCH, ICS, B1_CREATE).await;
    assert_eq!(answer.status.as_u16(), 507);
    assert_eq!(fx.send("GET", LUNCH, &[], b"").await.status.as_u16(), 404);
    assert!(inbox(&fx, "wilfredo").await.is_empty());
    assert!(objects(&fx, "wilfredo").await.is_empty());
}

#[tokio::test]
async fn hostile_input_is_refused() {
    let fx = users(|fs| fs).await;
    // Many attendees: refused, not processed.
    let mut attendees = String::new();
    for i in 0..5000 {
        attendees.push_str(&format!("ATTENDEE:mailto:u{i}@example.org\r\n"));
    }
    let answer = fx
        .put(
            "/calendars/cyrus/calendar/many.ics",
            ICS,
            &invitation("many", &attendees),
        )
        .await;
    assert_eq!(answer.status.as_u16(), 403);
    assert_eq!(answer.conditions(), [MAX_ATTENDEES_PER_INSTANCE]);
    // A busy time request with as many.
    let request = B5_REQUEST.replace("END:VFREEBUSY", &format!("{attendees}END:VFREEBUSY"));
    let answer = fx
        .send(
            "POST",
            "/calendars/cyrus/outbox/",
            &[("content-type", ICS)],
            request.as_bytes(),
        )
        .await;
    assert_eq!(answer.status.as_u16(), 403);
    // Malformed messages.
    for body in [
        "",
        "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
        &B5_REQUEST.replace("DTEND:20090604T000000Z", "DTEND:20090601T000000Z"),
        &B5_REQUEST.replace("DTSTART:20090602T000000Z", "DTSTART:2009"),
        &B5_REQUEST.replace(
            "BEGIN:VFREEBUSY",
            "BEGIN:VEVENT\r\nEND:VEVENT\r\nBEGIN:VFREEBUSY",
        ),
    ] {
        let answer = fx
            .send(
                "POST",
                "/calendars/cyrus/outbox/",
                &[("content-type", ICS)],
                body.as_bytes(),
            )
            .await;
        assert!([400, 403].contains(&answer.status.as_u16()), "{body:?}");
    }
    let large = "X".repeat(2 << 20);
    let answer = fx
        .send(
            "POST",
            "/calendars/cyrus/outbox/",
            &[("content-type", ICS)],
            large.as_bytes(),
        )
        .await;
    assert_eq!(answer.status.as_u16(), 403);
    // An organizer that changes an attendee's PARTSTAT.
    let data = invitation(
        "p",
        "ATTENDEE;PARTSTAT=ACCEPTED:mailto:wilfredo@example.com\r\n",
    );
    let answer = fx.put("/calendars/cyrus/calendar/p.ics", ICS, &data).await;
    assert_eq!(answer.status.as_u16(), 403, "{}", answer.text());
    // The server still serves.
    invite(&fx).await;
    assert_eq!(inbox(&fx, "wilfredo").await.len(), 1);
}
