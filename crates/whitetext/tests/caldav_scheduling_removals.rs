//! The scheduling side of the WebDAV file system server (RFC 6638) on
//! removals and transfers of collections: calendars and calendar homes
//! removed, collections kept from moving into or out of homes, locks in
//! Inboxes and Outboxes, the default calendar, the limits of the
//! removal of a calendar and the lookup of copies by the `UID`s of a
//! request.

#![cfg(all(feature = "h1", feature = "caldav-scheduling"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod dav_server;
#[allow(dead_code)]
#[path = "dav_server/rfc6638.rs"]
mod rfc6638;

use rfc6638::*;

const LUNCH: &str = "/calendars/cyrus/calendar/lunch.ics";

/// An exclusive write lock.
const LOCKINFO: &[u8] = br#"<?xml version="1.0"?>
<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope>
<D:locktype><D:write/></D:locktype></D:lockinfo>"#;

/// Two attendees of the server, Wilfredo and Bernard.
const TWO: &str = "ATTENDEE:mailto:wilfredo@example.com\r\n\
                   ATTENDEE:mailto:bernard@example.net\r\n";

/// Whether `messages` holds a message of method `method`.
fn has_method(messages: &[String], method: &str) -> bool {
    let line = format!("METHOD:{method}");
    messages.iter().any(|m| m.lines().any(|l| l == line))
}

#[tokio::test]
async fn calendar_removal_cancels_every_event() {
    let fx = users(|fs| fs).await;
    let count = 40;
    for i in 0..count {
        let path = format!("/calendars/cyrus/calendar/{i}.ics");
        let answer = fx.put(&path, ICS, &invitation(&format!("e{i}"), TWO)).await;
        assert_eq!(answer.status.as_u16(), 201, "{}", answer.text());
    }
    assert_eq!(objects(&fx, "wilfredo").await.len(), count);
    assert_eq!(objects(&fx, "bernard").await.len(), count);
    // A plain object of the calendar goes too, without messages.
    let plain = busy_event("plain", "20090602T110000Z", "20090602T120000Z", "");
    let answer = fx.put("/calendars/cyrus/calendar/p.ics", ICS, &plain).await;
    assert_eq!(answer.status.as_u16(), 201);
    let answer = fx
        .send("DELETE", "/calendars/cyrus/calendar/", &[], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 204);
    for user in ["wilfredo", "bernard"] {
        assert!(objects(&fx, user).await.is_empty(), "{user}");
        let messages = inbox(&fx, user).await;
        assert_eq!(messages.len(), 2 * count, "{user}");
        let cancels = messages.iter().filter(|m| m.contains("METHOD:CANCEL"));
        assert_eq!(cancels.count(), count, "{user}");
    }
}

#[tokio::test]
async fn calendar_removal_counts_only_scheduling_objects() {
    let fx = users(|fs| fs.with_max_report_input(4096)).await;
    // Plain objects past the input limit of reports: removed.
    for i in 0..40 {
        let event = busy_event(
            &format!("plain-{i}"),
            "20090602T110000Z",
            "20090602T120000Z",
            "SUMMARY:padding padding padding padding padding padding\r\n",
        );
        let path = format!("/calendars/cyrus/calendar/{i}.ics");
        assert_eq!(fx.put(&path, ICS, &event).await.status.as_u16(), 201);
    }
    let answer = fx
        .send("DELETE", "/calendars/cyrus/calendar/", &[], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 204);
    // Scheduling objects past it: 507, and nothing removed or sent.
    let answer = fx
        .send("MKCALENDAR", "/calendars/cyrus/calendar/", &[], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 201);
    let attendee = "ATTENDEE:mailto:wilfredo@example.com\r\n";
    for i in 0..20 {
        let path = format!("/calendars/cyrus/calendar/{i}.ics");
        let answer = fx
            .put(&path, ICS, &invitation(&format!("s{i}"), attendee))
            .await;
        assert_eq!(answer.status.as_u16(), 201);
    }
    let answer = fx
        .send("DELETE", "/calendars/cyrus/calendar/", &[], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 507);
    assert_eq!(objects(&fx, "cyrus").await.len(), 20);
    assert_eq!(objects(&fx, "wilfredo").await.len(), 20);
    assert!(!has_method(&inbox(&fx, "wilfredo").await, "CANCEL"));
}

#[tokio::test]
async fn home_removal_cancels() {
    let fx = users(|fs| fs).await;
    assert_eq!(fx.put(LUNCH, ICS, B1_CREATE).await.status.as_u16(), 201);
    assert_eq!(objects(&fx, "wilfredo").await.len(), 1);
    let answer = fx.send("DELETE", "/calendars/cyrus/", &[], b"").await;
    assert_eq!(answer.status.as_u16(), 204);
    for user in ["wilfredo", "bernard"] {
        assert!(objects(&fx, user).await.is_empty(), "{user}");
        assert!(has_method(&inbox(&fx, user).await, "CANCEL"), "{user}");
    }
}

#[tokio::test]
async fn schedule_reply_is_read_for_scheduling_objects() {
    let fx = users(|fs| fs).await;
    let plain = busy_event("plain", "20090602T110000Z", "20090602T120000Z", "");
    let path = "/calendars/cyrus/calendar/p.ics";
    assert_eq!(fx.put(path, ICS, &plain).await.status.as_u16(), 201);
    let bogus = [("schedule-reply", "maybe")];
    let answer = fx.send("DELETE", path, &bogus, b"").await;
    assert_eq!(answer.status.as_u16(), 204);
    assert_eq!(fx.put(LUNCH, ICS, B1_CREATE).await.status.as_u16(), 201);
    let answer = fx.send("DELETE", LUNCH, &bogus, b"").await;
    assert_eq!(answer.status.as_u16(), 400);
    assert_eq!(objects(&fx, "wilfredo").await.len(), 1);
}

#[tokio::test]
async fn collections_stay_out_of_homes() {
    let fx = users(|fs| fs).await;
    fx.mkcol("/shared/").await;
    let answer = fx.send("MKCALENDAR", "/shared/cal/", &[], b"").await;
    assert_eq!(answer.status.as_u16(), 201);
    // A forged schedule tag, and the UID of Cyrus's event.
    let forged = B1_CREATE.replace(
        "VERSION:2.0\r\n",
        "VERSION:2.0\r\nX-WHITETEXT-SCHEDULE-TAG:forged\r\n",
    );
    let answer = fx.put("/shared/cal/l.ics", ICS, &forged).await;
    assert_eq!(answer.status.as_u16(), 201);
    assert_eq!(fx.put(LUNCH, ICS, B1_CREATE).await.status.as_u16(), 201);
    let refused = [
        ("COPY", "/shared/cal/", "/calendars/cyrus/copied/"),
        ("MOVE", "/shared/cal/", "/calendars/cyrus/copied/"),
        // Out of a home, or a home itself, or over one.
        ("MOVE", "/calendars/cyrus/calendar/", "/shared/moved/"),
        ("MOVE", "/calendars/cyrus/", "/shared/cyrus/"),
        ("MOVE", "/calendars/", "/elsewhere/"),
        ("COPY", "/shared/l.ics", "/calendars/cyrus/calendar/"),
        ("MOVE", "/calendars/cyrus/inbox/", "/calendars/cyrus/in/"),
    ];
    let answer = fx
        .send(
            "COPY",
            "/shared/cal/l.ics",
            &[("destination", &fx.url("/shared/l.ics"))],
            b"",
        )
        .await;
    assert_eq!(answer.status.as_u16(), 201);
    for (method, from, to) in refused {
        let answer = fx
            .send(method, from, &[("destination", &fx.url(to))], b"")
            .await;
        assert_eq!(answer.status.as_u16(), 403, "{method} {from} {to}");
    }
    let answer = fx
        .send("GET", "/calendars/cyrus/copied/l.ics", &[], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 404);
    assert_eq!(objects(&fx, "cyrus").await.len(), 1);
    assert_eq!(objects(&fx, "wilfredo").await.len(), 1);
    // A copy out of a home changes nothing there.
    let answer = fx
        .send(
            "COPY",
            "/calendars/cyrus/calendar/",
            &[("destination", &fx.url("/shared/backup/"))],
            b"",
        )
        .await;
    assert_eq!(answer.status.as_u16(), 201);
    assert_eq!(objects(&fx, "wilfredo").await.len(), 1);
}

#[tokio::test]
async fn locks_make_nothing_in_mailboxes() {
    let fx = users(|fs| fs).await;
    for path in [
        "/calendars/wilfredo/inbox/x.ics",
        "/calendars/wilfredo/outbox/x.ics",
    ] {
        let answer = fx.send("LOCK", path, &[], LOCKINFO).await;
        assert_eq!(answer.status.as_u16(), 403, "{path}");
    }
    assert!(listing(&fx, "/calendars/wilfredo/inbox/").await.is_empty());
    assert!(listing(&fx, "/calendars/wilfredo/outbox/").await.is_empty());
    // Nor at the place of an unmapped Inbox.
    let answer = fx
        .send("DELETE", "/calendars/bernard/inbox/", &[], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 204);
    let answer = fx
        .send("LOCK", "/calendars/bernard/inbox", &[], LOCKINFO)
        .await;
    assert_eq!(answer.status.as_u16(), 403);
    let answer = fx.send("GET", "/calendars/bernard/inbox", &[], b"").await;
    assert_eq!(answer.status.as_u16(), 404);
    // Elsewhere in a home, a lock makes an empty file.
    let answer = fx
        .send("LOCK", "/calendars/bernard/notes.txt", &[], LOCKINFO)
        .await;
    assert_eq!(answer.status.as_u16(), 201);
}

#[tokio::test]
async fn new_copies_go_to_a_remaining_calendar() {
    let fx = users(|fs| fs).await;
    let answer = fx
        .send("MKCALENDAR", "/calendars/wilfredo/work/", &[], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 201);
    // The calendar first by name, where copies went, may go.
    let answer = fx
        .send("DELETE", "/calendars/wilfredo/calendar/", &[], b"")
        .await;
    assert_eq!(answer.status.as_u16(), 204);
    assert_eq!(fx.put(LUNCH, ICS, B1_CREATE).await.status.as_u16(), 201);
    let copies = contents(&fx, "/calendars/wilfredo/work/").await;
    assert_eq!(copies.len(), 1, "{copies:?}");
}

#[tokio::test]
async fn addresses_of_one_user_take_one_place() {
    let fx = dav_server::start(|fs| {
        fs.with_caldav()
            .with_principal("/principals/cyrus/")
            .with_calendar_home("/calendars/cyrus/")
            .with_scheduling(&["mailto:cyrus@example.com"])
            .with_calendar_user(
                "/calendars/wilfredo/",
                &["mailto:wilfredo@example.com", "mailto:w@example.com"],
            )
            .with_max_inbox_messages(1)
    })
    .await;
    fx.mkcol("/principals/").await;
    fx.mkcol("/principals/cyrus/").await;
    fx.mkcol("/calendars/").await;
    for name in ["cyrus", "wilfredo"] {
        fx.mkcol(&format!("/calendars/{name}/")).await;
        fx.mkcol(&format!("/calendars/{name}/inbox/")).await;
        fx.mkcol(&format!("/calendars/{name}/outbox/")).await;
        let path = format!("/calendars/{name}/calendar/");
        assert_eq!(
            fx.send("MKCALENDAR", &path, &[], b"").await.status.as_u16(),
            201
        );
    }
    let data = invitation(
        "two-addresses",
        "ATTENDEE:mailto:wilfredo@example.com\r\nATTENDEE:mailto:w@example.com\r\n",
    );
    let path = "/calendars/cyrus/calendar/t.ics";
    let answer = fx.put(path, ICS, &data).await;
    assert_eq!(answer.status.as_u16(), 201, "{}", answer.text());
    let stored = unfold(&fx.send("GET", path, &[], b"").await.text());
    assert!(!stored.contains("SCHEDULE-STATUS=5.3"), "{stored}");
    assert_eq!(inbox(&fx, "wilfredo").await.len(), 1);
    assert_eq!(objects(&fx, "wilfredo").await.len(), 1);
}

/// The server of [`USERS`] and of Zed, a calendar user whose home is
/// outside `/calendars/`, which sees what the removal of the others'
/// homes sends.
async fn users_and_zed() -> dav_server::Fixture {
    let fx = dav_server::start(|fs| {
        configured(fs).with_calendar_user("/other/zed/", &["mailto:zed@example.com"])
    })
    .await;
    for path in [
        "/principals/",
        "/principals/cyrus/",
        "/calendars/",
        "/other/",
    ] {
        fx.mkcol(path).await;
    }
    let homes = USERS.iter().map(|(name, _)| format!("/calendars/{name}/"));
    for home in homes.chain([String::from("/other/zed/")]) {
        fx.mkcol(&home).await;
        fx.mkcol(&format!("{home}inbox/")).await;
        fx.mkcol(&format!("{home}outbox/")).await;
        let path = format!("{home}calendar/");
        let answer = fx.send("MKCALENDAR", &path, &[], b"").await;
        assert_eq!(answer.status.as_u16(), 201);
    }
    fx
}

#[tokio::test]
async fn homes_removed_together_use_the_plan() {
    let fx = users_and_zed().await;
    // Bernard organizes `b`, which Cyrus and Zed attend; Cyrus
    // organizes `a`, which Bernard and Zed attend. Cyrus's home is
    // removed first.
    let b = calendar(
        "BEGIN:VEVENT\r\nUID:b\r\nSEQUENCE:0\r\nDTSTAMP:20090602T185254Z\r\n\
         DTSTART:20090605T160000Z\r\nDTEND:20090605T170000Z\r\nSUMMARY:B\r\n\
         ORGANIZER:mailto:bernard@example.net\r\n\
         ATTENDEE;PARTSTAT=ACCEPTED:mailto:bernard@example.net\r\n\
         ATTENDEE:mailto:cyrus@example.com\r\nATTENDEE:mailto:zed@example.com\r\n\
         END:VEVENT\r\n",
    );
    let path = "/calendars/bernard/calendar/b.ics";
    assert_eq!(fx.put(path, ICS, &b).await.status.as_u16(), 201);
    let zed = "ATTENDEE:mailto:bernard@example.net\r\nATTENDEE:mailto:zed@example.com\r\n";
    let path = "/calendars/cyrus/calendar/a.ics";
    assert_eq!(
        fx.put(path, ICS, &invitation("a", zed))
            .await
            .status
            .as_u16(),
        201
    );
    let before = contents(&fx, "/other/zed/inbox/").await.len();
    let answer = fx.send("DELETE", "/calendars/", &[], b"").await;
    assert_eq!(answer.status.as_u16(), 204);
    let messages: Vec<String> = contents(&fx, "/other/zed/inbox/")
        .await
        .into_iter()
        .skip(before)
        .map(|(_, m)| m)
        .collect();
    // Cyrus declines `b` (forwarded to Zed) and cancels `a`; Bernard's
    // copy of `a` is gone, and his `b`, as the reply left it, is
    // cancelled.
    assert_eq!(messages.len(), 3, "{messages:?}");
    let cancel_b = messages
        .iter()
        .find(|m| m.contains("METHOD:CANCEL") && m.contains("UID:b"))
        .unwrap();
    assert!(
        cancel_b.contains("PARTSTAT=DECLINED:mailto:cyrus@example.com"),
        "{cancel_b}"
    );
    assert!(contents(&fx, "/other/zed/calendar/").await.is_empty());
}

#[tokio::test]
async fn copies_removed_by_the_plan_do_not_reply() {
    let fx = users(|fs| fs.with_max_inbox_messages(1_000_000)).await;
    // 3 deliveries for the `CANCEL` of each event; with a `REPLY` of
    // each attendee copy too, 7, past the 10 000 of a request.
    let count = 1600;
    let root = fx.dir.0.clone();
    for i in 0..count {
        let data = invitation(&format!("e{i}"), TWO);
        for user in ["cyrus", "wilfredo", "bernard"] {
            let file = root.join(format!("calendars/{user}/calendar/{i}.ics"));
            std::fs::write(file, &data).unwrap();
        }
    }
    let answer = fx.send("DELETE", "/calendars/", &[], b"").await;
    assert_eq!(answer.status.as_u16(), 204);
    assert!(!root.join("calendars").exists());
}

#[tokio::test]
async fn copies_are_looked_up_by_the_uids_of_the_request() {
    // Each calendar's index fits alone, not both together.
    let fx = users(|fs| fs.with_max_uid_index(6000)).await;
    let root = fx.dir.0.clone();
    for user in ["wilfredo", "bernard"] {
        for i in 0..60 {
            let uid = format!("{user}-{i}");
            let event = busy_event(&uid, "20090602T110000Z", "20090602T120000Z", "");
            let file = root.join(format!("calendars/{user}/calendar/{i}.ics"));
            std::fs::write(file, event).unwrap();
        }
    }
    let answer = fx.put(LUNCH, ICS, &invitation("inv", TWO)).await;
    assert_eq!(answer.status.as_u16(), 201, "{}", answer.text());
    for user in ["wilfredo", "bernard"] {
        assert_eq!(objects(&fx, user).await.len(), 61, "{user}");
    }
}
