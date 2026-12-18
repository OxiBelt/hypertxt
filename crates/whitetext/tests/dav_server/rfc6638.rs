//! The calendar data of RFC 6638 Appendix B (as in the
//! `caldav_scheduling` tests of `whitetext-core`), and a server of its
//! calendar users: Cyrus, the principal, Wilfredo and Bernard; Mike is
//! no user of the server.

use crate::dav_server::{FileSystem, Fixture, start};

/// The media type of the calendar data sent.
pub(crate) const ICS: &str = "text/calendar; charset=utf-8";

/// The calendar users of the server: name, address.
pub(crate) const USERS: [(&str, &str); 3] = [
    ("cyrus", "mailto:cyrus@example.com"),
    ("wilfredo", "mailto:wilfredo@example.com"),
    ("bernard", "mailto:bernard@example.net"),
];

/// B.1: the event that Cyrus creates, inviting Wilfredo, Bernard and
/// Mike.
pub(crate) const B1_CREATE: &str = "BEGIN:VCALENDAR\r\n\
VERSION:2.0\r\n\
PRODID:-//Example Corp.//CalDAV Client//EN\r\n\
BEGIN:VEVENT\r\n\
UID:9263504FD3AD\r\n\
SEQUENCE:0\r\n\
DTSTAMP:20090602T185254Z\r\n\
DTSTART:20090602T160000Z\r\n\
DTEND:20090602T170000Z\r\n\
TRANSP:OPAQUE\r\n\
SUMMARY:Lunch\r\n\
ORGANIZER;CN=\"Cyrus Daboo\":mailto:cyrus@example.com\r\n\
ATTENDEE;CN=\"Cyrus Daboo\";CUTYPE=INDIVIDUAL;PARTSTAT=ACCEPTED:\r\n \
mailto:cyrus@example.com\r\n\
ATTENDEE;CN=\"Wilfredo Sanchez Vega\";CUTYPE=INDIVIDUAL;PARTSTAT\r\n \
=NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:wilfredo@\r\n \
example.com\r\n\
ATTENDEE;CN=\"Bernard Desruisseaux\";CUTYPE=INDIVIDUAL;PARTSTAT=\r\n \
NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:bernard@ex\r\n \
ample.net\r\n\
ATTENDEE;CN=\"Mike Douglass\";CUTYPE=INDIVIDUAL;PARTSTAT=NEEDS-A\r\n \
CTION;RSVP=TRUE:mailto:mike@example.org\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

/// B.5: the busy time request that Cyrus posts.
pub(crate) const B5_REQUEST: &str = "BEGIN:VCALENDAR\r\n\
VERSION:2.0\r\n\
PRODID:-//Example Corp.//CalDAV Client//EN\r\n\
METHOD:REQUEST\r\n\
BEGIN:VFREEBUSY\r\n\
UID:4FD3AD926350\r\n\
DTSTAMP:20090602T190420Z\r\n\
DTSTART:20090602T000000Z\r\n\
DTEND:20090604T000000Z\r\n\
ORGANIZER;CN=\"Cyrus Daboo\":mailto:cyrus@example.com\r\n\
ATTENDEE;CN=\"Wilfredo Sanchez Vega\":mailto:wilfredo@example.com\r\n\
ATTENDEE;CN=\"Bernard Desruisseaux\":mailto:bernard@example.net\r\n\
ATTENDEE;CN=\"Mike Douglass\":mailto:mike@example.org\r\n\
END:VFREEBUSY\r\n\
END:VCALENDAR\r\n";

/// A `VCALENDAR` around `components`.
pub(crate) fn calendar(components: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example Corp.//CalDAV Client//EN\r\n\
         {components}END:VCALENDAR\r\n"
    )
}

/// A calendar object with one event from `start` to `end` (UTC), and
/// `extra` lines.
pub(crate) fn busy_event(uid: &str, start: &str, end: &str, extra: &str) -> String {
    calendar(&format!(
        "BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20090601T000000Z\r\n\
         DTSTART:{start}\r\nDTEND:{end}\r\n{extra}END:VEVENT\r\n"
    ))
}

/// An event of Cyrus with the attendee lines `attendees`.
pub(crate) fn invitation(uid: &str, attendees: &str) -> String {
    calendar(&format!(
        "BEGIN:VEVENT\r\nUID:{uid}\r\nSEQUENCE:0\r\nDTSTAMP:20090602T185254Z\r\n\
         DTSTART:20090605T160000Z\r\nDTEND:20090605T170000Z\r\nSUMMARY:Meeting\r\n\
         ORGANIZER:mailto:cyrus@example.com\r\n\
         ATTENDEE;PARTSTAT=ACCEPTED:mailto:cyrus@example.com\r\n{attendees}\
         END:VEVENT\r\n"
    ))
}

/// `text` without its line folding.
pub(crate) fn unfold(text: &str) -> String {
    text.replace("\r\n ", "").replace("\n ", "")
}

/// The server of [`USERS`], configured further by `configure`, with a
/// home, an Inbox, an Outbox and a calendar `calendar/` for each, and
/// Cyrus's principal.
pub(crate) async fn users(configure: impl FnOnce(FileSystem) -> FileSystem) -> Fixture {
    let fx = start(|fs| configure(configured(fs))).await;
    fx.mkcol("/principals/").await;
    fx.mkcol("/principals/cyrus/").await;
    fx.mkcol("/calendars/").await;
    for (name, _) in USERS {
        fx.mkcol(&format!("/calendars/{name}/")).await;
        fx.mkcol(&format!("/calendars/{name}/inbox/")).await;
        fx.mkcol(&format!("/calendars/{name}/outbox/")).await;
        let answer = fx
            .send(
                "MKCALENDAR",
                &format!("/calendars/{name}/calendar/"),
                &[],
                b"",
            )
            .await;
        assert_eq!(answer.status.as_u16(), 201);
    }
    fx
}

/// `fs` serving [`USERS`].
pub(crate) fn configured(fs: FileSystem) -> FileSystem {
    let mut fs = fs
        .with_caldav()
        .with_principal("/principals/cyrus/")
        .with_calendar_home("/calendars/cyrus/")
        .with_scheduling(&[USERS[0].1]);
    for (name, address) in &USERS[1..] {
        fs = fs.with_calendar_user(&format!("/calendars/{name}/"), &[address]);
    }
    fs
}

/// The names of the members of the collection `path`.
pub(crate) async fn listing(fx: &Fixture, path: &str) -> Vec<String> {
    let answer = fx.send("GET", path, &[], b"").await;
    assert_eq!(answer.status.as_u16(), 200, "{path}");
    answer.text().lines().map(str::to_owned).collect()
}

/// The content of each member of the collection `path`, by name.
pub(crate) async fn contents(fx: &Fixture, path: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for name in listing(fx, path).await {
        let answer = fx.send("GET", &format!("{path}{name}"), &[], b"").await;
        found.push((name, unfold(&answer.text())));
    }
    found
}

/// The messages in the Inbox of `user`.
pub(crate) async fn inbox(fx: &Fixture, user: &str) -> Vec<String> {
    let path = format!("/calendars/{user}/inbox/");
    contents(fx, &path)
        .await
        .into_iter()
        .map(|(_, t)| t)
        .collect()
}

/// The objects of the calendar of `user`.
pub(crate) async fn objects(fx: &Fixture, user: &str) -> Vec<(String, String)> {
    contents(fx, &format!("/calendars/{user}/calendar/")).await
}
