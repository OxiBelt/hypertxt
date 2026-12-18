//! The scheduling client of the peer (RFC 6638), for the groupware
//! server of [`crate::groupware`], which has two calendar users.
//!
//! `schedule-client <protocol> <base>` runs these steps and prints the
//! name of each that passed, one per line, stopping at the first that
//! fails: `principal` finds the principal and `schedule-urls` its Inbox
//! and Outbox; `mkcalendar` makes a calendar in each user's home;
//! `invite` stores an event of the principal (the organizer) with the
//! other user as an attendee, which answers with a `Schedule-Tag`, and
//! the organizer's copy tells that the invitation was delivered
//! (`SCHEDULE-STATUS=1.2`); `inbox` finds the `REQUEST` in the
//! attendee's Inbox and `attendee-copy` the attendee's copy in its
//! calendar, with a schedule tag; `reply` accepts it with
//! `If-Schedule-Tag-Match`, which `reply-stale` sends again with the old
//! tag (412); `organizer-updated` finds the `REPLY` in the organizer's
//! Inbox and the attendee's `PARTSTAT` in the organizer's copy, whose
//! schedule tag the reply left alone (RFC 6638 §3.2.10); `free-busy`
//! posts a busy time request for the attendee to the Outbox and gets
//! the accepted event back as busy; `cancel` removes the organizer's
//! event, which leaves a `CANCEL` in the attendee's Inbox.

use whitetext::caldav::{MkCalendar, ObjectCondition};
use whitetext::webdav::{Depth, Resource};

use crate::caldav::{busy_starts, parse_calendar};
use crate::groupware::{ALICE, ALICE_HOME, BOB, BOB_HOME, Peer, Session, TIMEOUT};
use crate::webdav::{Failure, fail};

/// The name of the calendar the steps make in each home.
const CALENDAR: &str = "scheduling";

/// The `UID` of the event.
const UID: &str = "e2e-meeting@whitetext.example";

/// The start of the event, in UTC.
const START: &str = "20260210T100000Z";

/// The organizer's event, inviting the attendee.
fn invitation() -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//whitetext-e2e//EN\r\n\
         BEGIN:VEVENT\r\nUID:{UID}\r\nDTSTAMP:20260101T000000Z\r\n\
         DTSTART:{START}\r\nDTEND:20260210T110000Z\r\nSUMMARY:Meeting\r\n\
         ORGANIZER:{ALICE}\r\nATTENDEE;PARTSTAT=ACCEPTED:{ALICE}\r\n\
         ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:{BOB}\r\n\
         END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

/// A busy time request for the attendee on the day of the event.
fn busy_request() -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//whitetext-e2e//EN\r\n\
         METHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:e2e-busy@whitetext.example\r\n\
         DTSTAMP:20260101T000000Z\r\nDTSTART:20260210T000000Z\r\n\
         DTEND:20260211T000000Z\r\nORGANIZER:{ALICE}\r\nATTENDEE:{BOB}\r\n\
         END:VFREEBUSY\r\nEND:VCALENDAR\r\n"
    )
}

/// Runs the steps against `base`; the names of the steps that passed
/// are in `passed`.
pub(crate) async fn client(
    http2: bool,
    base: &str,
    passed: &mut Vec<&'static str>,
) -> Result<(), Failure> {
    let mut session = Session::new(http2, base, Peer::Whitetext)?;
    let result = match tokio::time::timeout(TIMEOUT, run(&mut session)).await {
        Ok(result) => result,
        Err(_) => Err(fail("all", format!("not done within {TIMEOUT:?}"))),
    };
    passed.append(&mut session.passed);
    result
}

async fn run(s: &mut Session) -> Result<(), Failure> {
    let principal = s
        .dav
        .current_user_principal(&s.url("/"))
        .await
        .map_err(|error| fail("principal", error))?
        .ok_or_else(|| fail("principal", "no DAV:current-user-principal"))?;
    let principal = s.url(&principal);
    s.pass("principal");
    let outbox = s
        .dav
        .schedule_outbox_url(&principal)
        .await
        .map_err(|error| fail("schedule-urls", error))?
        .ok_or_else(|| fail("schedule-urls", "no CALDAV:schedule-outbox-URL"))?;
    let inbox = s
        .dav
        .schedule_inbox_url(&principal)
        .await
        .map_err(|error| fail("schedule-urls", error))?
        .ok_or_else(|| fail("schedule-urls", "no CALDAV:schedule-inbox-URL"))?;
    let (outbox, inbox) = (s.url(&outbox), s.url(&inbox));
    if s.path(&inbox) != format!("{ALICE_HOME}inbox/") {
        return Err(fail("schedule-urls", format!("Inbox {inbox}")));
    }
    s.pass("schedule-urls");

    let alice = s.url(&format!("{ALICE_HOME}{CALENDAR}/"));
    let bob = s.url(&format!("{BOB_HOME}{CALENDAR}/"));
    for calendar in [&alice, &bob] {
        s.dav
            .mkcalendar(calendar, &MkCalendar::default(), None)
            .await
            .map_err(|error| fail("mkcalendar", error))?;
    }
    s.pass("mkcalendar");

    let event = format!("{alice}meeting.ics");
    let stored = s
        .dav
        .put_calendar_object(
            &event,
            &parse_calendar("invite", &invitation())?,
            &ObjectCondition::Absent,
        )
        .await
        .map_err(|error| fail("invite", error))?;
    let organizer_tag = stored
        .schedule_tag
        .ok_or_else(|| fail("invite", "no Schedule-Tag"))?;
    let copy = s
        .dav
        .get_calendar_object(&event)
        .await
        .map_err(|error| fail("invite", error))?;
    let status = attendee(&copy.calendar, BOB, "SCHEDULE-STATUS");
    if !status
        .as_deref()
        .is_some_and(|status| status.starts_with("1.2"))
    {
        return Err(fail(
            "invite",
            format!("SCHEDULE-STATUS {status:?}, expected 1.2"),
        ));
    }
    s.pass("invite");

    let messages = inbox_messages(s, "inbox", &s.url(&format!("{BOB_HOME}inbox/"))).await?;
    if messages.len() != 1 || !messages[0].contains("METHOD:REQUEST") {
        return Err(fail("inbox", format!("{messages:?}, expected one REQUEST")));
    }
    s.pass("inbox");

    let objects = members(s, "attendee-copy", &bob).await?;
    let [copy_url] = objects.as_slice() else {
        return Err(fail("attendee-copy", format!("{objects:?}, expected one")));
    };
    let copy = s
        .dav
        .get_calendar_object(copy_url)
        .await
        .map_err(|error| fail("attendee-copy", error))?;
    let partstat = attendee(&copy.calendar, BOB, "PARTSTAT");
    let tag = copy
        .schedule_tag
        .ok_or_else(|| fail("attendee-copy", "no Schedule-Tag"))?;
    if partstat.as_deref() != Some("NEEDS-ACTION") {
        return Err(fail("attendee-copy", format!("PARTSTAT {partstat:?}")));
    }
    s.pass("attendee-copy");

    let text = copy
        .calendar
        .to_text()
        .map_err(|_| fail("reply", "cannot write the copy"))?;
    let accepted = text.replace(
        &format!("PARTSTAT=NEEDS-ACTION;RSVP=TRUE:{BOB}"),
        &format!("PARTSTAT=ACCEPTED:{BOB}"),
    );
    if accepted == text {
        return Err(fail("reply", format!("no invitation of {BOB} in {text:?}")));
    }
    let accepted = parse_calendar("reply", &accepted)?;
    s.dav
        .put_calendar_object(
            copy_url,
            &accepted,
            &ObjectCondition::ScheduleTag(tag.clone()),
        )
        .await
        .map_err(|error| fail("reply", error))?;
    s.pass("reply");
    let stale = s
        .dav
        .put_calendar_object(copy_url, &accepted, &ObjectCondition::ScheduleTag(tag))
        .await;
    crate::groupware::expect_status("reply-stale", stale, 412)?;
    s.pass("reply-stale");

    let messages = inbox_messages(s, "organizer-updated", &inbox).await?;
    if messages.len() != 1 || !messages[0].contains("METHOD:REPLY") {
        return Err(fail(
            "organizer-updated",
            format!("{messages:?}, expected a REPLY"),
        ));
    }
    let copy = s
        .dav
        .get_calendar_object(&event)
        .await
        .map_err(|error| fail("organizer-updated", error))?;
    let partstat = attendee(&copy.calendar, BOB, "PARTSTAT");
    if partstat.as_deref() != Some("ACCEPTED") {
        return Err(fail("organizer-updated", format!("PARTSTAT {partstat:?}")));
    }
    if copy.schedule_tag.as_ref() != Some(&organizer_tag) {
        return Err(fail(
            "organizer-updated",
            format!(
                "Schedule-Tag {:?}, expected {organizer_tag:?}",
                copy.schedule_tag
            ),
        ));
    }
    s.pass("organizer-updated");

    let answer = s
        .dav
        .request_free_busy(&outbox, &parse_calendar("free-busy", &busy_request())?)
        .await
        .map_err(|error| fail("free-busy", error))?;
    let [response] = answer.responses.as_slice() else {
        return Err(fail(
            "free-busy",
            format!("{answer:?}, expected one response"),
        ));
    };
    let busy = response
        .calendar_data
        .as_ref()
        .map(|data| parse_calendar("free-busy", &data.text))
        .transpose()?
        .map(|calendar| busy_starts(&calendar))
        .unwrap_or_default();
    if !response.request_status.starts_with("2.0")
        || !response.recipient.eq_ignore_ascii_case(BOB)
        || busy != [START]
    {
        return Err(fail(
            "free-busy",
            format!("{response:?}, expected {START} busy"),
        ));
    }
    s.pass("free-busy");

    let tag = copy
        .schedule_tag
        .ok_or_else(|| fail("cancel", "no Schedule-Tag"))?;
    s.dav
        .delete_calendar_object(&event, &ObjectCondition::ScheduleTag(tag))
        .await
        .map_err(|error| fail("cancel", error))?;
    let messages = inbox_messages(s, "cancel", &s.url(&format!("{BOB_HOME}inbox/"))).await?;
    if !messages
        .iter()
        .any(|message| message.contains("METHOD:CANCEL"))
    {
        return Err(fail("cancel", format!("{messages:?}, expected a CANCEL")));
    }
    s.pass("cancel");
    Ok(())
}

/// The parameter `parameter` of the `ATTENDEE` `address` of the first
/// event of `calendar`.
fn attendee(
    calendar: &whitetext::icalendar::Component,
    address: &str,
    parameter: &str,
) -> Option<String> {
    calendar
        .components_named("VEVENT")
        .next()?
        .properties_named("ATTENDEE")
        .find(|attendee| attendee.value.eq_ignore_ascii_case(address))?
        .parameter_value(parameter)
        .map(str::to_owned)
}

/// The URLs of the members of the collection `url` that are not
/// collections.
async fn members(s: &Session, step: &'static str, url: &str) -> Result<Vec<String>, Failure> {
    let resources = s
        .dav
        .resources(url, Depth::One)
        .await
        .map_err(|error| fail(step, error))?;
    Ok(resources
        .iter()
        .filter(|resource: &&Resource| !resource.is_collection)
        .map(|resource| s.url(&resource.href))
        .collect())
}

/// The texts of the messages in the Inbox `url`.
async fn inbox_messages(
    s: &Session,
    step: &'static str,
    url: &str,
) -> Result<Vec<String>, Failure> {
    let mut messages = Vec::new();
    for member in members(s, step, url).await? {
        let answer = s.expect(step, "GET", &member, &[], None, &[200]).await?;
        messages.push(answer.text());
    }
    Ok(messages)
}
