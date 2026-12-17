//! The bounds of implicit scheduling on hostile or stale data: work
//! charged before it is done, instances checked against the recurrence
//! set, and messages ordered by `SEQUENCE`.

use alloc::string::String;
use alloc::vec::Vec;

use super::super::condition::*;
use super::super::*;
use super::{parse, utc};
use crate::caldav::EvalBudget;
use crate::caldav::condition::VALID_CALENDAR_OBJECT_RESOURCE;
use crate::icalendar::Component;
use crate::webdav::xml::Name;

const ORGANIZER: &str = "mailto:org@x.com";

fn fresh() -> EvalBudget {
    EvalBudget::DEFAULT
}

fn delivered(_: &str, _: ItipMethod) -> Delivery {
    Delivery::Delivered
}

/// An hourly event from 2030-01-01T00:00Z organized by `ORGANIZER` with
/// the attendees `mailto:u{i}@x.com` for `i` below `attendees`, and
/// `extra` lines.
fn hourly(attendees: usize, extra: &str) -> String {
    let mut text = String::from(
        "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20250101T000000Z\r\n\
         DTSTART:20300101T000000Z\r\nDURATION:PT30M\r\nRRULE:FREQ=HOURLY\r\n",
    );
    text.push_str(extra);
    text.push_str("ORGANIZER:mailto:org@x.com\r\n");
    for i in 0..attendees {
        text.push_str(&alloc::format!("ATTENDEE:mailto:u{i}@x.com\r\n"));
    }
    text.push_str("END:VEVENT\r\n");
    text
}

fn object(components: &str) -> Component {
    parse(&alloc::format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\n{components}END:VCALENDAR\r\n"
    ))
}

/// `EXDATE` with `n` hourly values from `first` hours after the start.
fn exdates(first: usize, n: usize) -> String {
    let mut text = String::from("EXDATE:");
    for i in first..first + n {
        if i > first {
            text.push(',');
        }
        let (day, hour) = (1 + i / 24, i % 24);
        text.push_str(&alloc::format!("203001{day:02}T{hour:02}0000Z"));
    }
    text.push_str("\r\n");
    text
}

fn scheduler(owner: &Addresses) -> Scheduler<'_> {
    Scheduler::new(owner, utc("20250102T000000Z"), "p")
}

fn put(
    owner: &str,
    old: &Component,
    new: &Component,
    budget: &mut EvalBudget,
) -> Result<Outcome, SchedulingError> {
    let owner = Addresses::new([owner]);
    scheduler(&owner).put(Some(old), new, &mut delivered, budget)
}

fn deliver(owner: &str, copy: &Component, message: &Component) -> Outcome {
    let owner = Addresses::new([owner]);
    let mut budget = EvalBudget::DEFAULT;
    scheduler(&owner)
        .deliver(Some(copy), message, &mut delivered, &mut budget)
        .unwrap()
}

fn written(outcome: &Outcome) -> &Component {
    match &outcome.store {
        Store::Write(component) => component,
        other => panic!("{other:?}"),
    }
}

fn refused(result: Result<Outcome, SchedulingError>) -> Name {
    result.unwrap_err().condition().cloned().unwrap()
}

/// A `REPLY` of `mailto:u1@x.com` at `partstat` for the instances
/// `ids`, with `SEQUENCE` `seq`.
fn reply(ids: &[&str], partstat: &str, seq: u32) -> Component {
    let mut text = String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:REPLY\r\n");
    for id in ids {
        text.push_str(&alloc::format!(
            "BEGIN:VEVENT\r\nUID:u1\r\nSEQUENCE:{seq}\r\nDTSTAMP:20250101T000000Z\r\n\
             RECURRENCE-ID:{id}\r\nORGANIZER:mailto:org@x.com\r\n\
             ATTENDEE;PARTSTAT={partstat}:mailto:u1@x.com\r\nEND:VEVENT\r\n"
        ));
    }
    text.push_str("END:VCALENDAR\r\n");
    parse(&text)
}

#[test]
fn cancels_of_instances_are_charged_and_bounded() {
    // 200 attendees lose 20 instances: one CANCEL with 20 components.
    let old = object(&hourly(200, ""));
    let new = object(&hourly(200, &exdates(0, 20)));
    let mut budget = EvalBudget::DEFAULT;
    let outcome = put(ORGANIZER, &old, &new, &mut budget).unwrap();
    assert_eq!(outcome.messages.len(), 1);
    let message = &outcome.messages[0];
    assert_eq!(message.method, ItipMethod::Cancel);
    assert_eq!(message.calendar.components.len(), 20);
    // Each holds the 200 recipients: charged before it is made, so an
    // output budget below the message fails.
    let mut small = EvalBudget::DEFAULT.with_output(64 << 10);
    assert_eq!(
        put(ORGANIZER, &old, &new, &mut small),
        Err(SchedulingError::Exhausted)
    );
    // Past the limit of instances per change, a REQUEST of the master.
    let many = object(&hourly(1000, &exdates(0, 2000)));
    let old = object(&hourly(1000, ""));
    let mut budget = EvalBudget::DEFAULT;
    let outcome = put(ORGANIZER, &old, &many, &mut budget).unwrap();
    assert_eq!(outcome.messages.len(), 1);
    assert_eq!(outcome.messages[0].method, ItipMethod::Request);
    assert_eq!(outcome.messages[0].recipients.len(), 1000);
    let limits = Limits::DEFAULT.with_max_instances_per_change(10);
    let owner = Addresses::new([ORGANIZER]);
    let outcome = scheduler(&owner)
        .with_limits(limits)
        .put(
            Some(&object(&hourly(3, ""))),
            &object(&hourly(3, &exdates(0, 11))),
            &mut delivered,
            &mut fresh(),
        )
        .unwrap();
    assert_eq!(outcome.messages[0].method, ItipMethod::Request);
}

#[test]
fn exdates_are_charged_once_for_all_attendees() {
    // 1000 attendees, 2000 EXDATE values, a new SUMMARY: one REQUEST,
    // the master's values read once rather than once per attendee.
    let ex = exdates(0, 2000);
    let old = object(&hourly(1000, &alloc::format!("{ex}SUMMARY:a\r\n")));
    let new = object(&hourly(1000, &alloc::format!("{ex}SUMMARY:b\r\n")));
    let mut budget = EvalBudget::DEFAULT;
    let outcome = put(ORGANIZER, &old, &new, &mut budget).unwrap();
    assert_eq!(outcome.messages.len(), 1);
    assert_eq!(outcome.messages[0].method, ItipMethod::Request);
    let spent = EvalBudget::DEFAULT.remaining().max_steps - budget.remaining().max_steps;
    assert!(spent < 600_000, "{spent}");
    // Many more values exhaust the budget of one object.
    let ex = exdates(0, 30_000);
    let old = object(&hourly(10, &alloc::format!("{ex}SUMMARY:a\r\n")));
    let new = object(&hourly(10, &alloc::format!("{ex}SUMMARY:b\r\n")));
    assert_eq!(
        put(ORGANIZER, &old, &new, &mut fresh()),
        Err(SchedulingError::Exhausted)
    );
}

#[test]
fn per_attendee_exclusions() {
    // u1 is not in the override of the third instance, so their master
    // already excludes it; an EXDATE of it and of the fifth cancels only
    // the fifth for u1, both for u0.
    let master = |extra: &str| hourly(2, extra);
    let overridden = "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20250101T000000Z\r\n\
                      RECURRENCE-ID:20300101T020000Z\r\nDTSTART:20300101T020000Z\r\n\
                      DURATION:PT30M\r\nORGANIZER:mailto:org@x.com\r\n\
                      ATTENDEE:mailto:u0@x.com\r\nEND:VEVENT\r\n";
    let old = object(&alloc::format!("{}{overridden}", master("")));
    let new = object(&master("EXDATE:20300101T020000Z,20300101T040000Z\r\n"));
    let outcome = put(ORGANIZER, &old, &new, &mut fresh()).unwrap();
    let mut cancels: Vec<(Vec<String>, usize)> = outcome
        .messages
        .iter()
        .map(|m| {
            assert_eq!(m.method, ItipMethod::Cancel);
            (m.recipients.clone(), m.calendar.components.len())
        })
        .collect();
    cancels.sort();
    assert_eq!(
        cancels,
        [
            (alloc::vec![String::from("mailto:u0@x.com")], 2),
            (alloc::vec![String::from("mailto:u1@x.com")], 1),
        ]
    );
}

#[test]
fn replies_name_instances_of_the_master() {
    let copy = object(&hourly(3, "EXDATE:20300101T030000Z\r\n"));
    // Made up (not on the hour), excluded, or before the start: ignored.
    let made_up = reply(
        &["20300101T001700Z", "20300101T030000Z", "20291231T230000Z"],
        "ACCEPTED",
        0,
    );
    let outcome = deliver(ORGANIZER, &copy, &made_up);
    assert_eq!(outcome.store, Store::Keep);
    assert!(outcome.messages.is_empty());
    // An instance: an override, forwarded to the others.
    let outcome = deliver(
        ORGANIZER,
        &copy,
        &reply(&["20300101T050000Z"], "ACCEPTED", 0),
    );
    let stored = written(&outcome);
    assert_eq!(stored.components.len(), 2);
    assert_eq!(
        stored.components[1]
            .property("RECURRENCE-ID")
            .unwrap()
            .value,
        "20300101T050000Z"
    );
    assert_eq!(outcome.messages.len(), 1);
    // The overrides cost their bytes: a large master and many replies
    // exhaust the output budget rather than memory.
    let description = alloc::format!("DESCRIPTION:{}\r\n", "x".repeat(100_000));
    let copy = object(&hourly(3, &description));
    let ids: Vec<String> = (0..200)
        .map(|h| alloc::format!("203001{:02}T{:02}0000Z", 1 + h / 24, h % 24))
        .collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let owner = Addresses::new([ORGANIZER]);
    let mut budget = EvalBudget::DEFAULT.with_output(4 << 20);
    assert_eq!(
        scheduler(&owner).deliver(
            Some(&copy),
            &reply(&ids, "ACCEPTED", 0),
            &mut delivered,
            &mut budget
        ),
        Err(SchedulingError::Exhausted)
    );
}

#[test]
fn replies_follow_sequence_and_schedule_agent() {
    let copy = object(&hourly(3, "SEQUENCE:4\r\n"));
    // A reply to an earlier revision changes nothing.
    let outcome = deliver(
        ORGANIZER,
        &copy,
        &reply(&["20300101T050000Z"], "ACCEPTED", 3),
    );
    assert_eq!(outcome.store, Store::Keep);
    assert!(
        deliver(
            ORGANIZER,
            &copy,
            &reply(&["20300101T050000Z"], "ACCEPTED", 4)
        )
        .messages
        .len()
            == 1
    );
    // Nor does one from an attendee whose client schedules.
    let client = hourly(3, "").replace(
        "ATTENDEE:mailto:u1@x.com",
        "ATTENDEE;SCHEDULE-AGENT=CLIENT:mailto:u1@x.com",
    );
    let outcome = deliver(
        ORGANIZER,
        &object(&client),
        &reply(&["20300101T050000Z"], "ACCEPTED", 0),
    );
    assert_eq!(outcome.store, Store::Keep);
}

#[test]
fn attendees_override_and_decline_instances_only() {
    let u1 = "mailto:u1@x.com";
    let old = object(&hourly(3, ""));
    // A new override of an instance: a REPLY.
    let accepted = |id: &str| {
        alloc::format!(
            "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20250101T000000Z\r\nRECURRENCE-ID:{id}\r\n\
             DTSTART:{id}\r\nDURATION:PT30M\r\nORGANIZER:mailto:org@x.com\r\n\
             ATTENDEE;PARTSTAT=ACCEPTED:mailto:u1@x.com\r\nEND:VEVENT\r\n"
        )
    };
    let new = object(&alloc::format!(
        "{}{}",
        hourly(3, ""),
        accepted("20300101T050000Z")
    ));
    let outcome = put(u1, &old, &new, &mut fresh()).unwrap();
    assert_eq!(outcome.messages[0].method, ItipMethod::Reply);
    // One of no instance is refused.
    let new = object(&alloc::format!(
        "{}{}",
        hourly(3, ""),
        accepted("20300101T051700Z")
    ));
    assert_eq!(
        refused(put(u1, &old, &new, &mut fresh())),
        ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE
    );
    // EXDATE values: two instances declined, a made-up one ignored.
    let new = object(&hourly(
        3,
        "EXDATE:20300101T010000Z,20300101T020000Z,20300101T021700Z\r\n",
    ));
    let outcome = put(u1, &old, &new, &mut fresh()).unwrap();
    let declined = &outcome.messages[0].calendar.components;
    assert_eq!(declined.len(), 2);
    assert!(declined.iter().all(|c| {
        c.property("ATTENDEE").unwrap().parameter_value("PARTSTAT") == Some("DECLINED")
    }));
    // Past the limit of instances per change: refused.
    let new = object(&hourly(3, &exdates(0, 101)));
    assert_eq!(
        refused(put(u1, &old, &new, &mut fresh())),
        ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE
    );
    // 100 000 values exhaust the budget before anything is built.
    let new = object(&hourly(3, &exdates(0, 100_000)));
    assert_eq!(
        put(u1, &old, &new, &mut fresh()),
        Err(SchedulingError::Exhausted)
    );
    // Each REPLY component is charged before it is made.
    let new = object(&hourly(3, &exdates(0, 100)));
    let mut small = EvalBudget::DEFAULT.with_output(8 << 10);
    assert_eq!(
        put(u1, &old, &new, &mut small),
        Err(SchedulingError::Exhausted)
    );
}

#[test]
fn sequence_never_goes_back() {
    let event =
        |seq: u32, extra: &str| object(&hourly(1, &alloc::format!("SEQUENCE:{seq}\r\n{extra}")));
    let old = event(5, "SUMMARY:a\r\n");
    // A stale client copy with SEQUENCE 2 and a new SUMMARY: 5 is kept.
    let outcome = put(ORGANIZER, &old, &event(2, "SUMMARY:b\r\n"), &mut fresh()).unwrap();
    let sequence = |c: &Component| c.components[0].property("SEQUENCE").unwrap().value.clone();
    assert_eq!(sequence(written(&outcome)), "5");
    let request = &outcome.messages[0].calendar;
    assert_eq!(sequence(request), "5");
    // The attendee's copy at 5 takes it.
    let applied = deliver("mailto:u0@x.com", &old, request);
    assert!(applied.store != Store::Keep);
    // A significant change goes above.
    let moved = event(2, "SUMMARY:a\r\n")
        .to_text()
        .unwrap()
        .replace("DTSTART:20300101T000000Z", "DTSTART:20300101T001500Z");
    let outcome = put(ORGANIZER, &old, &parse(&moved), &mut fresh()).unwrap();
    assert_eq!(sequence(written(&outcome)), "6");
}

#[test]
fn incoming_messages_are_ordered() {
    let u0 = "mailto:u0@x.com";
    let copy = object(&hourly(1, "SEQUENCE:3\r\n"));
    let message = |method: &str, seq: u32, stamp: &str, id: &str| {
        let text = hourly(1, &alloc::format!("SEQUENCE:{seq}\r\n{id}")).replace(
            "DTSTAMP:20250101T000000Z",
            &alloc::format!("DTSTAMP:{stamp}"),
        );
        parse(&alloc::format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:{method}\r\n{text}END:VCALENDAR\r\n"
        ))
    };
    // A REQUEST of the same SEQUENCE stamped earlier is ignored, later is
    // not.
    let earlier = message("REQUEST", 3, "20241231T000000Z", "");
    assert_eq!(deliver(u0, &copy, &earlier).store, Store::Keep);
    let later = message("REQUEST", 3, "20250101T000001Z", "");
    assert!(matches!(deliver(u0, &copy, &later).store, Store::Write(_)));
    // A CANCEL of a lower SEQUENCE is ignored.
    let cancel = message("CANCEL", 2, "20250102T000000Z", "");
    assert_eq!(deliver(u0, &copy, &cancel).store, Store::Keep);
    let cancel = message("CANCEL", 4, "20250102T000000Z", "");
    assert_eq!(deliver(u0, &copy, &cancel).store, Store::Delete);
    let instance = message(
        "CANCEL",
        2,
        "20250102T000000Z",
        "RECURRENCE-ID:20300101T010000Z\r\n",
    );
    assert_eq!(deliver(u0, &copy, &instance).store, Store::Keep);
    // A CANCEL from the owner as organizer is refused.
    let owner = Addresses::new([ORGANIZER]);
    assert_eq!(
        scheduler(&owner).deliver(Some(&copy), &cancel, &mut delivered, &mut fresh()),
        Err(SchedulingError::Precondition(VALID_SCHEDULING_MESSAGE))
    );
}

#[test]
fn attendees_do_not_take_over() {
    let u1 = "mailto:u1@x.com";
    let old = object(&hourly(3, ""));
    let taken =
        object(&hourly(3, "").replace("ORGANIZER:mailto:org@x.com", "ORGANIZER:mailto:u1@x.com"));
    assert_eq!(
        refused(put(u1, &old, &taken, &mut fresh())),
        ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE
    );
}

#[test]
fn schedule_status_and_agents() {
    // A SCHEDULE-STATUS that the client wrote, for an attendee sent
    // nothing and without one before, goes.
    let old = object(&hourly(2, "SUMMARY:a\r\n"));
    let new = object(&hourly(2, "SUMMARY:a\r\n").replace(
        "ATTENDEE:mailto:u1@x.com",
        "ATTENDEE;SCHEDULE-STATUS=2.0:mailto:u1@x.com",
    ));
    let outcome = put(ORGANIZER, &old, &new, &mut fresh()).unwrap();
    assert!(outcome.messages.is_empty());
    let text = written(&outcome).to_text().unwrap();
    assert!(!text.contains("SCHEDULE-STATUS"), "{text}");
    // An attendee with two SCHEDULE-AGENTs is refused (§7.1).
    let split = alloc::format!(
        "{}BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20250101T000000Z\r\n\
         RECURRENCE-ID:20300101T020000Z\r\nDTSTART:20300101T020000Z\r\n\
         ORGANIZER:mailto:org@x.com\r\n\
         ATTENDEE;SCHEDULE-AGENT=CLIENT:mailto:U1@x.com\r\nEND:VEVENT\r\n",
        hourly(2, "")
    );
    assert_eq!(
        classify(
            &object(&split),
            &Addresses::new([ORGANIZER]),
            &Limits::DEFAULT
        ),
        Err(SchedulingError::Precondition(
            VALID_CALENDAR_OBJECT_RESOURCE
        ))
    );
}

#[test]
fn merges_only_participation() {
    let owner = Addresses::new([ORGANIZER]);
    let stored = object(&hourly(2, "").replace(
        "ATTENDEE:mailto:u1@x.com",
        "ATTENDEE;CN=Old;PARTSTAT=ACCEPTED;SCHEDULE-STATUS=2.0:mailto:u1@x.com",
    ));
    let new = object(&hourly(2, "").replace(
        "ATTENDEE:mailto:u1@x.com",
        "ATTENDEE;CN=New;PARTSTAT=NEEDS-ACTION;ROLE=CHAIR:mailto:u1@x.com",
    ));
    let merged = merge_attendee_changes(&stored, &new, &owner);
    let attendee = merged.components[0]
        .properties_named("ATTENDEE")
        .find(|p| p.value == "mailto:u1@x.com")
        .unwrap();
    assert_eq!(attendee.parameter_value("CN"), Some("New"));
    assert_eq!(attendee.parameter_value("ROLE"), Some("CHAIR"));
    assert_eq!(attendee.parameter_value("PARTSTAT"), Some("ACCEPTED"));
    assert_eq!(attendee.parameter_value("SCHEDULE-STATUS"), Some("2.0"));
}

#[test]
fn busy_time_attendees_once() {
    let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:REQUEST\r\n\
                BEGIN:VFREEBUSY\r\nUID:f\r\nDTSTAMP:20250101T000000Z\r\n\
                DTSTART:20250101T000000Z\r\nDTEND:20250102T000000Z\r\n\
                ORGANIZER:mailto:org@x.com\r\nATTENDEE:mailto:a@x.com\r\n\
                ATTENDEE:MAILTO:A@X.COM\r\nATTENDEE:mailto:b@x.com\r\n\
                END:VFREEBUSY\r\nEND:VCALENDAR\r\n";
    let request = FreeBusyRequest::from_calendar(&parse(text), &Limits::DEFAULT).unwrap();
    assert_eq!(request.attendees.len(), 2);
}
