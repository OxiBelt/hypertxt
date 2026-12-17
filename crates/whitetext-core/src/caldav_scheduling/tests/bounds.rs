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
use crate::icalendar::{Budget, Component};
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

/// The start of the `i`th hourly instance, in UTC.
fn hour(i: usize) -> String {
    alloc::format!("203001{:02}T{:02}0000Z", 1 + i / 24, i % 24)
}

/// An override of the instance `id` that starts at `start`, with
/// `SEQUENCE` `seq`, listing `attendee` at `partstat`.
fn override_of(id: &str, start: &str, seq: u32, attendee: &str, partstat: &str) -> String {
    alloc::format!(
        "BEGIN:VEVENT\r\nUID:u1\r\nSEQUENCE:{seq}\r\nDTSTAMP:20250101T000000Z\r\n\
         RECURRENCE-ID:{id}\r\nDTSTART:{start}\r\nDURATION:PT30M\r\n\
         ORGANIZER:mailto:org@x.com\r\nATTENDEE;PARTSTAT={partstat}:{attendee}\r\n\
         END:VEVENT\r\n"
    )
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
    assert!(spent < 800_000, "{spent}");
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
    // Values written twice count once: 100 instances, declined once each.
    let twice = alloc::format!("{}{}", exdates(0, 100), exdates(0, 100));
    let outcome = put(u1, &old, &object(&hourly(3, &twice)), &mut fresh()).unwrap();
    assert_eq!(outcome.messages[0].calendar.components.len(), 100);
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
    // Nor do they hand the object to another organizer whose client
    // schedules.
    let handed = object(&hourly(3, "").replace(
        "ORGANIZER:mailto:org@x.com",
        "ORGANIZER;SCHEDULE-AGENT=CLIENT:mailto:other@x.com",
    ));
    assert_eq!(
        refused(put(u1, &old, &handed, &mut fresh())),
        ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE
    );
}

#[test]
fn memory_follows_the_budget() {
    // A tiny property takes many times its text in memory. A master of
    // 2000 `X-A:1` lines (14 KB of text, about 290 KB in memory) and 20
    // attendees, each in an override of their own as well: 20 views, 20
    // REQUESTs that copy the master.
    let mut text = hourly(20, &"X-A:1\r\n".repeat(2000));
    for i in 0..20 {
        let id = hour(i + 1);
        let attendee = alloc::format!("mailto:u{i}@x.com");
        text.push_str(&override_of(&id, &id, 0, &attendee, "NEEDS-ACTION"));
    }
    let new = object(&text);
    let owner = Addresses::new([ORGANIZER]);
    // Their text would fit in 1 MiB many times; their memory does not,
    // and the budget runs out before the copies are made.
    let mut small = EvalBudget::DEFAULT.with_output(1 << 20);
    assert_eq!(
        scheduler(&owner).put(None, &new, &mut delivered, &mut small),
        Err(SchedulingError::Exhausted)
    );
    assert_eq!(small.remaining_output(), 0);
    let outcome = scheduler(&owner)
        .put(None, &new, &mut delivered, &mut fresh())
        .unwrap();
    assert_eq!(outcome.messages.len(), 20);
    // The same for the overrides that a REPLY makes, each a copy of the
    // master, and the REQUEST that forwards them.
    let copy = object(&hourly(2, &"X-A:1\r\n".repeat(1000)));
    let ids: Vec<String> = (1..31).map(hour).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let message = reply(&ids, "ACCEPTED", 0);
    let mut small = EvalBudget::DEFAULT.with_output(1 << 20);
    assert_eq!(
        scheduler(&owner).deliver(Some(&copy), &message, &mut delivered, &mut small),
        Err(SchedulingError::Exhausted)
    );
    let outcome = deliver(ORGANIZER, &copy, &message);
    assert_eq!(written(&outcome).components.len(), 31);
}

#[test]
fn attendees_keep_the_organizer_stamps() {
    let u1 = "mailto:u1@x.com";
    let old = object(&hourly(3, "SEQUENCE:3\r\n"));
    // The attendee's client raises the SEQUENCE and stamps from a clock
    // far ahead, and declines an instance in an override of its own.
    let mut text = hourly(3, "SEQUENCE:9\r\n")
        .replace("DTSTAMP:20250101T000000Z", "DTSTAMP:20301231T000000Z")
        .replace(
            "ATTENDEE:mailto:u1@x.com",
            "ATTENDEE;PARTSTAT=ACCEPTED:mailto:u1@x.com",
        );
    text.push_str(
        &override_of(&hour(5), &hour(5), 7, u1, "DECLINED")
            .replace("DTSTAMP:20250101T000000Z", "DTSTAMP:20301231T000000Z"),
    );
    let outcome = put(u1, &old, &object(&text), &mut fresh()).unwrap();
    // The server keeps the organizer's, in the copy and the REPLY.
    let stored = written(&outcome);
    assert_eq!(stored.components.len(), 2);
    for component in &stored.components {
        assert_eq!(component.property("SEQUENCE").unwrap().value, "3");
        assert_eq!(
            component.property("DTSTAMP").unwrap().value,
            "20250101T000000Z"
        );
    }
    for component in &outcome.messages[0].calendar.components {
        assert_eq!(component.property("SEQUENCE").unwrap().value, "3");
    }
    // So the organizer's next REQUEST, of the same SEQUENCE and stamped
    // later than the last, applies.
    let request = hourly(3, "SEQUENCE:3\r\nSUMMARY:new\r\n")
        .replace("DTSTAMP:20250101T000000Z", "DTSTAMP:20250103T000000Z");
    let request = object(&alloc::format!("METHOD:REQUEST\r\n{request}"));
    assert!(matches!(
        deliver(u1, stored, &request).store,
        Store::Write(_)
    ));
}

#[test]
fn new_overrides_start_from_the_master_sequence() {
    let bob = "mailto:u0@x.com";
    let master = hourly(1, "SEQUENCE:2\r\n");
    let old = object(&master);
    // Bob declined the instance at 05:00: his copy holds an override of
    // it at the master's SEQUENCE, 2.
    let declined = override_of(&hour(5), &hour(5), 2, bob, "DECLINED");
    let bob_copy = object(&alloc::format!("{master}{declined}"));
    // The organizer's client moves that instance, writing SEQUENCE 0: the
    // server makes it 3, and Bob's copy takes it.
    let moved = override_of(&hour(5), "20300101T053000Z", 0, bob, "NEEDS-ACTION");
    let new = object(&alloc::format!("{master}{moved}"));
    let outcome = put(ORGANIZER, &old, &new, &mut fresh()).unwrap();
    let stored = written(&outcome);
    assert_eq!(
        stored.components[1].property("SEQUENCE").unwrap().value,
        "3"
    );
    let applied = deliver(bob, &bob_copy, &outcome.messages[0].calendar);
    let copy = written(&applied);
    let instance = copy
        .components
        .iter()
        .find(|c| c.property("RECURRENCE-ID").is_some())
        .unwrap();
    assert_eq!(
        instance.property("DTSTART").unwrap().value,
        "20300101T053000Z"
    );
    // Not moved, it is the master's SEQUENCE, and the later DTSTAMP of
    // the REQUEST orders it after Bob's override.
    let same = override_of(&hour(5), &hour(5), 0, bob, "NEEDS-ACTION")
        .replace("DURATION:PT30M", "DURATION:PT30M\r\nSUMMARY:new");
    let new = object(&alloc::format!("{master}{same}"));
    let outcome = put(ORGANIZER, &old, &new, &mut fresh()).unwrap();
    let stored = written(&outcome);
    assert_eq!(
        stored.components[1].property("SEQUENCE").unwrap().value,
        "2"
    );
    let applied = deliver(bob, &bob_copy, &outcome.messages[0].calendar);
    assert!(matches!(applied.store, Store::Write(_)));
}

#[test]
fn instances_far_apart_are_expanded_apart() {
    // Two overrides twelve years apart on an hourly rule: two small
    // expansions, not one of 100 000 instances.
    let u1 = "mailto:u1@x.com";
    let old = object(&hourly(3, ""));
    let far = "20420101T000000Z";
    let new = object(&alloc::format!(
        "{}{}{}",
        hourly(3, ""),
        override_of(&hour(1), &hour(1), 0, u1, "ACCEPTED"),
        override_of(far, far, 0, u1, "ACCEPTED"),
    ));
    let mut budget = fresh();
    let outcome = put(u1, &old, &new, &mut budget).unwrap();
    assert_eq!(outcome.messages[0].method, ItipMethod::Reply);
    let spent = EvalBudget::DEFAULT.remaining().max_steps - budget.remaining().max_steps;
    assert!(spent < 200_000, "{spent}");
    // An expansion that the budget cuts short is 507, not a refusal.
    let mut few = EvalBudget::new(Budget {
        max_instances: 0,
        ..Budget::DEFAULT
    });
    let result = put(u1, &old, &new, &mut few);
    assert_eq!(result, Err(SchedulingError::Exhausted));
    assert_eq!(
        result.unwrap_err().status(),
        crate::StatusCode::INSUFFICIENT_STORAGE
    );
    // A master that cannot be expanded (an unknown zone) has no
    // instances to override: refused.
    let unknown = hourly(3, "").replace(
        "DTSTART:20300101T000000Z",
        "DTSTART;TZID=Nowhere/Zone:20300101T000000",
    );
    let new = object(&alloc::format!(
        "{unknown}{}",
        override_of(&hour(1), &hour(1), 0, u1, "ACCEPTED")
    ));
    assert_eq!(
        refused(put(u1, &object(&unknown), &new, &mut fresh())),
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
            &Limits::DEFAULT,
            &mut fresh(),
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
    let merged = merge_attendee_changes(&stored, &new, &owner, &mut fresh()).unwrap();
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
