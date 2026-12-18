//! Instances named in another form than the master's (RFC 5545
//! §3.8.4.4): a `RECURRENCE-ID` in UTC for a `DTSTART` with a `TZID`, and
//! the reverse, name the instance at the same instant.

use alloc::string::String;

use super::super::condition::*;
use super::super::fixtures::*;
use super::super::*;
use super::{parse, utc};
use crate::caldav::EvalBudget;
use crate::caldav::condition::VALID_CALENDAR_OBJECT_RESOURCE;
use crate::icalendar::Component;
use crate::webdav::xml::Name;

const CYRUS: &str = "mailto:cyrus@example.com";
const BERNARD: &str = "mailto:bernard@example.net";
/// The master of B.7 with its start in UTC (19:00Z is 15:00 in Montreal
/// in June).
const IN_UTC: [(&str, &str); 2] = [
    (
        "DTSTART;TZID=America/Montreal:20090601T150000",
        "DTSTART:20090601T190000Z",
    ),
    (
        "DTEND;TZID=America/Montreal:20090601T160000",
        "DTEND:20090601T200000Z",
    ),
];

fn delivered(_: &str, _: ItipMethod) -> Delivery {
    Delivery::Delivered
}

/// The calendar of B.7 with the master `master` and `rest`.
fn object(master: &str, rest: &str) -> Component {
    parse(&calendar(&alloc::format!("{MONTREAL}{master}{rest}")))
}

fn in_utc(master: String) -> String {
    IN_UTC
        .iter()
        .fold(master, |text, (from, to)| text.replace(from, to))
}

/// An override of the instance `id` (a `RECURRENCE-ID` line without its
/// name), starting at `start` (a `DTSTART` line without its name), with
/// Bernard at `partstat`.
fn instance(id: &str, start: &str, partstat: &str) -> String {
    alloc::format!(
        "BEGIN:VEVENT\r\nUID:9263504FD3AD\r\nSEQUENCE:0\r\nDTSTAMP:20090603T183823Z\r\n\
         RECURRENCE-ID{id}\r\nDTSTART{start}\r\nDURATION:PT1H\r\n\
         SUMMARY:Review Internet-Draft\r\nORGANIZER:mailto:cyrus@example.com\r\n\
         ATTENDEE;PARTSTAT=ACCEPTED:mailto:cyrus@example.com\r\n\
         ATTENDEE;PARTSTAT={partstat}:mailto:bernard@example.net\r\nEND:VEVENT\r\n"
    )
}

fn put(owner: &str, old: &Component, new: &Component) -> Result<Outcome, SchedulingError> {
    let owner = Addresses::new([owner]);
    let scheduler = Scheduler::new(&owner, utc("20090603T000000Z"), "p");
    let mut budget = EvalBudget::DEFAULT;
    scheduler.put(Some(old), new, &mut delivered, &mut budget)
}

fn written(outcome: &Outcome) -> &Component {
    match &outcome.store {
        Store::Write(component) => component,
        other => panic!("{other:?}"),
    }
}

fn refused(result: Result<Outcome, SchedulingError>) -> Option<Name> {
    result.err().and_then(|e| e.condition().cloned())
}

/// A `REPLY` of Bernard, tentative, for the instances `ids`
/// (`RECURRENCE-ID` lines without their name).
fn reply(ids: &[&str]) -> Component {
    let mut text = String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:REPLY\r\n");
    text.push_str(MONTREAL);
    for id in ids {
        text.push_str(&alloc::format!(
            "BEGIN:VEVENT\r\nUID:9263504FD3AD\r\nSEQUENCE:0\r\n\
             DTSTAMP:20090603T000000Z\r\nRECURRENCE-ID{id}\r\n\
             ORGANIZER:mailto:cyrus@example.com\r\n\
             ATTENDEE;PARTSTAT=TENTATIVE:mailto:bernard@example.net\r\nEND:VEVENT\r\n"
        ));
    }
    text.push_str("END:VCALENDAR\r\n");
    parse(&text)
}

fn deliver(copy: &Component, message: &Component) -> Outcome {
    let owner = Addresses::new([CYRUS]);
    let scheduler = Scheduler::new(&owner, utc("20090603T000000Z"), "p");
    let mut budget = EvalBudget::DEFAULT;
    scheduler
        .deliver(Some(copy), message, &mut delivered, &mut budget)
        .unwrap()
}

#[test]
fn attendee_overrides_in_either_form() {
    // A master with a TZID, an override in UTC at the same instant: an
    // override of the second instance, replied to.
    let old = object(&b7_master(""), "");
    let utc_id = instance(":20090602T190000Z", ":20090602T190000Z", "DECLINED");
    let outcome = put(BERNARD, &old, &object(&b7_master(""), &utc_id)).unwrap();
    assert_eq!(outcome.messages[0].method, ItipMethod::Reply);
    // An hour off names no instance.
    let off = instance(":20090602T200000Z", ":20090602T200000Z", "DECLINED");
    assert_eq!(
        refused(put(BERNARD, &old, &object(&b7_master(""), &off))),
        Some(ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE)
    );
    // Nor does a floating time or a date (only floating names floating,
    // and a date a date).
    for id in [";VALUE=DATE:20090602", ":20090602T150000"] {
        let other = instance(id, ":20090602T190000Z", "DECLINED");
        assert!(
            refused(put(BERNARD, &old, &object(&b7_master(""), &other))).is_some(),
            "{id}"
        );
    }
    // The reverse: a master in UTC, an override with a TZID.
    let old = object(&in_utc(b7_master("")), "");
    let zoned = instance(
        ";TZID=America/Montreal:20090602T150000",
        ";TZID=America/Montreal:20090602T150000",
        "DECLINED",
    );
    let outcome = put(BERNARD, &old, &object(&in_utc(b7_master("")), &zoned)).unwrap();
    assert_eq!(outcome.messages[0].method, ItipMethod::Reply);
    let off = zoned.replace("T150000", "T160000");
    assert_eq!(
        refused(put(BERNARD, &old, &object(&in_utc(b7_master("")), &off))),
        Some(ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE)
    );
    // The same instance overridden twice, in two forms, is refused: the
    // object names an instance twice.
    let twice = alloc::format!(
        "{}{}",
        instance(
            ";TZID=America/Montreal:20090602T150000",
            ":20090602T190000Z",
            "DECLINED"
        ),
        instance(":20090602T190000Z", ":20090602T190000Z", "DECLINED"),
    );
    let old = object(&b7_master(""), "");
    assert_eq!(
        refused(put(BERNARD, &old, &object(&b7_master(""), &twice))),
        Some(VALID_CALENDAR_OBJECT_RESOURCE)
    );
}

#[test]
fn exdates_in_utc_decline_zoned_instances() {
    // An EXDATE value in UTC declines the instance, named as the master
    // generates it; the same instance in two forms is declined once.
    let old = object(&b7_master(""), "");
    let new = object(
        &b7_master("EXDATE:20090603T190000Z\r\nEXDATE;TZID=America/Montreal:20090603T150000\r\n"),
        "",
    );
    let outcome = put(BERNARD, &old, &new).unwrap();
    let declined: alloc::vec::Vec<&Component> = outcome.messages[0]
        .calendar
        .components
        .iter()
        .filter(|c| c.name == "VEVENT")
        .collect();
    assert_eq!(declined.len(), 1);
    let id = declined[0].property("RECURRENCE-ID").unwrap();
    assert_eq!(id.value, "20090603T150000");
    assert_eq!(id.parameter_value("TZID"), Some("America/Montreal"));
    // An EXDATE in UTC of an override with a TZID declines it as the
    // override.
    let overridden = instance(
        ";TZID=America/Montreal:20090602T150000",
        ";TZID=America/Montreal:20090602T170000",
        "ACCEPTED",
    );
    let old = object(&b7_master(""), &overridden);
    let new = object(&b7_master("EXDATE:20090602T190000Z\r\n"), "");
    let outcome = put(BERNARD, &old, &new).unwrap();
    let event = &outcome.messages[0].calendar.components[1];
    assert_eq!(
        event.property("DTSTART").unwrap().value,
        "20090602T170000",
        "the override's times"
    );
}

#[test]
fn replies_in_utc_reach_zoned_instances() {
    let copy = object(&b7_master(""), "");
    // A reply in UTC makes the override in the master's form.
    let outcome = deliver(&copy, &reply(&[":20090604T190000Z"]));
    let stored = written(&outcome);
    assert_eq!(stored.components.len(), 3);
    let id = stored.components[2].property("RECURRENCE-ID").unwrap();
    assert_eq!(id.value, "20090604T150000");
    assert_eq!(id.parameter_value("TZID"), Some("America/Montreal"));
    assert_eq!(
        stored.components[2].property("DTSTART").unwrap().value,
        "20090604T150000"
    );
    // A later reply in the other form changes that override.
    let again = deliver(stored, &reply(&[";TZID=America/Montreal:20090604T150000"]));
    assert_eq!(written(&again).components.len(), 3);
    let again = deliver(stored, &reply(&[":20090604T190000Z"]));
    assert_eq!(written(&again).components.len(), 3);
    // A reply naming an instance in both forms names it twice.
    let owner = Addresses::new([CYRUS]);
    let scheduler = Scheduler::new(&owner, utc("20090603T000000Z"), "p");
    let both = reply(&[
        ":20090605T190000Z",
        ";TZID=America/Montreal:20090605T150000",
    ]);
    assert_eq!(
        refused(scheduler.deliver(
            Some(&copy),
            &both,
            &mut delivered,
            &mut EvalBudget::default()
        )),
        Some(VALID_CALENDAR_OBJECT_RESOURCE)
    );
    // A master in UTC, a reply with a TZID: the override in UTC.
    let copy = object(&in_utc(b7_master("")), "");
    let outcome = deliver(&copy, &reply(&[";TZID=America/Montreal:20090602T150000"]));
    let stored = written(&outcome);
    let id = stored.components[2].property("RECURRENCE-ID").unwrap();
    assert_eq!(id.value, "20090602T190000Z");
    assert_eq!(id.parameter_value("TZID"), None);
}

#[test]
fn organizer_overrides_in_utc_are_not_moves() {
    // A new override whose RECURRENCE-ID is in UTC and DTSTART in the
    // master's zone, at the same instant, does not move the instance:
    // Bernard's PARTSTAT stays, and the SEQUENCE is the master's.
    let old = object(
        &b7_master("SEQUENCE:4\r\n").replace("SEQUENCE:0\r\n", ""),
        "",
    );
    let same = instance(
        ":20090602T190000Z",
        ";TZID=America/Montreal:20090602T150000",
        "ACCEPTED",
    )
    .replace("SUMMARY:Review Internet-Draft", "SUMMARY:Review it");
    let new = object(
        &b7_master("SEQUENCE:4\r\n").replace("SEQUENCE:0\r\n", ""),
        &same,
    );
    let outcome = put(CYRUS, &old, &new).unwrap();
    let stored = &written(&outcome).components[2];
    let bernard = stored
        .properties_named("ATTENDEE")
        .find(|p| p.value == BERNARD)
        .unwrap();
    assert_eq!(bernard.parameter_value("PARTSTAT"), Some("ACCEPTED"));
    assert_eq!(stored.property("SEQUENCE").unwrap().value, "4");
    // An hour later is a move: NEEDS-ACTION, and above the master's.
    let moved = same.replace(
        "DTSTART;TZID=America/Montreal:20090602T150000",
        "DTSTART;TZID=America/Montreal:20090602T160000",
    );
    let new = object(
        &b7_master("SEQUENCE:4\r\n").replace("SEQUENCE:0\r\n", ""),
        &moved,
    );
    let outcome = put(CYRUS, &old, &new).unwrap();
    let stored = &written(&outcome).components[2];
    let bernard = stored
        .properties_named("ATTENDEE")
        .find(|p| p.value == BERNARD)
        .unwrap();
    assert_eq!(bernard.parameter_value("PARTSTAT"), Some("NEEDS-ACTION"));
    assert_eq!(stored.property("SEQUENCE").unwrap().value, "5");
}

/// The `PARTSTAT` of Bernard in the component at `at` of `calendar`.
fn bernard(calendar: &Component, at: usize) -> Option<&str> {
    calendar.components[at]
        .properties_named("ATTENDEE")
        .find(|p| p.value == BERNARD)
        .and_then(|p| p.parameter_value("PARTSTAT"))
}

#[test]
fn times_written_again_in_another_form_do_not_reschedule() {
    // An override whose DTSTART is written in UTC rather than with its
    // TZID, at the same instant: not rescheduled, nor raised.
    let zoned = instance(
        ":20090602T190000Z",
        ";TZID=America/Montreal:20090602T160000",
        "ACCEPTED",
    );
    let old = object(&b7_master(""), &zoned);
    let in_utc_start = zoned.replace(
        "DTSTART;TZID=America/Montreal:20090602T160000",
        "DTSTART:20090602T200000Z",
    );
    let outcome = put(CYRUS, &old, &object(&b7_master(""), &in_utc_start)).unwrap();
    let stored = written(&outcome);
    assert_eq!(bernard(stored, 2), Some("ACCEPTED"));
    assert_eq!(
        stored.components[2].property("SEQUENCE").unwrap().value,
        "0"
    );
    // A DURATION written otherwise, the same length, neither.
    let minutes = in_utc_start.replace("DURATION:PT1H", "DURATION:PT60M");
    let outcome = put(CYRUS, &old, &object(&b7_master(""), &minutes)).unwrap();
    assert_eq!(bernard(written(&outcome), 2), Some("ACCEPTED"));
    // The start of a rule moved to UTC at the same instant reschedules:
    // its instances follow UTC, not the clock of Montreal.
    let old = object(&b7_master(""), "");
    let outcome = put(CYRUS, &old, &object(&in_utc(b7_master("")), "")).unwrap();
    assert_eq!(bernard(written(&outcome), 1), Some("NEEDS-ACTION"));
}

#[test]
fn a_bad_time_zone_leaves_the_others() {
    // A VTIMEZONE that cannot be read (no observance) leaves its TZID
    // unresolved, and Montreal as it was: the override in UTC still names
    // the instance of the master with a TZID.
    let broken = "BEGIN:VTIMEZONE\r\nTZID:Broken\r\nEND:VTIMEZONE\r\n";
    let object = |rest: &str| {
        parse(&calendar(&alloc::format!(
            "{broken}{MONTREAL}{}{rest}",
            b7_master("")
        )))
    };
    let old = object("");
    let utc_id = instance(":20090602T190000Z", ":20090602T190000Z", "DECLINED");
    let outcome = put(BERNARD, &old, &object(&utc_id)).unwrap();
    assert_eq!(outcome.messages[0].method, ItipMethod::Reply);
    let reply = &outcome.messages[0].calendar;
    assert_eq!(reply.components_named("VEVENT").count(), 1);
}
