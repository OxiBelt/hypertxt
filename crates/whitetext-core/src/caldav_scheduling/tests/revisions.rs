//! Flows that once diverged in the fifth review: a stale reply after a
//! `REQUEST` that was not delivered, an attendee's override taken back,
//! objects whose `RECURRENCE-ID`s are of another form than the master's
//! start, `RANGE=THISANDFUTURE` overrides, and the memory of many zones.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::super::condition::ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE;
use super::super::fixtures::MONTREAL;
use super::super::*;
use super::parse;
use crate::caldav::EvalBudget;
use crate::caldav::condition::VALID_CALENDAR_OBJECT_RESOURCE;
use crate::icalendar::instances::expand;
use crate::icalendar::{Budget, Component, LocalDateTime, Property, Timezones};

const ORG: &str = "mailto:org@x.com";
const A: &str = "mailto:a@x.com";
const B: &str = "mailto:b@x.com";

fn at(owner: &Addresses, t: i64) -> Scheduler<'_> {
    Scheduler::new(
        owner,
        LocalDateTime::from_seconds(1_243_900_000 + t).unwrap(),
        "p",
    )
}

fn delivered(_: &str, _: ItipMethod) -> Delivery {
    Delivery::Delivered
}

fn unavailable(_: &str, _: ItipMethod) -> Delivery {
    Delivery::Unavailable
}

/// The organizer's daily series of five at `hour` in Montreal, inviting
/// `attendees`, with the components `rest`.
fn series(hour: u32, attendees: &[&str], rest: &str) -> Component {
    let mut people = format!("ORGANIZER:{ORG}\r\nATTENDEE;PARTSTAT=ACCEPTED:{ORG}\r\n");
    for a in attendees {
        people.push_str(&format!("ATTENDEE;PARTSTAT=NEEDS-ACTION:{a}\r\n"));
    }
    parse(&format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\n{MONTREAL}BEGIN:VEVENT\r\n\
         UID:e1\r\nSEQUENCE:0\r\nDTSTAMP:20090601T000000Z\r\n\
         DTSTART;TZID=America/Montreal:20090601T{hour:02}0000\r\n\
         DTEND;TZID=America/Montreal:20090601T{:02}0000\r\n\
         RRULE:FREQ=DAILY;COUNT=5\r\nSUMMARY:s\r\n{people}END:VEVENT\r\n{}\
         END:VCALENDAR\r\n",
        hour + 1,
        rest.replace("{people}", &people)
    ))
}

fn written(o: &Outcome) -> Component {
    match &o.store {
        Store::Write(c) => c.clone(),
        other => panic!("{other:?}"),
    }
}

fn is_master(c: &Component) -> bool {
    c.name == "VEVENT" && c.property("RECURRENCE-ID").is_none()
}

/// The `PARTSTAT` of `who` in the component of `c` for the day `day` of
/// June 2009, or in the master for `None`.
fn status(c: &Component, who: &str, day: Option<u32>) -> Option<String> {
    let comp = c.components.iter().find(|c| match day {
        None => is_master(c),
        Some(d) => c
            .property("RECURRENCE-ID")
            .is_some_and(|p| p.value.contains(&format!("200906{d:02}"))),
    })?;
    comp.properties_named("ATTENDEE")
        .find(|p| p.value == who)
        .map(partstat)
}

fn set_status(c: &mut Component, who: &str, value: &str) {
    for p in c
        .properties
        .iter_mut()
        .filter(|p| p.name == "ATTENDEE" && p.value == who)
    {
        set_parameter(p, "PARTSTAT", value);
    }
}

fn prop(text: &str) -> Property {
    let cal = parse(&format!(
        "BEGIN:VCALENDAR\r\nBEGIN:X\r\n{text}\r\nEND:X\r\nEND:VCALENDAR\r\n"
    ));
    cal.components[0].properties[0].clone()
}

/// An override of the master of `c` for the day `day` at `hour`, its
/// `RECURRENCE-ID` at 15:00 in Montreal, with `extra` on it.
fn override_of(c: &Component, day: u32, hour: u32, id_extra: &str) -> Component {
    let mut ov = c.components.iter().find(|c| is_master(c)).unwrap().clone();
    ov.properties
        .retain(|p| !matches!(p.name.as_str(), "RRULE" | "DTSTART" | "DTEND"));
    let tz = "TZID=America/Montreal";
    ov.properties.push(prop(&format!(
        "RECURRENCE-ID;{tz}{id_extra}:200906{day:02}T150000"
    )));
    ov.properties
        .push(prop(&format!("DTSTART;{tz}:200906{day:02}T{hour:02}0000")));
    ov.properties.push(prop(&format!(
        "DTEND;{tz}:200906{day:02}T{:02}0000",
        hour + 1
    )));
    ov
}

/// The organizer's and the attendee's copies of the series of `A` after
/// the first `REQUEST`.
fn invited() -> (Component, Component) {
    let (org, a) = (Addresses::new([ORG]), Addresses::new([A]));
    let b = &mut EvalBudget::default();
    let out = at(&org, 0)
        .put(None, &series(15, &[A], ""), &mut delivered, b)
        .unwrap();
    let copy = at(&a, 1)
        .deliver(None, &out.messages[0].calendar, &mut delivered, b)
        .unwrap();
    (written(&out), written(&copy))
}

/// Puts `new` over `old` as `who`, and delivers its messages to the
/// organizer's copy `org`: the attendee's stored copy, the organizer's,
/// and the messages.
fn attendee_puts(
    who: &str,
    old: &Component,
    new: &Component,
    org: &Component,
) -> (Component, Component, Vec<SchedulingMessage>) {
    let owner = Addresses::new([who]);
    let organizer = Addresses::new([ORG]);
    let b = &mut EvalBudget::default();
    let out = at(&owner, 10)
        .put(Some(old), new, &mut delivered, b)
        .unwrap();
    let mut org = org.clone();
    for m in &out.messages {
        let o = at(&organizer, 11).deliver(Some(&org), &m.calendar, &mut delivered, b);
        if let Store::Write(c) = o.unwrap().store {
            org = c;
        }
    }
    (written(&out), org, out.messages)
}

/// A reschedule whose `REQUEST` is not delivered to A leaves A holding
/// the old times; A's reply to them is ignored (RFC 5546 §2.1.5), not
/// applied to the new times, as the organizer's copy keeps no
/// `SENT_SEQUENCE` for an attendee that the change sent a `REQUEST`.
#[test]
fn a_stale_reply_after_an_undelivered_reschedule_is_ignored() {
    let (org1, a1) = invited();
    let org_addr = Addresses::new([ORG]);
    let b = &mut EvalBudget::default();
    let out = at(&org_addr, 2)
        .put(Some(&org1), &series(17, &[A], ""), &mut unavailable, b)
        .unwrap();
    assert!(out.messages.is_empty());
    let org2 = written(&out);
    assert!(!org2.to_text().unwrap().contains(SENT_SEQUENCE));
    assert_eq!(status(&org2, A, None).unwrap(), "NEEDS-ACTION");
    let mut a2 = a1.clone();
    for c in a2.components.iter_mut().filter(|c| c.name == "VEVENT") {
        set_status(c, A, "ACCEPTED");
    }
    let (_, org3, messages) = attendee_puts(A, &a1, &a2, &org2);
    assert_eq!(messages.len(), 1);
    assert_eq!(status(&org3, A, None).unwrap(), "NEEDS-ACTION");
}

/// A declines instance 2 with an override, then accepts them all: its
/// client removes the override and accepts the master. The reply carries
/// the instance, accepted, and the stored copy keeps the override with
/// the master's status, so that later replies answer it.
#[test]
fn an_override_taken_back_takes_the_master_status() {
    let (org, a1) = invited();
    let mut a2 = a1.clone();
    let mut ov = override_of(&a1, 3, 15, "");
    set_status(&mut ov, A, "DECLINED");
    a2.components.push(ov);
    let (a2, org, _) = attendee_puts(A, &a1, &a2, &org);
    assert_eq!(status(&org, A, Some(3)).unwrap(), "DECLINED");
    let mut a3 = a2.clone();
    a3.components
        .retain(|c| c.property("RECURRENCE-ID").is_none());
    for c in a3.components.iter_mut().filter(|c| c.name == "VEVENT") {
        set_status(c, A, "ACCEPTED");
    }
    let (stored, org, messages) = attendee_puts(A, &a2, &a3, &org);
    let reply = messages[0].calendar.to_text().unwrap();
    assert_eq!(reply.matches("PARTSTAT=ACCEPTED").count(), 2, "{reply}");
    assert_eq!(status(&org, A, Some(3)).unwrap(), "ACCEPTED");
    assert_eq!(status(&stored, A, Some(3)).unwrap(), "ACCEPTED");
    // An override taken back while the master stays as it was replies
    // the master's status for its instance.
    let mut a4 = stored.clone();
    let at3 = a4
        .components
        .iter()
        .position(|c| c.property("RECURRENCE-ID").is_some())
        .unwrap();
    set_status(&mut a4.components[at3], A, "TENTATIVE");
    let (a4, org, _) = attendee_puts(A, &stored, &a4, &org);
    assert_eq!(status(&org, A, Some(3)).unwrap(), "TENTATIVE");
    let mut a5 = a4.clone();
    a5.components
        .retain(|c| c.property("RECURRENCE-ID").is_none());
    let (_, org, messages) = attendee_puts(A, &a4, &a5, &org);
    assert_eq!(messages.len(), 1);
    assert_eq!(status(&org, A, Some(3)).unwrap(), "ACCEPTED");
}

/// The organizer's override, removed by the attendee's client, is stored
/// back: the attendee's copy keeps the organizer's times; and an
/// attendee invited to one override only declines it by removing it.
#[test]
fn an_organizer_override_removed_is_stored_back() {
    let (org1, _) = invited();
    let org_addr = Addresses::new([ORG]);
    let a_addr = Addresses::new([A]);
    let b = &mut EvalBudget::default();
    let mut moved = org1.clone();
    moved.components.push(override_of(&org1, 2, 9, ""));
    let out = at(&org_addr, 2)
        .put(Some(&org1), &moved, &mut delivered, b)
        .unwrap();
    let org2 = written(&out);
    let a2 = written(
        &at(&a_addr, 3)
            .deliver(None, &out.messages[0].calendar, &mut delivered, b)
            .unwrap(),
    );
    let mut a3 = a2.clone();
    a3.components
        .retain(|c| c.property("RECURRENCE-ID").is_none());
    let (stored, _, messages) = attendee_puts(A, &a2, &a3, &org2);
    assert!(messages.is_empty());
    assert_eq!(stored.to_text().unwrap(), a2.to_text().unwrap());
    // Invited to instances 4 and 5 only: removing one declines it.
    const C: &str = "mailto:c@x.com";
    let one = |day: u32| {
        format!(
            "BEGIN:VEVENT\r\nUID:e1\r\nSEQUENCE:0\r\nDTSTAMP:20090601T000000Z\r\n\
             RECURRENCE-ID;TZID=America/Montreal:200906{day:02}T150000\r\n\
             DTSTART;TZID=America/Montreal:200906{day:02}T150000\r\n\
             DTEND;TZID=America/Montreal:200906{day:02}T160000\r\nSUMMARY:s\r\n\
             {{people}}ATTENDEE;PARTSTAT=NEEDS-ACTION:{C}\r\nEND:VEVENT\r\n"
        )
    };
    let only = series(15, &[B], &format!("{}{}", one(4), one(5)));
    let out = at(&org_addr, 4)
        .put(None, &only, &mut delivered, b)
        .unwrap();
    let org = written(&out);
    let message = out
        .messages
        .iter()
        .find(|m| m.recipients.iter().any(|r| r == C))
        .unwrap();
    let c_addr = Addresses::new([C]);
    let c1 = written(
        &at(&c_addr, 5)
            .deliver(None, &message.calendar, &mut delivered, b)
            .unwrap(),
    );
    let mut c2 = c1.clone();
    c2.components.retain(|c| {
        !c.property("RECURRENCE-ID")
            .is_some_and(|p| p.value.contains("20090604"))
    });
    let (_, org, _) = attendee_puts(C, &c1, &c2, &org);
    assert_eq!(status(&org, C, Some(4)).unwrap(), "DECLINED");
    assert_eq!(status(&org, C, Some(5)).unwrap(), "NEEDS-ACTION");
}

/// An attendee whose last delivery failed gets a `REQUEST`, which brings
/// their copy up to date, rather than a `CANCEL` of instances, which
/// would raise their master's `SEQUENCE` past components that they never
/// got. A reply for times that the organizer's copy no longer has is
/// ignored, whatever its `SEQUENCE`.
#[test]
fn an_attendee_that_missed_a_message_is_brought_up_to_date() {
    let (org1, a1) = invited();
    let org_addr = Addresses::new([ORG]);
    let b = &mut EvalBudget::default();
    // Instance 2 moved, not delivered.
    let mut moved = org1.clone();
    moved.components.push(override_of(&org1, 2, 9, ""));
    let org2 = written(
        &at(&org_addr, 2)
            .put(Some(&org1), &moved, &mut unavailable, b)
            .unwrap(),
    );
    // Instance 4 cancelled: a REQUEST, not a CANCEL.
    let mut cancel = org2.clone();
    let m = cancel.components.iter_mut().find(|c| is_master(c)).unwrap();
    m.properties
        .push(prop("EXDATE;TZID=America/Montreal:20090604T150000"));
    let out = at(&org_addr, 3)
        .put(Some(&org2), &cancel, &mut delivered, b)
        .unwrap();
    let methods: Vec<ItipMethod> = out.messages.iter().map(|m| m.method).collect();
    assert_eq!(methods, [ItipMethod::Request]);
    // The reply of A's old copy for instance 2, at 15:00, is ignored.
    let org3 = written(&out);
    let mut a2 = a1.clone();
    let mut ov = override_of(&a1, 2, 15, "");
    set_status(&mut ov, A, "ACCEPTED");
    let m = a2.components.iter_mut().find(|c| is_master(c)).unwrap();
    for p in m.properties.iter_mut().filter(|p| p.name == "SEQUENCE") {
        p.value = String::from("9");
    }
    a2.components.push(ov);
    let (_, org4, messages) = attendee_puts(A, &a1, &a2, &org3);
    assert_eq!(messages.len(), 1);
    assert_eq!(status(&org4, A, Some(2)).unwrap(), "NEEDS-ACTION");
}

/// The mixed objects of RFC 5545 §3.8.4.4 that some clients write (a
/// `DATE` master with a `DATE-TIME` `RECURRENCE-ID`) are refused only as
/// new scheduling objects whose forms an expansion would not match: a
/// date-time names the instance of its day, as an expansion takes it.
/// Neither the stored object nor others are refused.
#[test]
fn mixed_forms_are_refused_only_where_they_matter() {
    let people = format!("ORGANIZER:{ORG}\r\nATTENDEE:{ORG}\r\nATTENDEE:{A}\r\n");
    let mixed = |people: &str, id: &str| {
        parse(&format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:e1\r\n\
             DTSTAMP:20090601T000000Z\r\nDTSTART;VALUE=DATE:20090601\r\n\
             RRULE:FREQ=DAILY;COUNT=5\r\nSUMMARY:s\r\n{people}END:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:e1\r\nDTSTAMP:20090601T000000Z\r\n{id}\r\n\
             DTSTART;VALUE=DATE:20090602\r\nSUMMARY:t\r\n{people}END:VEVENT\r\n\
             END:VCALENDAR\r\n"
        ))
    };
    let org_addr = Addresses::new([ORG]);
    let b = &mut EvalBudget::default();
    let s = at(&org_addr, 0);
    let dated = "RECURRENCE-ID:20090602T000000";
    let plain = mixed("", dated);
    let scheduled = mixed(&people, dated);
    assert!(matches!(
        s.put(None, &plain, &mut delivered, b).unwrap().store,
        Store::Write(_)
    ));
    for old in [&plain, &scheduled] {
        let out = s.delete(old, true, &mut delivered, b).unwrap();
        assert_eq!(out.store, Store::Delete);
    }
    let clean = parse(&format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:e1\r\n\
         DTSTAMP:20090601T000000Z\r\nDTSTART;VALUE=DATE:20090601\r\nSUMMARY:s\r\n\
         {people}END:VEVENT\r\nEND:VCALENDAR\r\n"
    ));
    let out = s.put(Some(&scheduled), &clean, &mut delivered, b).unwrap();
    assert!(matches!(out.store, Store::Write(_)));
    // A new scheduling object: the override names day 2, and the reply
    // for it, in either form, reaches it.
    let out = s.put(None, &scheduled, &mut delivered, b).unwrap();
    let stored = written(&out);
    let a_addr = Addresses::new([A]);
    let copy = written(
        &at(&a_addr, 1)
            .deliver(None, &out.messages[0].calendar, &mut delivered, b)
            .unwrap(),
    );
    let mut accepted = copy.clone();
    let ov = accepted
        .components
        .iter_mut()
        .find(|c| c.property("RECURRENCE-ID").is_some())
        .unwrap();
    set_status(ov, A, "DECLINED");
    let (_, org, _) = attendee_puts(A, &copy, &accepted, &stored);
    assert_eq!(status(&org, A, Some(2)).unwrap(), "DECLINED");
    let comps: Vec<&Component> = org.components.iter().collect();
    let zones = Timezones::from_calendar(&org).unwrap();
    let e = expand(
        &comps,
        &zones,
        1_200_000_000..1_300_000_000,
        Budget::DEFAULT,
    );
    assert_eq!(e.unwrap().instances.len(), 5);
    // A floating date-time with a UTC one still is refused.
    let refused = Err(SchedulingError::Precondition(
        VALID_CALENDAR_OBJECT_RESOURCE,
    ));
    let floating = scheduled
        .to_text()
        .unwrap()
        .replace("DTSTART;VALUE=DATE:20090601", "DTSTART:20090601T000000")
        .replace("DTSTART;VALUE=DATE:20090602", "DTSTART:20090602T000000")
        .replace(dated, "RECURRENCE-ID:20090602T000000Z");
    let floating = parse(&floating);
    assert_eq!(
        s.put(None, &floating, &mut delivered, b).map(|_| ()),
        refused
    );
    // Stored, it is replaced or removed all the same.
    let out = s.put(Some(&floating), &clean, &mut delivered, b).unwrap();
    assert!(matches!(out.store, Store::Write(_)));
    let out = s.delete(&floating, true, &mut delivered, b).unwrap();
    assert_eq!(out.store, Store::Delete);
}

/// An attendee does not move the instances after one of theirs with
/// `RANGE=THISANDFUTURE`, nor take back the organizer's with an
/// `EXDATE`; a client that writes the `RECURRENCE-ID` without it keeps
/// it. The organizer's change, when an override has a `RANGE`, sends a
/// `REQUEST` rather than a `CANCEL` of instances.
#[test]
fn range_overrides_stay_the_organizer_s() {
    let (org1, a1) = invited();
    let org_addr = Addresses::new([ORG]);
    let a_addr = Addresses::new([A]);
    let b = &mut EvalBudget::default();
    let refused = Err(SchedulingError::Precondition(
        ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE,
    ));
    let mut own = a1.clone();
    own.components
        .push(override_of(&a1, 3, 15, ";RANGE=THISANDFUTURE"));
    let put = at(&a_addr, 2).put(Some(&a1), &own, &mut delivered, b);
    assert_eq!(put.map(|_| ()), refused);
    // The organizer's.
    let mut ranged = org1.clone();
    ranged
        .components
        .push(override_of(&org1, 3, 9, ";RANGE=THISANDFUTURE"));
    let out = at(&org_addr, 3)
        .put(Some(&org1), &ranged, &mut delivered, b)
        .unwrap();
    let org2 = written(&out);
    let a2 = written(
        &at(&a_addr, 4)
            .deliver(Some(&a1), &out.messages[0].calendar, &mut delivered, b)
            .unwrap(),
    );
    // Written again without the RANGE, it keeps it.
    let mut rewritten = a2.clone();
    for c in rewritten.components.iter_mut() {
        for p in c
            .properties
            .iter_mut()
            .filter(|p| p.name == "RECURRENCE-ID")
        {
            remove_parameter(p, "RANGE");
        }
        set_status(c, A, "ACCEPTED");
    }
    let (stored, _, _) = attendee_puts(A, &a2, &rewritten, &org2);
    assert!(stored.to_text().unwrap().contains("RANGE=THISANDFUTURE"));
    // Declined by EXDATE, refused.
    let mut declined = a2.clone();
    declined
        .components
        .retain(|c| c.property("RECURRENCE-ID").is_none());
    let m = declined
        .components
        .iter_mut()
        .find(|c| is_master(c))
        .unwrap();
    m.properties
        .push(prop("EXDATE;TZID=America/Montreal:20090603T150000"));
    let put = at(&a_addr, 5).put(Some(&a2), &declined, &mut delivered, b);
    assert_eq!(put.map(|_| ()), refused);
    // The organizer cancels instance 5: a REQUEST.
    let mut cancel = org2.clone();
    let m = cancel.components.iter_mut().find(|c| is_master(c)).unwrap();
    m.properties
        .push(prop("EXDATE;TZID=America/Montreal:20090605T150000"));
    let out = at(&org_addr, 6)
        .put(Some(&org2), &cancel, &mut delivered, b)
        .unwrap();
    let methods: Vec<ItipMethod> = out.messages.iter().map(|m| m.method).collect();
    assert_eq!(methods, [ItipMethod::Request]);
}

/// Each `VTIMEZONE` is charged the memory that its zone holds once read:
/// many small zones are charged more than their text.
#[test]
fn zones_are_charged_what_they_hold() {
    let mut zones = String::new();
    for i in 0..300 {
        zones.push_str(&format!(
            "BEGIN:VTIMEZONE\r\nTZID:Z{i}\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n\
             TZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nRRULE:FREQ=YEARLY\r\n\
             END:STANDARD\r\nEND:VTIMEZONE\r\n"
        ));
    }
    let text = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\n{zones}BEGIN:VEVENT\r\nUID:u\r\n\
         DTSTAMP:20090601T000000Z\r\nDTSTART;TZID=Z1:20090601T000000\r\nSUMMARY:s\r\n\
         ORGANIZER:{ORG}\r\nATTENDEE:{A}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    );
    let calendar = parse(&text);
    let budget = &mut EvalBudget::default();
    let before = budget.remaining_output();
    classify(&calendar, &Addresses::new([ORG]), &Limits::DEFAULT, budget).unwrap();
    let charged = before - budget.remaining_output();
    let held = 300 * size_of::<crate::icalendar::tz::TimeZone>();
    assert!(charged > text.len() + held, "{charged}");
}

/// A reply for times that the organizer's copy no longer has (an
/// override that a `REQUEST` not delivered moved, or removed) is
/// ignored, whatever its `SEQUENCE`; one for the copy's times applies.
#[test]
fn replies_for_other_times_are_ignored() {
    let (org1, _) = invited();
    let org_addr = Addresses::new([ORG]);
    let b = &mut EvalBudget::default();
    let mut moved = org1.clone();
    moved.components.push(override_of(&org1, 2, 9, ""));
    let org = written(
        &at(&org_addr, 2)
            .put(Some(&org1), &moved, &mut delivered, b)
            .unwrap(),
    );
    let reply = |day: u32, hour: u32| {
        parse(&format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:REPLY\r\n{MONTREAL}\
             BEGIN:VEVENT\r\nUID:e1\r\nSEQUENCE:5\r\nDTSTAMP:20090601T010000Z\r\n\
             RECURRENCE-ID;TZID=America/Montreal:200906{day:02}T150000\r\n\
             DTSTART;TZID=America/Montreal:200906{day:02}T{hour:02}0000\r\n\
             ORGANIZER:{ORG}\r\nATTENDEE;PARTSTAT=ACCEPTED:{A}\r\nEND:VEVENT\r\n\
             END:VCALENDAR\r\n"
        ))
    };
    let s = at(&org_addr, 3);
    for (day, hour, applies) in [(2, 15, false), (2, 9, true), (3, 13, false), (3, 15, true)] {
        let out = s
            .deliver(Some(&org), &reply(day, hour), &mut delivered, b)
            .unwrap();
        let applied = match out.store {
            Store::Write(c) => status(&c, A, Some(day)).as_deref() == Some("ACCEPTED"),
            _ => false,
        };
        assert_eq!(applied, applies, "day {day} at {hour}");
    }
}

/// An attendee whose last delivery failed gets no `SENT_SEQUENCE` when
/// a `CANCEL` for another attendee raises the master: their copy may
/// lack the revision that it would note. The other attendee, sent the
/// `CANCEL`, gets one, as before.
#[test]
fn no_sent_sequence_for_an_attendee_that_missed_a_message() {
    let org_addr = Addresses::new([ORG]);
    let b = &mut EvalBudget::default();
    let org1 = written(
        &at(&org_addr, 0)
            .put(None, &series(15, &[A, B], ""), &mut delivered, b)
            .unwrap(),
    );
    let mut fail_b = |to: &str, _: ItipMethod| {
        if to == B {
            Delivery::Unavailable
        } else {
            Delivery::Delivered
        }
    };
    // B taken from instance 4, not delivered.
    let mut without_b = org1.clone();
    let mut ov = override_of(&org1, 4, 15, "");
    ov.properties
        .retain(|p| !(p.name == "ATTENDEE" && p.value == B));
    without_b.components.push(ov);
    let org2 = written(
        &at(&org_addr, 1)
            .put(Some(&org1), &without_b, &mut fail_b, b)
            .unwrap(),
    );
    // A taken from it too: a CANCEL raises the master for A.
    let mut without_a = org2.clone();
    let ov = without_a
        .components
        .iter_mut()
        .find(|c| c.property("RECURRENCE-ID").is_some())
        .unwrap();
    ov.properties
        .retain(|p| !(p.name == "ATTENDEE" && p.value == A));
    let out = at(&org_addr, 2)
        .put(Some(&org2), &without_a, &mut delivered, b)
        .unwrap();
    let methods: Vec<ItipMethod> = out.messages.iter().map(|m| m.method).collect();
    assert_eq!(methods, [ItipMethod::Cancel]);
    let org3 = written(&out);
    let text = org3.to_text().unwrap();
    let held = |who: &str| {
        org3.components
            .iter()
            .flat_map(|c| c.properties_named("ATTENDEE"))
            .any(|p| p.value == who && p.parameter(SENT_SEQUENCE).is_some())
    };
    assert!(held(A) && !held(B), "{text}");
}
