//! Implicit scheduling: RFC 6638 Appendix B and the other cases of §3
//! and §4.

use alloc::string::String;
use alloc::vec::Vec;

use super::super::condition::*;
use super::super::fixtures::*;
use super::super::*;
use super::{parse, utc};
use crate::caldav::EvalBudget;
use crate::icalendar::{Component, Property};

const PRODID: &str = "-//Example Corp.//CalDAV Server//EN";

/// The deliveries of Appendix B: example.com users at once, example.net
/// users later, others unknown.
fn deliveries(address: &str, _: ItipMethod) -> Delivery {
    if address.ends_with("@example.com") {
        Delivery::Delivered
    } else if address.ends_with("@example.net") {
        Delivery::Pending
    } else {
        Delivery::Unknown
    }
}

fn owner(name: &str) -> Addresses {
    let domain = if name == "bernard" { "net" } else { "com" };
    Addresses::new([alloc::format!("mailto:{name}@example.{domain}")])
}

fn written(outcome: &Outcome) -> &Component {
    match &outcome.store {
        Store::Write(component) => component,
        other => panic!("{other:?}"),
    }
}

/// The `ATTENDEE` of `address` in the `at`th component of `calendar`.
fn attendee<'c>(calendar: &'c Component, at: usize, address: &str) -> &'c Property {
    calendar.components[at]
        .properties_named("ATTENDEE")
        .find(|p| same_address(&p.value, address))
        .unwrap()
}

/// `text` with `from` replaced by `to`, which it must hold.
fn edit(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from}");
    text.replace(from, to)
}

fn status(property: &Property) -> Option<String> {
    property
        .parameter_value("SCHEDULE-STATUS")
        .map(String::from)
}

fn put(owner: &Addresses, old: Option<&Component>, new: &str) -> Result<Outcome, SchedulingError> {
    let scheduler = Scheduler::new(owner, utc("20090602T185300Z"), PRODID);
    let mut budget = EvalBudget::DEFAULT;
    scheduler.put(old, &parse(new), &mut deliveries, &mut budget)
}

fn deliver(owner: &Addresses, copy: Option<&Component>, message: &Component) -> Outcome {
    let scheduler = Scheduler::new(owner, utc("20090602T190420Z"), PRODID);
    let mut budget = EvalBudget::DEFAULT;
    scheduler
        .deliver(copy, message, &mut deliveries, &mut budget)
        .unwrap()
}

/// B.1: Cyrus invites Wilfredo, Bernard and Mike.
fn b1() -> Outcome {
    put(&owner("cyrus"), None, B1_CREATE).unwrap()
}

#[test]
fn b1_organizer_invites() {
    let outcome = b1();
    assert!(outcome.schedule_tag_changes);
    let stored = written(&outcome);
    // The statuses of the example: delivered, pending, unknown; none for
    // the organizer.
    assert_eq!(
        status(attendee(stored, 0, "mailto:cyrus@example.com")),
        None
    );
    let expected = [
        ("mailto:wilfredo@example.com", "1.2"),
        ("mailto:bernard@example.net", "1.0"),
        ("mailto:mike@example.org", "3.7"),
    ];
    for (address, code) in expected {
        assert_eq!(status(attendee(stored, 0, address)).as_deref(), Some(code));
    }
    assert_eq!(
        stored.components[0].property("SEQUENCE").unwrap().value,
        "0"
    );
    // One REQUEST to the two that get it.
    assert_eq!(outcome.messages.len(), 1);
    let message = &outcome.messages[0];
    assert_eq!(message.method, ItipMethod::Request);
    assert_eq!(message.originator, "mailto:cyrus@example.com");
    assert_eq!(
        message.recipients,
        ["mailto:bernard@example.net", "mailto:wilfredo@example.com"]
    );
    let text = message.calendar.to_text().unwrap();
    assert!(text.contains("METHOD:REQUEST\r\n"), "{text}");
    assert!(text.contains(&alloc::format!("PRODID:{PRODID}")), "{text}");
    assert!(text.contains("DTSTAMP:20090602T185300Z"), "{text}");
    assert!(!text.contains("SCHEDULE-"), "{text}");
    assert_eq!(
        message.calendar.components[0]
            .properties_named("ATTENDEE")
            .count(),
        4
    );
}

#[test]
fn b2_b3_b4_attendee_accepts() {
    // B.2: the REQUEST reaches Wilfredo, whose server makes his copy.
    let request = b1().messages.remove(0).calendar;
    let wilfredo = owner("wilfredo");
    let created = deliver(&wilfredo, None, &request);
    assert!(created.schedule_tag_changes && created.messages.is_empty());
    let copy = written(&created).clone();
    assert!(copy.property("METHOD").is_none());
    assert_eq!(
        copy.components[0].property("UID").unwrap().value,
        "9263504FD3AD"
    );

    // B.3: Wilfredo accepts and sets an alarm.
    let unfolded = copy.to_text().unwrap().replace("\r\n ", "").replacen(
        "PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:wilfredo",
        "PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:wilfredo",
        1,
    );
    assert!(unfolded.contains("PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:wilfredo"));
    let accepted = unfolded.replace(
        "END:VEVENT",
        "BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\nDESCRIPTION:Reminder\r\n\
         END:VALARM\r\nEND:VEVENT",
    );
    let outcome = put(&wilfredo, Some(&copy), &accepted).unwrap();
    let stored = written(&outcome);
    let organizer = stored.components[0].property("ORGANIZER").unwrap();
    assert_eq!(status(organizer).as_deref(), Some("1.2"));
    assert_eq!(stored.components[0].components.len(), 1, "the alarm stays");
    assert_eq!(outcome.messages.len(), 1);
    let reply = &outcome.messages[0];
    assert_eq!(reply.method, ItipMethod::Reply);
    assert_eq!(reply.recipients, ["mailto:cyrus@example.com"]);
    assert_eq!(reply.originator, "mailto:wilfredo@example.com");
    let event = &reply.calendar.components[0];
    let attendees: Vec<&Property> = event.properties_named("ATTENDEE").collect();
    assert_eq!(attendees.len(), 1);
    assert_eq!(
        attendees[0]
            .parameters
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        ["CN", "PARTSTAT"]
    );
    assert_eq!(attendees[0].parameter_value("PARTSTAT"), Some("ACCEPTED"));
    assert_eq!(
        event.property("REQUEST-STATUS").unwrap().value,
        "2.0;Success"
    );
    assert!(event.components.is_empty(), "no VALARM in a REPLY");
    for name in [
        "UID",
        "SEQUENCE",
        "DTSTAMP",
        "DTSTART",
        "DTEND",
        "ORGANIZER",
    ] {
        assert!(event.property(name).is_some(), "{name}");
    }
    assert!(event.property("TRANSP").is_none());

    // B.4: the reply reaches Cyrus's copy; Bernard hears of it.
    let cyrus_copy = written(&b1()).clone();
    let processed = deliver(&owner("cyrus"), Some(&cyrus_copy), &reply.calendar);
    assert!(!processed.schedule_tag_changes);
    let updated = written(&processed);
    let w = attendee(updated, 0, "mailto:wilfredo@example.com");
    assert_eq!(w.parameter_value("PARTSTAT"), Some("ACCEPTED"));
    assert_eq!(status(w).as_deref(), Some("2.0"));
    assert_eq!(w.parameter_value("ROLE"), Some("REQ-PARTICIPANT"));
    let b = attendee(updated, 0, "mailto:bernard@example.net");
    assert_eq!(status(b).as_deref(), Some("1.0"));
    let m = attendee(updated, 0, "mailto:mike@example.org");
    assert_eq!(status(m).as_deref(), Some("3.7"));
    assert_eq!(processed.messages.len(), 1);
    assert_eq!(
        processed.messages[0].recipients,
        ["mailto:bernard@example.net"]
    );
    let forwarded = &processed.messages[0].calendar;
    assert_eq!(
        attendee(forwarded, 0, "mailto:wilfredo@example.com").parameter_value("PARTSTAT"),
        Some("ACCEPTED")
    );

    // Bernard's copy takes the forwarded status without a new schedule
    // tag (§3.2.10).
    let bernard = owner("bernard");
    let bernard_copy = written(&deliver(&bernard, None, &request)).clone();
    let update = deliver(&bernard, Some(&bernard_copy), forwarded);
    assert!(!update.schedule_tag_changes);

    // A reply without the organizer's copy is ignored (§4.2).
    let ignored = deliver(&owner("cyrus"), None, &reply.calendar);
    assert_eq!(ignored.store, Store::Keep);
}

#[test]
fn organizer_reschedules() {
    let stored = written(&b1()).clone();
    // Wilfredo had accepted.
    let text = stored.to_text().unwrap().replace("\r\n ", "").replace(
        "PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE;SCHEDULE-STATUS=1.2",
        "PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT;RSVP=TRUE;SCHEDULE-STATUS=1.2",
    );
    let accepted = parse(&text);
    assert_eq!(
        attendee(&accepted, 0, "mailto:wilfredo@example.com").parameter_value("PARTSTAT"),
        Some("ACCEPTED")
    );
    let cyrus = owner("cyrus");
    // The organizer's client sends the data back unchanged: no message,
    // the statuses stay.
    let same = put(&cyrus, Some(&accepted), &text).unwrap();
    assert!(same.messages.is_empty());
    assert_eq!(written(&same), &accepted);

    // A client that drops the statuses gets them back.
    let bare = B1_CREATE;
    let outcome = put(&cyrus, Some(&written(&b1()).clone()), bare).unwrap();
    assert!(outcome.messages.is_empty());
    assert_eq!(
        status(attendee(written(&outcome), 0, "mailto:mike@example.org")).as_deref(),
        Some("3.7")
    );

    // A new time: PARTSTATs reset, SEQUENCE raised, everyone told.
    let moved = text.replace("DTSTART:20090602T160000Z", "DTSTART:20090602T153000Z");
    let outcome = put(&cyrus, Some(&accepted), &moved).unwrap();
    let new = written(&outcome);
    assert_eq!(new.components[0].property("SEQUENCE").unwrap().value, "1");
    let w = attendee(new, 0, "mailto:wilfredo@example.com");
    assert_eq!(w.parameter_value("PARTSTAT"), Some("NEEDS-ACTION"));
    let c = attendee(new, 0, "mailto:cyrus@example.com");
    assert_eq!(c.parameter_value("PARTSTAT"), Some("ACCEPTED"));
    assert_eq!(outcome.messages.len(), 1);
    assert_eq!(outcome.messages[0].recipients.len(), 2);

    // A new SUMMARY: told, without reset or new SEQUENCE.
    let renamed = text.replace("SUMMARY:Lunch", "SUMMARY:Brunch");
    let outcome = put(&cyrus, Some(&accepted), &renamed).unwrap();
    let new = written(&outcome);
    assert_eq!(new.components[0].property("SEQUENCE").unwrap().value, "0");
    let w = attendee(new, 0, "mailto:wilfredo@example.com");
    assert_eq!(w.parameter_value("PARTSTAT"), Some("ACCEPTED"));
    assert_eq!(outcome.messages.len(), 1);

    // The organizer may not accept for Bernard (§3.2.1).
    let forged = text.replace(
        "PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE;SCHEDULE-STATUS=1.0",
        "PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT;RSVP=TRUE;SCHEDULE-STATUS=1.0",
    );
    assert_ne!(forged, text);
    assert_eq!(
        put(&cyrus, Some(&accepted), &forged),
        Err(SchedulingError::Precondition(
            ALLOWED_ORGANIZER_SCHEDULING_OBJECT_CHANGE
        ))
    );
}

#[test]
fn organizer_removes_attendees_and_the_event() {
    let stored = written(&b1()).clone();
    let text = stored.to_text().unwrap().replace("\r\n ", "");
    let cyrus = owner("cyrus");
    // Wilfredo uninvited: a CANCEL to him, a REQUEST to Bernard.
    let start = text.find("ATTENDEE;CN=Wilfredo").unwrap();
    let end = start + text[start..].find("\r\n").unwrap() + 2;
    let without = alloc::format!("{}{}", &text[..start], &text[end..]);
    let outcome = put(&cyrus, Some(&stored), &without).unwrap();
    let cancel = outcome
        .messages
        .iter()
        .find(|m| m.method == ItipMethod::Cancel)
        .unwrap();
    assert_eq!(cancel.recipients, ["mailto:wilfredo@example.com"]);
    let event = &cancel.calendar.components[0];
    assert_eq!(event.property("SEQUENCE").unwrap().value, "1");
    assert!(event.property("STATUS").is_none());
    assert_eq!(event.properties_named("ATTENDEE").count(), 1);
    assert_eq!(
        written(&outcome).components[0]
            .property("SEQUENCE")
            .unwrap()
            .value,
        "1"
    );
    let request = outcome
        .messages
        .iter()
        .find(|m| m.method == ItipMethod::Request)
        .unwrap();
    assert_eq!(request.recipients, ["mailto:bernard@example.net"]);

    // Bernard handled by his client from now on: a CANCEL, and no status.
    let client = edit(
        &text,
        "ATTENDEE;CN=Bernard",
        "ATTENDEE;SCHEDULE-AGENT=CLIENT;CN=Bernard",
    );
    let outcome = put(&cyrus, Some(&stored), &client).unwrap();
    // The others see no change: the scheduling parameters are not theirs.
    assert_eq!(outcome.messages.len(), 1);
    assert_eq!(outcome.messages[0].method, ItipMethod::Cancel);
    assert_eq!(
        outcome.messages[0].recipients,
        ["mailto:bernard@example.net"]
    );
    let b = attendee(written(&outcome), 0, "mailto:bernard@example.net");
    assert_eq!(
        status(b).as_deref(),
        Some("1.0"),
        "kept as the client sent it"
    );

    // The event removed: a CANCEL with STATUS:CANCELLED.
    let scheduler = Scheduler::new(&cyrus, utc("20090605T000000Z"), PRODID);
    let mut budget = EvalBudget::DEFAULT;
    let outcome = scheduler
        .delete(&stored, true, &mut deliveries, &mut budget)
        .unwrap();
    assert_eq!(outcome.store, Store::Delete);
    assert_eq!(outcome.messages.len(), 1);
    let cancel = &outcome.messages[0];
    assert_eq!(cancel.method, ItipMethod::Cancel);
    assert_eq!(cancel.recipients.len(), 2);
    let event = &cancel.calendar.components[0];
    assert_eq!(event.property("STATUS").unwrap().value, "CANCELLED");
    assert_eq!(event.property("SEQUENCE").unwrap().value, "1");
    assert!(event.property("DTSTART").is_some());

    // The CANCEL deletes Wilfredo's copy.
    let request = b1().messages.remove(0).calendar;
    let wilfredo = owner("wilfredo");
    let copy = written(&deliver(&wilfredo, None, &request)).clone();
    assert_eq!(
        deliver(&wilfredo, Some(&copy), &cancel.calendar).store,
        Store::Delete
    );
    assert_eq!(
        deliver(&wilfredo, None, &cancel.calendar).store,
        Store::Keep
    );
}

#[test]
fn force_send_and_agents() {
    let stored = written(&b1()).clone();
    let text = stored.to_text().unwrap().replace("\r\n ", "");
    let cyrus = owner("cyrus");
    let forced = edit(
        &text,
        "ATTENDEE;CN=Mike",
        "ATTENDEE;SCHEDULE-FORCE-SEND=REQUEST;CN=Mike",
    );
    let forced = edit(
        &forced,
        "ATTENDEE;CN=Wilfredo",
        "ATTENDEE;SCHEDULE-FORCE-SEND=X-LATER;CN=Wilfredo",
    );
    let outcome = put(&cyrus, Some(&stored), &forced).unwrap();
    // Mike is unknown: nothing sent, but the attempt is recorded.
    assert!(outcome.messages.is_empty());
    let new = written(&outcome);
    assert!(!new.to_text().unwrap().contains("FORCE-SEND"));
    let w = attendee(new, 0, "mailto:wilfredo@example.com");
    assert_eq!(status(w).as_deref(), Some("2.3"));
    let forced = edit(
        &text,
        "ATTENDEE;CN=Bernard",
        "ATTENDEE;SCHEDULE-FORCE-SEND=REQUEST;CN=Bernard",
    );
    let outcome = put(&cyrus, Some(&stored), &forced).unwrap();
    assert_eq!(outcome.messages.len(), 1);
    assert_eq!(
        outcome.messages[0].recipients,
        ["mailto:bernard@example.net"]
    );

    // An attendee with SCHEDULE-AGENT=NONE gets nothing, and no status.
    let none = B1_CREATE.replace(
        "ATTENDEE;CN=\"Mike",
        "ATTENDEE;SCHEDULE-AGENT=NONE;CN=\"Mike",
    );
    let outcome = put(&cyrus, None, &none).unwrap();
    assert_eq!(
        status(attendee(written(&outcome), 0, "mailto:mike@example.org")),
        None
    );

    // An organizer handled by the client: the attendee's changes send
    // nothing.
    let request = b1().messages.remove(0).calendar;
    let wilfredo = owner("wilfredo");
    let copy = written(&deliver(&wilfredo, None, &request)).clone();
    let text = copy.to_text().unwrap().replace("\r\n ", "");
    let client = edit(&text, "ORGANIZER;", "ORGANIZER;SCHEDULE-AGENT=CLIENT;").replace(
        "PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:wilfredo",
        "PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:wilfredo",
    );
    let outcome = put(&wilfredo, Some(&copy), &client).unwrap();
    assert!(outcome.messages.is_empty());
    // SCHEDULE-FORCE-SEND=REPLY sends the unchanged status.
    let forced = text.replace("ORGANIZER;", "ORGANIZER;SCHEDULE-FORCE-SEND=REPLY;");
    let outcome = put(&wilfredo, Some(&copy), &forced).unwrap();
    assert_eq!(outcome.messages.len(), 1);
    let reply = &outcome.messages[0].calendar.components[0];
    assert_eq!(
        reply
            .property("ATTENDEE")
            .unwrap()
            .parameter_value("PARTSTAT"),
        Some("NEEDS-ACTION")
    );
    // Changing the organizer is not the attendee's to do.
    let other = edit(
        &text,
        "ORGANIZER;CN=Cyrus Daboo:mailto:cyrus@",
        "ORGANIZER;CN=Cyrus Daboo:mailto:boss@",
    );
    assert_eq!(
        put(&wilfredo, Some(&copy), &other),
        Err(SchedulingError::Precondition(
            ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE
        ))
    );
}

#[test]
fn attendee_removes_the_event() {
    let request = b1().messages.remove(0).calendar;
    let wilfredo = owner("wilfredo");
    let copy = written(&deliver(&wilfredo, None, &request)).clone();
    let scheduler = Scheduler::new(&wilfredo, utc("20090603T000000Z"), PRODID);
    let mut budget = EvalBudget::DEFAULT;
    // Schedule-Reply: T, or none: a DECLINED reply (§8.1).
    let outcome = scheduler
        .delete(&copy, true, &mut deliveries, &mut budget)
        .unwrap();
    assert_eq!(outcome.messages.len(), 1);
    let reply = &outcome.messages[0].calendar.components[0];
    assert_eq!(
        reply
            .property("ATTENDEE")
            .unwrap()
            .parameter_value("PARTSTAT"),
        Some("DECLINED")
    );
    // Schedule-Reply: F: nothing.
    let outcome = scheduler
        .delete(&copy, false, &mut deliveries, &mut budget)
        .unwrap();
    assert!(outcome.messages.is_empty());
    assert_eq!(outcome.store, Store::Delete);
    // Already declined: nothing.
    let declined = copy.to_text().unwrap().replace("\r\n ", "").replace(
        "PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:wilfredo",
        "PARTSTAT=DECLINED;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:wilfredo",
    );
    let outcome = scheduler
        .delete(&parse(&declined), true, &mut deliveries, &mut budget)
        .unwrap();
    assert!(outcome.messages.is_empty());
}

/// Bernard's copy of the daily event of B.7, with `extra` in the master
/// and the override `override_` after it.
fn b7(extra: &str, override_: &str) -> String {
    calendar(&alloc::format!("{MONTREAL}{}{override_}", b7_master(extra)))
}

#[test]
fn b7_b8_attendee_declines_instances() {
    let bernard = owner("bernard");
    let copy = parse(&b7("", ""));
    // B.7: an override declines the second instance.
    let outcome = put(&bernard, Some(&copy), &b7("", &b7_override("DECLINED"))).unwrap();
    assert_eq!(outcome.messages.len(), 1);
    let reply = &outcome.messages[0];
    assert_eq!(reply.method, ItipMethod::Reply);
    assert_eq!(reply.calendar.components[0].name, "VTIMEZONE");
    let event = &reply.calendar.components[1];
    assert_eq!(
        event.property("RECURRENCE-ID").unwrap().value,
        "20090602T150000"
    );
    assert_eq!(
        event
            .property("ATTENDEE")
            .unwrap()
            .parameter_value("PARTSTAT"),
        Some("DECLINED")
    );
    assert_eq!(
        reply.calendar.components.len(),
        2,
        "the master is unchanged"
    );
    // The delivery is recorded on the ORGANIZERs.
    let stored = written(&outcome);
    for at in [1, 2] {
        let organizer = stored.components[at].property("ORGANIZER").unwrap();
        assert_eq!(status(organizer).as_deref(), Some("1.2"));
    }

    // B.8: an EXDATE declines the third.
    let before = parse(&b7("", &b7_override("DECLINED")));
    let after = b7(
        "EXDATE;TZID=America/Montreal:20090603T150000\r\n",
        &b7_override("DECLINED"),
    );
    let outcome = put(&bernard, Some(&before), &after).unwrap();
    let event = &outcome.messages[0].calendar.components[1];
    let id = event.property("RECURRENCE-ID").unwrap();
    assert_eq!(id.value, "20090603T150000");
    assert_eq!(id.parameter_value("TZID"), Some("America/Montreal"));
    assert_eq!(event.property("DTSTART").unwrap().value, "20090603T150000");
    let end = event.property("DTEND").unwrap();
    assert_eq!(end.value, "20090603T160000");
    assert_eq!(end.parameter_value("TZID"), Some("America/Montreal"));
    assert_eq!(
        event
            .property("ATTENDEE")
            .unwrap()
            .parameter_value("PARTSTAT"),
        Some("DECLINED")
    );

    // The reply of B.7 reaches Cyrus, whose object has no override: the
    // server makes one.
    let cyrus = owner("cyrus");
    let organizer_copy = parse(&b7("", ""));
    let reply = &put(&bernard, Some(&copy), &b7("", &b7_override("DECLINED")))
        .unwrap()
        .messages[0]
        .calendar;
    let processed = deliver(&cyrus, Some(&organizer_copy), reply);
    let updated = written(&processed);
    assert_eq!(updated.components.len(), 3);
    let made = &updated.components[2];
    assert_eq!(
        made.property("RECURRENCE-ID").unwrap().value,
        "20090602T150000"
    );
    assert!(made.property("RRULE").is_none());
    assert_eq!(made.property("DTEND").unwrap().value, "20090602T160000");
    assert_eq!(
        attendee(updated, 2, "mailto:bernard@example.net").parameter_value("PARTSTAT"),
        Some("DECLINED")
    );
    assert_eq!(
        attendee(updated, 1, "mailto:bernard@example.net").parameter_value("PARTSTAT"),
        Some("ACCEPTED")
    );
}

#[test]
fn organizer_changes_instances() {
    let cyrus = owner("cyrus");
    let old = parse(&b7("", ""));
    // An EXDATE: a CANCEL of that instance only.
    let new = b7("EXDATE;TZID=America/Montreal:20090604T150000\r\n", "");
    let outcome = put(&cyrus, Some(&old), &new).unwrap();
    assert_eq!(outcome.messages.len(), 1);
    let cancel = &outcome.messages[0];
    assert_eq!(cancel.method, ItipMethod::Cancel);
    let event = &cancel.calendar.components[1];
    assert_eq!(
        event.property("RECURRENCE-ID").unwrap().value,
        "20090604T150000"
    );
    assert_eq!(event.property("SEQUENCE").unwrap().value, "1");
    assert!(event.property("STATUS").is_none());
    assert_eq!(
        written(&outcome).components[1]
            .property("SEQUENCE")
            .unwrap()
            .value,
        "1"
    );
    // The CANCEL removes the instance from Bernard's copy.
    let bernard = owner("bernard");
    let cancelled = b7_override("ACCEPTED").replace("20090602T", "20090604T");
    let with = parse(&b7("", &cancelled));
    let outcome = deliver(&bernard, Some(&with), &cancel.calendar);
    let updated = written(&outcome);
    assert_eq!(updated.components.len(), 2);
    assert!(updated.components[1].property("EXDATE").is_some());

    // An instance for Wilfredo alone: he gets only that override; Bernard
    // gets the master that excludes it.
    let one_off = b7_override("ACCEPTED").replace(
        "ATTENDEE;CN=\"Bernard Desruisseaux\";CUTYPE=INDIVIDUAL;PARTSTAT=\r\n \
         ACCEPTED;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:bernard@example.net",
        "ATTENDEE;CN=\"Wilfredo\";PARTSTAT=NEEDS-ACTION:mailto:wilfredo@example.com",
    );
    assert!(one_off.contains("wilfredo"));
    let outcome = put(&cyrus, Some(&old), &b7("", &one_off)).unwrap();
    let to = |who: &str| {
        outcome
            .messages
            .iter()
            .find(|m| m.recipients.iter().any(|r| r.contains(who)))
            .unwrap()
    };
    let w = to("wilfredo");
    assert_eq!(w.method, ItipMethod::Request);
    assert_eq!(w.calendar.components.len(), 2);
    assert!(w.calendar.components[1].property("RECURRENCE-ID").is_some());
    let b = to("bernard");
    assert_eq!(b.method, ItipMethod::Cancel, "only an instance went");
    assert_eq!(
        b.calendar.components[1]
            .property("RECURRENCE-ID")
            .unwrap()
            .value,
        "20090602T150000"
    );
}

#[test]
fn deliveries_keep_the_attendee_state() {
    let bernard = owner("bernard");
    let alarm =
        "BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\nDESCRIPTION:x\r\nEND:VALARM\r\n";
    let copy = parse(&b7(alarm, ""));
    // The organizer's REQUEST has NEEDS-ACTION for Bernard and a new
    // summary, without a reschedule: his ACCEPTED and alarm stay.
    let request = b7("", "")
        .replace(
            "BEGIN:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\n",
        )
        .replace(
            "PARTSTAT=\r\n ACCEPTED;ROLE",
            "PARTSTAT=\r\n NEEDS-ACTION;ROLE",
        )
        .replace("SUMMARY:Review Internet-Draft", "SUMMARY:Review RFC");
    let outcome = deliver(&bernard, Some(&copy), &parse(&request));
    assert!(outcome.schedule_tag_changes);
    let updated = written(&outcome);
    let b = attendee(updated, 1, "mailto:bernard@example.net");
    assert_eq!(b.parameter_value("PARTSTAT"), Some("ACCEPTED"));
    assert!(
        updated.components[1]
            .components
            .iter()
            .any(|c| c.name == "VALARM")
    );
    // A reschedule takes the organizer's NEEDS-ACTION.
    let moved = request.replace(
        "DTSTART;TZID=America/Montreal:20090601T150000",
        "DTSTART;TZID=America/Montreal:20090601T140000",
    );
    let outcome = deliver(&bernard, Some(&copy), &parse(&moved));
    let b = attendee(written(&outcome), 1, "mailto:bernard@example.net");
    assert_eq!(b.parameter_value("PARTSTAT"), Some("NEEDS-ACTION"));
    // A message about another organizer's event is refused.
    let spoof = request.replace(
        "ORGANIZER;CN=\"Cyrus Daboo\":mailto:cyrus@",
        "ORGANIZER:mailto:eve@",
    );
    let scheduler = Scheduler::new(&bernard, utc("20090602T190420Z"), PRODID);
    let mut budget = EvalBudget::DEFAULT;
    assert_eq!(
        scheduler.deliver(Some(&copy), &parse(&spoof), &mut deliveries, &mut budget),
        Err(SchedulingError::Precondition(VALID_SCHEDULING_MESSAGE))
    );
    let no_method = b7("", "");
    assert!(
        scheduler
            .deliver(
                Some(&copy),
                &parse(&no_method),
                &mut deliveries,
                &mut budget
            )
            .is_err()
    );
}

#[test]
fn schedule_tag_merge_and_attendee_rules() {
    let cyrus = owner("cyrus");
    let stored = written(&b1()).clone();
    let replied = stored.to_text().unwrap().replace("\r\n ", "").replace(
        "PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE;SCHEDULE-STATUS=1.2",
        "PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT;RSVP=TRUE;SCHEDULE-STATUS=2.0",
    );
    let replied = parse(&replied);
    // A client with the copy of B.1 changes the summary (§3.2.10.1).
    let stale = B1_CREATE.replace("SUMMARY:Lunch", "SUMMARY:Lunch at noon");
    let merged =
        merge_attendee_changes(&replied, &parse(&stale), &cyrus, &mut EvalBudget::default())
            .unwrap();
    let w = attendee(&merged, 0, "mailto:wilfredo@example.com");
    assert_eq!(w.parameter_value("PARTSTAT"), Some("ACCEPTED"));
    assert_eq!(
        merged.components[0].property("SUMMARY").unwrap().value,
        "Lunch at noon"
    );
    let outcome = put(&cyrus, Some(&replied), &merged.to_text().unwrap()).unwrap();
    assert_eq!(outcome.messages.len(), 1);
    // Without the merge, the stale NEEDS-ACTION is taken as the
    // organizer's choice to ask again.
    let outcome = put(&cyrus, Some(&replied), &stale).unwrap();
    let w = attendee(written(&outcome), 0, "mailto:wilfredo@example.com");
    assert_eq!(w.parameter_value("PARTSTAT"), Some("NEEDS-ACTION"));

    // §3.2.2.1: what an attendee may change.
    let bernard = owner("bernard");
    let mut budget = EvalBudget::DEFAULT;
    let old = parse(&b7("", ""));
    let allowed = parse(&b7(
        "EXDATE;TZID=America/Montreal:20090603T150000\r\nX-APPLE-THING:1\r\n",
        &b7_override("DECLINED"),
    ));
    assert_eq!(
        attendee_change_allowed(&old, &allowed, &bernard, &mut budget),
        Ok(())
    );
    let renamed = parse(&b7("", "").replace("SUMMARY:Review", "SUMMARY:Skip"));
    assert_eq!(
        attendee_change_allowed(&old, &renamed, &bernard, &mut budget),
        Err(SchedulingError::Precondition(
            ALLOWED_ATTENDEE_SCHEDULING_OBJECT_CHANGE
        ))
    );
    let other = parse(&b7("", "").replace("PARTSTAT=ACCEPTED:", "PARTSTAT=DECLINED:"));
    assert!(attendee_change_allowed(&old, &other, &bernard, &mut budget).is_err());
}

/// A meeting with `attendees` attendees and `overrides` overrides, each
/// override with one attendee of its own.
fn big(attendees: usize, overrides: usize) -> String {
    let mut text = String::from(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:big\r\n\
         DTSTAMP:20090601T000000Z\r\nDTSTART:20090601T100000Z\r\nDURATION:PT1H\r\n\
         RRULE:FREQ=DAILY\r\nORGANIZER:mailto:cyrus@example.com\r\n",
    );
    for i in 0..attendees {
        text.push_str(&alloc::format!("ATTENDEE:mailto:a{i}@example.com\r\n"));
    }
    text.push_str("END:VEVENT\r\n");
    for i in 0..overrides {
        let day = utc("20090601T100000Z").seconds() + 86_400 * (i as i64 + 1);
        let day = crate::icalendar::LocalDateTime::from_seconds(day).unwrap();
        text.push_str(&alloc::format!(
            "BEGIN:VEVENT\r\nUID:big\r\nDTSTAMP:20090601T000000Z\r\n\
             RECURRENCE-ID:{day}Z\r\nDTSTART:{day}Z\r\nDURATION:PT1H\r\n\
             ORGANIZER:mailto:cyrus@example.com\r\nATTENDEE:mailto:o{i}@example.com\r\n\
             END:VEVENT\r\n"
        ));
    }
    text.push_str("END:VCALENDAR\r\n");
    text
}

#[test]
fn hostile_objects_finish_fast() {
    let cyrus = owner("cyrus");
    // 10 000 attendees: refused at once.
    assert_eq!(
        put(&cyrus, None, &big(10_000, 0)),
        Err(SchedulingError::Precondition(
            crate::caldav::condition::MAX_ATTENDEES_PER_INSTANCE
        ))
    );
    // 5000 overrides: refused.
    assert_eq!(
        put(&cyrus, None, &big(1, 5000)),
        Err(SchedulingError::Precondition(
            crate::caldav::condition::MAX_INSTANCES
        ))
    );
    // At the limits: 1000 attendees in one message; 999 overrides, each
    // with its own attendee, in one message each, within the budget.
    let outcome = put(&cyrus, None, &big(1000, 0)).unwrap();
    assert_eq!(outcome.messages.len(), 1);
    assert_eq!(outcome.messages[0].recipients.len(), 1000);
    let outcome = put(&cyrus, None, &big(2, 999)).unwrap();
    assert_eq!(outcome.messages.len(), 1000);
    // Every one of 999 overrides changed, for 1000 attendees each: the
    // budget runs out rather than the memory.
    let old = parse(&big(1000, 0));
    let scheduler = Scheduler::new(&cyrus, utc("20090602T185300Z"), PRODID);
    let mut budget = EvalBudget::DEFAULT.with_output(16 << 10);
    let changed = big(1000, 0).replace("DURATION:PT1H", "DURATION:PT2H");
    assert_eq!(
        scheduler.put(Some(&old), &parse(&changed), &mut deliveries, &mut budget),
        Err(SchedulingError::Exhausted)
    );
}
