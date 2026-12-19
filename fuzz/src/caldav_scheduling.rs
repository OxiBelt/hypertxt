//! `caldav_scheduling`: the header fields, busy time requests and
//! implicit scheduling of CalDAV scheduling (RFC 6638).
//!
//! A flags byte, an owner byte, a budget byte and a delivery byte come
//! first, then two field values (8-bit lengths), a stored calendar object
//! (16-bit length) and a new one. `Schedule-Tag`, `If-Schedule-Tag-Match`
//! and `Schedule-Reply` values that parse write back to values that parse
//! equal, and a tag list matches its own first tag. A busy time request
//! has unique attendees and a range that ends after it starts; its reply
//! from the stored object's busy time, written and read back, is a
//! `REPLY`. A [`Scheduler`] of the owner (some of four addresses) puts the
//! new object over the stored one, within a small [`EvalBudget`]: what
//! it stores and the messages it sends are written and read back
//! unchanged; each message's `METHOD` is its method; its recipients are
//! not the owner and are those the resolver delivers to. The first
//! messages are delivered to their first recipients, into no copy and
//! then into the copy made. The removal of the stored object fails only
//! for the budget.

use whitetext_core::caldav::EvalBudget;
use whitetext_core::caldav_scheduling::{
    Addresses, Delivery, FreeBusyRequest, ItipMethod, Limits, ScheduleResponse, ScheduleTag,
    Scheduler, SchedulingError, SchedulingMessage, Store, TagMatch, address_key,
    attendee_change_allowed, check_if_schedule_tag_match, classify, if_schedule_tag_match_value,
    merge_attendee_changes, parse_if_schedule_tag_match, parse_schedule_reply,
    schedule_reply_value,
};
use whitetext_core::icalendar::{self, Component, LocalDateTime, Timezones};
use whitetext_core::webdav::xml::Limits as XmlLimits;

use crate::input::Input;

/// The calendar user addresses of the server, as in RFC 6638 Appendix B.
const ADDRESSES: [&str; 4] = [
    "mailto:cyrus@example.com",
    "mailto:wilfredo@example.com",
    "mailto:bernard@example.net",
    "mailto:mike@example.org",
];
const PRODID: &str = "-//whitetext//fuzz//EN";
/// The most messages, and recipients of each, delivered.
const MAX_DELIVERED: usize = 2;

/// The `caldav_scheduling` fuzz target.
pub fn caldav_scheduling(data: &[u8]) {
    let mut input = Input::new(data);
    let flags = input.byte();
    let owner_bits = input.byte();
    let budget = eval_budget(input.byte());
    let deliveries = input.byte();
    headers(input.short_field(), input.short_field());
    let old_text = input.field();
    let new_text = input.rest();
    let parse = |text: &[u8]| Component::parse(text, &icalendar::Limits::DEFAULT).ok();
    let old = parse(old_text).filter(|_| flags & 1 != 0);
    let limits = if flags & 4 != 0 {
        Limits::DEFAULT
            .with_max_attendees(3)
            .with_max_components(3)
            .with_max_instances_per_change(2)
    } else {
        Limits::DEFAULT
    };
    free_busy(new_text, old.as_ref(), &limits, budget);
    let Some(new) = parse(new_text) else { return };
    let owner = Addresses::new(
        ADDRESSES
            .iter()
            .enumerate()
            .filter(|(i, _)| owner_bits >> i & 1 != 0 || owner_bits & 0x0f == 0 && *i == 0)
            .map(|(_, a)| *a),
    );
    let now = LocalDateTime::from_seconds(1_700_000_000).expect("a time");
    let scheduler = Scheduler::new(&owner, now, PRODID).with_limits(limits);
    let mut spent = budget;
    let _ = classify(&new, &owner, &limits, &mut spent);
    if let Some(old) = &old {
        let mut spent = budget;
        let _ = attendee_change_allowed(old, &new, &owner, &mut spent);
        let mut spent = budget;
        if let Ok(merged) = merge_attendee_changes(old, &new, &owner, &mut spent) {
            round_trip(&merged);
        }
        let mut spent = budget;
        let mut resolver = Recorder::new(deliveries);
        match scheduler.delete(old, flags & 2 != 0, &mut resolver, &mut spent) {
            Ok(outcome) => {
                assert_eq!(outcome.store, Store::Delete);
                messages(&outcome.messages, &owner, &resolver);
            }
            Err(error) => assert_eq!(error, SchedulingError::Exhausted),
        }
    }
    let mut spent = budget;
    let mut resolver = Recorder::new(deliveries);
    let Ok(outcome) = scheduler.put(old.as_ref(), &new, &mut resolver, &mut spent) else {
        return;
    };
    assert!(spent.remaining().max_steps <= budget.remaining().max_steps);
    if let Store::Write(stored) = &outcome.store {
        round_trip(stored);
    }
    messages(&outcome.messages, &owner, &resolver);
    deliver(&outcome.messages, now, &limits, budget, deliveries);
}

/// A budget of at most 1000 instances, 50 000 to 400 000 steps and
/// 128 KiB to 1 MiB of output.
fn eval_budget(selector: u8) -> EvalBudget {
    let budget = icalendar::Budget {
        max_instances: (usize::from(selector & 0x0f) + 1) * 64,
        max_steps: 50_000 << (selector >> 4 & 3),
    };
    EvalBudget::new(budget).with_output(128 << 10 << (selector >> 6 & 3))
}

/// Checks the header field values.
fn headers(tag: &[u8], tags: &[u8]) {
    if let Ok(tag) = ScheduleTag::parse(tag) {
        let text = tag.to_string();
        assert_eq!(ScheduleTag::parse(text.as_bytes()).as_ref(), Ok(&tag));
        assert_eq!(ScheduleTag::new(tag.as_str()).as_ref(), Ok(&tag));
    }
    if let Ok(list) = parse_if_schedule_tag_match(tags) {
        assert!(!list.is_empty());
        let text = if_schedule_tag_match_value(&list);
        assert_eq!(
            parse_if_schedule_tag_match(text.as_bytes()).as_ref(),
            Ok(&list)
        );
        assert_eq!(
            check_if_schedule_tag_match(Some(tags), list.first()),
            Ok(TagMatch::Matched)
        );
    }
    for value in [tag, tags] {
        if let Ok(reply) = parse_schedule_reply(value) {
            let text = schedule_reply_value(reply);
            assert_eq!(parse_schedule_reply(text.as_bytes()), Ok(reply));
        }
    }
}

/// Reads `body` as a busy time request and answers it from `stored`.
fn free_busy(body: &[u8], stored: Option<&Component>, limits: &Limits, budget: EvalBudget) {
    let parse_limits = icalendar::Limits::DEFAULT;
    let Ok(request) = FreeBusyRequest::parse(body, &parse_limits, limits) else {
        return;
    };
    assert!(!request.attendees.is_empty());
    assert!(request.attendees.len() <= limits.max_attendees);
    let mut keys: Vec<String> = request
        .attendees
        .iter()
        .map(|a| address_key(&a.value))
        .collect();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), request.attendees.len());
    let range = request.range.to_range();
    assert!(range.start < range.end);
    let zones = Timezones::new();
    let objects = stored.map(|s| (s, &zones, Default::default()));
    let mut spent = budget;
    let Ok(busy) = request.busy_time(objects, &mut spent) else {
        return;
    };
    let attendee = &request.attendees[0];
    let reply = request.reply(attendee, &busy, PRODID, request.dtstamp);
    round_trip(&reply);
    let method = reply.property("METHOD").map(|p| p.value.as_str());
    assert_eq!(method, Some(ItipMethod::Reply.as_str()));
    let response = ScheduleResponse {
        responses: vec![request.response(attendee, Ok(&busy), PRODID, request.dtstamp)],
    };
    let document = response
        .to_element()
        .to_document()
        .expect("a response is written");
    let again = ScheduleResponse::parse(document.as_bytes(), &XmlLimits::DEFAULT);
    assert_eq!(again.as_ref(), Ok(&response), "{document}");
}

/// Writes `component` and reads it back.
fn round_trip(component: &Component) {
    let text = component.to_text().expect("a component is written");
    let again = Component::parse(text.as_bytes(), &icalendar::Limits::DEFAULT)
        .expect("a written component reads back");
    assert_eq!(&again, component, "{text}");
}

/// A resolver that delivers by the bits of a byte and records its
/// answers.
struct Recorder {
    bits: u8,
    answers: Vec<(String, ItipMethod, Delivery)>,
}

impl Recorder {
    fn new(bits: u8) -> Self {
        Self {
            bits,
            answers: Vec::new(),
        }
    }
}

impl whitetext_core::caldav_scheduling::Resolver for Recorder {
    fn delivery(&mut self, recipient: &str, method: ItipMethod) -> Delivery {
        const ALL: [Delivery; 4] = [
            Delivery::Delivered,
            Delivery::Pending,
            Delivery::NoPrivilege,
            Delivery::Unavailable,
        ];
        let known = ADDRESSES.iter().position(|a| *a == address_key(recipient));
        let delivery = match known {
            Some(i) => ALL[usize::from(self.bits >> (2 * i) & 3)],
            None => Delivery::Unknown,
        };
        self.answers
            .push((String::from(recipient), method, delivery));
        delivery
    }
}

/// Checks the messages of an outcome.
fn messages(messages: &[SchedulingMessage], owner: &Addresses, resolver: &Recorder) {
    for message in messages {
        let method = message
            .calendar
            .property("METHOD")
            .map(|p| p.value.as_str());
        assert_eq!(method, Some(message.method.as_str()));
        for recipient in &message.recipients {
            assert!(!owner.contains(recipient), "{recipient} is the owner");
            let sent = resolver
                .answers
                .iter()
                .any(|(r, m, d)| r == recipient && *m == message.method && d.is_sent());
            assert!(sent, "{recipient} was not delivered to");
        }
        round_trip(&message.calendar);
    }
}

/// Delivers the first messages to their first recipients.
fn deliver(
    messages: &[SchedulingMessage],
    now: LocalDateTime,
    limits: &Limits,
    budget: EvalBudget,
    deliveries: u8,
) {
    for message in messages.iter().take(MAX_DELIVERED) {
        for recipient in message.recipients.iter().take(MAX_DELIVERED) {
            let owner = Addresses::new([recipient.as_str()]);
            let scheduler = Scheduler::new(&owner, now, PRODID).with_limits(*limits);
            let mut spent = budget;
            let mut resolver = Recorder::new(deliveries);
            let Ok(outcome) = scheduler.deliver(None, &message.calendar, &mut resolver, &mut spent)
            else {
                continue;
            };
            let Store::Write(copy) = &outcome.store else {
                continue;
            };
            round_trip(copy);
            let mut spent = budget;
            if let Ok(again) =
                scheduler.deliver(Some(copy), &message.calendar, &mut resolver, &mut spent)
                && let Store::Write(stored) = &again.store
            {
                round_trip(stored);
            }
        }
    }
}
