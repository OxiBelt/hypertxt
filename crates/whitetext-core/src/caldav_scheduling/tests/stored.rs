//! What an attendee's change stores back (the overrides it removes, the
//! zones they name) within the limits, the zones read within the
//! budget, and replies read in the organizer's zones.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::super::fixtures::MONTREAL;
use super::super::*;
use super::{parse, utc};
use crate::caldav::EvalBudget;
use crate::caldav::condition::MAX_INSTANCES;
use crate::icalendar::{Budget, Component, InvalidValue, Timezones};

const ORG: &str = "mailto:org@x.com";
const A: &str = "mailto:a@x.com";

fn delivered(_: &str, _: ItipMethod) -> Delivery {
    Delivery::Delivered
}

fn written(outcome: Outcome) -> Component {
    match outcome.store {
        Store::Write(component) => component,
        other => panic!("{other:?}"),
    }
}

/// The copies of the organizer and of `A`, kept in step by delivering
/// every message at once.
struct World {
    copies: BTreeMap<String, Component>,
}

impl World {
    fn new() -> Self {
        Self {
            copies: BTreeMap::new(),
        }
    }

    fn put(&mut self, who: &str, new: &Component) -> Result<Component, SchedulingError> {
        let owner = Addresses::new([who]);
        let s = Scheduler::new(&owner, utc("20090601T000000Z"), "p");
        let old = self.copies.get(who).cloned();
        let out = s.put(
            old.as_ref(),
            new,
            &mut delivered,
            &mut EvalBudget::default(),
        )?;
        let stored = match &out.store {
            Store::Write(component) => component.clone(),
            other => panic!("{other:?}"),
        };
        self.copies.insert(String::from(who), stored.clone());
        self.route(out.messages);
        Ok(stored)
    }

    fn route(&mut self, mut queue: Vec<SchedulingMessage>) {
        while let Some(message) = queue.pop() {
            for recipient in &message.recipients {
                let owner = Addresses::new([recipient.as_str()]);
                let s = Scheduler::new(&owner, utc("20090601T000001Z"), "p");
                let copy = self.copies.get(recipient.as_str()).cloned();
                let out = s
                    .deliver(
                        copy.as_ref(),
                        &message.calendar,
                        &mut delivered,
                        &mut EvalBudget::default(),
                    )
                    .unwrap();
                match out.store {
                    Store::Write(c) => {
                        self.copies.insert(recipient.clone(), c);
                    }
                    Store::Delete => {
                        self.copies.remove(recipient.as_str());
                    }
                    Store::Keep => {}
                }
                queue.extend(out.messages);
            }
        }
    }
}

/// A daily series of ten at 15:00 in Montreal, with A invited, and
/// overrides of the days `overrides` moved to 17:00.
fn series(overrides: &[u32]) -> Component {
    let mut text = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\n{MONTREAL}BEGIN:VEVENT\r\n\
         UID:e1\r\nDTSTAMP:20090601T000000Z\r\n\
         DTSTART;TZID=America/Montreal:20090601T150000\r\n\
         DTEND;TZID=America/Montreal:20090601T160000\r\n\
         RRULE:FREQ=DAILY;COUNT=10\r\nSUMMARY:s\r\nORGANIZER:{ORG}\r\n\
         ATTENDEE;PARTSTAT=ACCEPTED:{ORG}\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:{A}\r\n\
         END:VEVENT\r\n"
    );
    for day in overrides {
        text.push_str(&format!(
            "BEGIN:VEVENT\r\nUID:e1\r\nDTSTAMP:20090601T000000Z\r\n\
             RECURRENCE-ID;TZID=America/Montreal:200906{day:02}T150000\r\n\
             DTSTART;TZID=America/Montreal:200906{day:02}T170000\r\n\
             DTEND;TZID=America/Montreal:200906{day:02}T180000\r\n\
             SUMMARY:moved\r\nORGANIZER:{ORG}\r\n\
             ATTENDEE;PARTSTAT=ACCEPTED:{ORG}\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:{A}\r\n\
             END:VEVENT\r\n"
        ));
    }
    text.push_str("END:VCALENDAR\r\n");
    parse(&text)
}

/// `text` without its overrides.
fn masters_only(text: &str) -> String {
    text.split_inclusive("END:VEVENT\r\n")
        .filter(|block| !block.contains("RECURRENCE-ID"))
        .collect()
}

fn partstat_of(calendar: &Component, day: Option<&str>, who: &str) -> Option<String> {
    let component = calendar.components.iter().find(|c| {
        c.name == "VEVENT"
            && match day {
                None => c.property("RECURRENCE-ID").is_none(),
                Some(d) => c
                    .property("RECURRENCE-ID")
                    .is_some_and(|p| p.value.contains(d)),
            }
    })?;
    let attendee = component
        .properties_named("ATTENDEE")
        .find(|p| p.value == who)?;
    Some(partstat(attendee))
}

/// An attendee's client drops the organizer's three overrides and adds
/// three of its own: stored back, the organizer's would take the object
/// past `max_components`, so the change is refused rather than stored
/// past the limit that every later change, delivery and removal indexes
/// it with.
#[test]
fn restored_overrides_count_against_the_component_limit() {
    let limits = Limits::DEFAULT.with_max_components(5);
    let (org, a) = (Addresses::new([ORG]), Addresses::new([A]));
    let org_object = series(&[2, 3, 4]);
    let so = Scheduler::new(&org, utc("20090601T000000Z"), "p").with_limits(limits);
    let out = so
        .put(
            None,
            &org_object,
            &mut delivered,
            &mut EvalBudget::default(),
        )
        .unwrap();
    let sa = Scheduler::new(&a, utc("20090601T000010Z"), "p").with_limits(limits);
    let request = &out.messages[0].calendar;
    let copy = written(
        sa.deliver(None, request, &mut delivered, &mut EvalBudget::default())
            .unwrap(),
    );
    let mut text = masters_only(&copy.to_text().unwrap());
    for day in [6u32, 7, 8] {
        text = text.replace(
            "END:VCALENDAR",
            &format!(
                "BEGIN:VEVENT\r\nUID:e1\r\nDTSTAMP:20090601T000000Z\r\n\
                 RECURRENCE-ID;TZID=America/Montreal:200906{day:02}T150000\r\n\
                 DTSTART;TZID=America/Montreal:200906{day:02}T150000\r\n\
                 DTEND;TZID=America/Montreal:200906{day:02}T160000\r\n\
                 SUMMARY:s\r\nORGANIZER:{ORG}\r\n\
                 ATTENDEE;PARTSTAT=ACCEPTED:{ORG}\r\nATTENDEE;PARTSTAT=DECLINED:{A}\r\n\
                 END:VEVENT\r\nEND:VCALENDAR"
            ),
        );
    }
    let swapped = parse(&text);
    let refused = sa.put(
        Some(&copy),
        &swapped,
        &mut delivered,
        &mut EvalBudget::default(),
    );
    assert_eq!(refused, Err(SchedulingError::Precondition(MAX_INSTANCES)));
    // Within the limit, the same change stores the removed overrides back.
    let wide = Scheduler::new(&a, utc("20090601T000010Z"), "p");
    let stored = written(
        wide.put(
            Some(&copy),
            &swapped,
            &mut delivered,
            &mut EvalBudget::default(),
        )
        .unwrap(),
    );
    let count = stored
        .components
        .iter()
        .filter(|c| c.name == "VEVENT")
        .count();
    assert_eq!(count, 7);
}

/// A stored object past limits lowered since it was stored is removed,
/// without messages, rather than kept for ever.
#[test]
fn removal_past_the_limits_is_never_refused() {
    let mut world = World::new();
    world.put(ORG, &series(&[2, 3, 4])).unwrap();
    let copy = world.copies[A].clone();
    let a = Addresses::new([A]);
    let tight = Limits::DEFAULT.with_max_components(2);
    let sa = Scheduler::new(&a, utc("20090601T000010Z"), "p").with_limits(tight);
    let out = sa
        .delete(&copy, true, &mut delivered, &mut EvalBudget::default())
        .unwrap();
    assert_eq!(out.store, Store::Delete);
    assert!(out.messages.is_empty());
    // Within the limits, the removal declines to the organizer.
    let sa = Scheduler::new(&a, utc("20090601T000010Z"), "p");
    let out = sa
        .delete(&copy, true, &mut delivered, &mut EvalBudget::default())
        .unwrap();
    assert_eq!(out.messages.len(), 1);
    // A budget that runs out still fails.
    let mut none = EvalBudget::new(Budget {
        max_steps: 0,
        ..Budget::DEFAULT
    });
    let out = sa.delete(&copy, true, &mut delivered, &mut none);
    assert_eq!(out, Err(SchedulingError::Exhausted));
}

/// A calendar with `zones` `VTIMEZONE`s, each with a `COUNT` rule that
/// runs out of [`TimeZone::BUILD_STEPS`] (there are not 4000 leap days
/// before 9999), and an event invited to `A`.
///
/// [`TimeZone::BUILD_STEPS`]: crate::icalendar::TimeZone::BUILD_STEPS
fn heavy_zones(zones: usize, method: &str) -> Component {
    let mut text = format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\n{method}");
    for i in 0..zones {
        text.push_str(&format!(
            "BEGIN:VTIMEZONE\r\nTZID:Z{i}\r\nBEGIN:STANDARD\r\nDTSTART:16010101T000000\r\n\
             RRULE:FREQ=YEARLY;COUNT=4000;BYMONTH=2;BYMONTHDAY=29\r\n\
             TZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
        ));
    }
    text.push_str(&format!(
        "BEGIN:VEVENT\r\nUID:e1\r\nDTSTAMP:20090601T000000Z\r\n\
         DTSTART:20090601T150000Z\r\nSUMMARY:s\r\nORGANIZER:{ORG}\r\n\
         ATTENDEE:{A}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    ));
    parse(&text)
}

/// Each zone is charged the steps that its `COUNT` rules take to
/// expand, not only its bytes: a few hundred bytes of rule cost up to
/// 200 000 steps, so a few zones exhaust a budget that their bytes are
/// far within.
#[test]
fn zones_are_charged_the_steps_of_their_rules() {
    let calendar = heavy_zones(8, "");
    let (org, a) = (Addresses::new([ORG]), Addresses::new([A]));
    let so = Scheduler::new(&org, utc("20090601T000000Z"), "p");
    let put = so.put(None, &calendar, &mut delivered, &mut EvalBudget::default());
    assert_eq!(put.err(), Some(SchedulingError::Exhausted));
    let classified = classify(
        &calendar,
        &org,
        &Limits::DEFAULT,
        &mut EvalBudget::default(),
    );
    assert_eq!(classified.err(), Some(SchedulingError::Exhausted));
    let request = heavy_zones(8, "METHOD:REQUEST\r\n");
    let sa = Scheduler::new(&a, utc("20090601T000000Z"), "p");
    let delivery = sa.deliver(None, &request, &mut delivered, &mut EvalBudget::default());
    assert_eq!(delivery.err(), Some(SchedulingError::Exhausted));
    // One such zone fits the budget: refused, its TZID unresolved.
    let one = heavy_zones(1, "");
    let mut budget = EvalBudget::DEFAULT;
    assert!(so.put(None, &one, &mut delivered, &mut budget).is_ok());
    assert!(budget.remaining().max_steps < 1_000_000 - 100_000);
}

/// The metered reading of a calendar's zones for CalDAV evaluation.
#[test]
fn zones_metered_for_evaluation() {
    let small = EvalBudget::new(Budget {
        max_steps: 100_000,
        ..Budget::DEFAULT
    });
    let heavy = heavy_zones(1, "");
    assert_eq!(
        Timezones::from_calendar_metered(&heavy, &mut small.clone()),
        Err(crate::caldav::EvalError::Exhausted)
    );
    let mut budget = EvalBudget::DEFAULT;
    assert_eq!(
        Timezones::from_calendar_metered(&heavy, &mut budget),
        Ok(Err(InvalidValue))
    );
    assert!(budget.remaining().max_steps <= 1_000_000 - 200_000);
    let montreal = series(&[]);
    let mut budget = small;
    let zones = Timezones::from_calendar_metered(&montreal, &mut budget)
        .unwrap()
        .unwrap();
    assert_eq!(Ok(zones), Timezones::from_calendar(&montreal));
    assert!(budget.remaining().max_steps < 100_000);
}

/// `RRULE` lines that this crate does not read in one observance (two),
/// as an attendee's client may write the organizer's zone back.
const TWO_RULES: (&str, &str) = (
    "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU",
    "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n\
     RRULE:FREQ=YEARLY;BYMONTH=4;BYDAY=1SU;UNTIL=20060101T000000Z",
);

/// An attendee's client writes the zone back in a form that cannot be
/// read and accepts the series: the reply's times, in that zone, are
/// read in the organizer's, and the acceptance is kept.
#[test]
fn reply_with_an_unreadable_zone() {
    let mut world = World::new();
    world.put(ORG, &series(&[])).unwrap();
    let text = world.copies[A]
        .to_text()
        .unwrap()
        .replace(TWO_RULES.0, TWO_RULES.1)
        .replace("PARTSTAT=NEEDS-ACTION", "PARTSTAT=ACCEPTED");
    world.put(A, &parse(&text)).unwrap();
    let org = &world.copies[ORG];
    assert_eq!(partstat_of(org, None, A).as_deref(), Some("ACCEPTED"));
}

/// A reply for one instance, its `RECURRENCE-ID` and times in a zone
/// that cannot be read: the instance is read in the organizer's zone,
/// and the decline is kept, in the moved override and in one made for
/// an instance of the master.
#[test]
fn reply_for_an_instance_in_an_unreadable_zone() {
    let mut world = World::new();
    world.put(ORG, &series(&[3])).unwrap();
    for (day, start) in [("20090603", "170000"), ("20090605", "150000")] {
        let reply = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:REPLY\r\n{}\
             BEGIN:VEVENT\r\nUID:e1\r\nDTSTAMP:20090601T000000Z\r\n\
             RECURRENCE-ID;TZID=America/Montreal:{day}T150000\r\n\
             DTSTART;TZID=America/Montreal:{day}T{start}\r\n\
             ORGANIZER:{ORG}\r\nATTENDEE;PARTSTAT=DECLINED:{A}\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n",
            MONTREAL.replace(TWO_RULES.0, TWO_RULES.1)
        );
        let message = SchedulingMessage {
            method: ItipMethod::Reply,
            originator: String::from(A),
            recipients: alloc::vec![String::from(ORG)],
            calendar: parse(&reply),
        };
        world.route(alloc::vec![message]);
        let org = &world.copies[ORG];
        assert_eq!(partstat_of(org, Some(day), A).as_deref(), Some("DECLINED"));
    }
}

/// An attendee's client writes its copy in UTC without the `VTIMEZONE`
/// and drops the organizer's override: stored back, the override keeps
/// its `TZID`, and the zone that it names is copied from the stored
/// copy, so that the object stays valid (RFC 4791 §4.1).
#[test]
fn restored_override_keeps_its_zone() {
    let mut world = World::new();
    world.put(ORG, &series(&[3])).unwrap();
    let text = world.copies[A].to_text().unwrap();
    let start = text.find("BEGIN:VTIMEZONE").unwrap();
    let end = text.find("END:VTIMEZONE\r\n").unwrap() + "END:VTIMEZONE\r\n".len();
    let text = masters_only(&format!("{}{}", &text[..start], &text[end..]))
        .replace(
            "DTSTART;TZID=America/Montreal:20090601T150000",
            "DTSTART:20090601T190000Z",
        )
        .replace(
            "DTEND;TZID=America/Montreal:20090601T160000",
            "DTEND:20090601T200000Z",
        )
        .replace(
            "PARTSTAT=NEEDS-ACTION:mailto:a",
            "PARTSTAT=ACCEPTED:mailto:a",
        );
    let new = parse(&text);
    assert!(crate::caldav::validate_object(&new, None).is_ok());
    let stored = world.put(A, &new).unwrap();
    assert!(crate::caldav::validate_object(&stored, None).is_ok());
    let zones = stored.components_named("VTIMEZONE").count();
    assert_eq!(zones, 1);
    assert_eq!(stored.components[0].name, "VTIMEZONE");
    assert_eq!(
        partstat_of(&stored, Some("20090603"), A).as_deref(),
        Some("ACCEPTED")
    );
}
