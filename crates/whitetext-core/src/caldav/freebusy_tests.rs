use alloc::vec::Vec;

use super::super::evaluate::tests::{object, parse, zones};
use super::super::fixtures::*;
use super::super::*;
use super::duration;
use crate::icalendar::{Budget, LocalDateTime};
use crate::webdav::xml::Limits;

fn utc(text: &str) -> LocalDateTime {
    xml::parse_utc(text).unwrap()
}

fn range(start: Option<&str>, end: Option<&str>) -> TimeRange {
    TimeRange::new(start.map(utc), end.map(utc)).unwrap()
}

fn appendix_b(range: TimeRange) -> FreeBusy {
    let mut busy = FreeBusy::new(range);
    let mut budget = EvalBudget::default();
    for (_, text) in APPENDIX_B {
        let calendar = parse(text);
        busy.add(&calendar, &zones(&calendar), &mut budget).unwrap();
    }
    busy
}

fn period(kind: BusyType, start: &str, end: &str) -> BusyPeriod {
    BusyPeriod {
        kind,
        start: utc(start).seconds(),
        end: utc(end).seconds(),
    }
}

#[test]
fn free_busy_example() {
    // RFC 4791 §7.10.1. The text asks for 9:00 to 17:00 EST on January
    // 4, which the response answers, but the request ends on January 5;
    // the end that the text means is taken here.
    let query = FreeBusyQuery::parse(FREE_BUSY_7_10_1.as_bytes(), &Limits::DEFAULT).unwrap();
    let meant = TimeRange {
        end: Some(utc("20060104T220000Z")),
        ..query.time_range
    };
    let busy = appendix_b(meant);
    assert_eq!(
        busy.to_calendar(
            "-//Example Corp.//CalDAV Server//EN",
            utc("20050125T090000Z")
        )
        .to_text()
        .unwrap(),
        "BEGIN:VCALENDAR\r\n\
         VERSION:2.0\r\n\
         PRODID:-//Example Corp.//CalDAV Server//EN\r\n\
         BEGIN:VFREEBUSY\r\n\
         DTSTAMP:20050125T090000Z\r\n\
         DTSTART:20060104T140000Z\r\n\
         DTEND:20060104T220000Z\r\n\
         FREEBUSY;FBTYPE=BUSY-TENTATIVE:20060104T150000Z/PT1H\r\n\
         FREEBUSY:20060104T190000Z/PT1H\r\n\
         END:VFREEBUSY\r\n\
         END:VCALENDAR\r\n"
    );
    // As written, the range also holds the instance of abcd2 on January 5
    // and the unavailable period of abcd8.
    let busy = appendix_b(query.time_range);
    assert_eq!(
        busy.periods(),
        [
            period(
                BusyType::BusyTentative,
                "20060104T150000Z",
                "20060104T160000Z"
            ),
            period(BusyType::Busy, "20060104T190000Z", "20060104T200000Z"),
            period(
                BusyType::BusyUnavailable,
                "20060105T100000Z",
                "20060105T120000Z"
            ),
            period(BusyType::Busy, "20060105T170000Z", "20060105T180000Z"),
        ]
    );
}

#[test]
fn types_clipping_and_coalescing() {
    let calendar = object(
        "BEGIN:VEVENT\nUID:a\nDTSTART:20060101T090000Z\nDTEND:20060101T110000Z\nEND:VEVENT\n\
         BEGIN:VEVENT\nUID:b\nDTSTART:20060101T100000Z\nDTEND:20060101T120000Z\nEND:VEVENT\n\
         BEGIN:VEVENT\nUID:c\nDTSTART:20060101T120000Z\nDTEND:20060101T130000Z\n\
         STATUS:CONFIRMED\nEND:VEVENT\n\
         BEGIN:VEVENT\nUID:d\nDTSTART:20060101T140000Z\nDTEND:20060101T150000Z\n\
         TRANSP:TRANSPARENT\nEND:VEVENT\n\
         BEGIN:VEVENT\nUID:e\nDTSTART:20060101T140000Z\nDTEND:20060101T150000Z\n\
         STATUS:CANCELLED\nEND:VEVENT\n\
         BEGIN:VEVENT\nUID:f\nDTSTART:20060101T150000Z\nEND:VEVENT\n\
         BEGIN:VEVENT\nUID:g\nDTSTART:20060101T120000Z\nDTEND:20060101T123000Z\n\
         STATUS:TENTATIVE\nEND:VEVENT\n\
         BEGIN:VTODO\nUID:h\nDTSTART:20060101T160000Z\nDUE:20060101T170000Z\nEND:VTODO\n\
         BEGIN:VFREEBUSY\nUID:i\n\
         FREEBUSY;FBTYPE=FREE:20060101T170000Z/PT1H\n\
         FREEBUSY;FBTYPE=X-OUT:20060101T170000Z/PT1H,20060101T230000Z/PT2H\n\
         END:VFREEBUSY\n",
    );
    let mut busy = FreeBusy::new(range(Some("20060101T100000Z"), Some("20060102T000000Z")));
    busy.add(&calendar, &zones(&calendar), &mut EvalBudget::default())
        .unwrap();
    assert_eq!(
        busy.periods(),
        [
            period(BusyType::Busy, "20060101T100000Z", "20060101T130000Z"),
            period(
                BusyType::BusyTentative,
                "20060101T120000Z",
                "20060101T123000Z"
            ),
            period(BusyType::Busy, "20060101T170000Z", "20060101T180000Z"),
            period(BusyType::Busy, "20060101T230000Z", "20060102T000000Z"),
        ]
    );
    // An open range has no DTSTART or DTEND.
    let open = FreeBusy::new(range(Some("20060101T100000Z"), None));
    let component = open.to_component(utc("20060101T000000Z"));
    assert!(component.property("DTSTART").is_some());
    assert!(component.property("DTEND").is_none());
    assert_eq!(open.range(), range(Some("20060101T100000Z"), None));
}

#[test]
fn recurring_events_and_budget() {
    let calendar = object(
        "BEGIN:VEVENT\nUID:r\nDTSTART:20060102T100000Z\nDURATION:PT1H\n\
         RRULE:FREQ=WEEKLY\nEND:VEVENT\n",
    );
    let mut busy = FreeBusy::new(range(Some("20060101T000000Z"), Some("20060201T000000Z")));
    busy.add(&calendar, &zones(&calendar), &mut EvalBudget::default())
        .unwrap();
    assert_eq!(busy.periods().len(), 5);
    // An endless rule over an open range runs out of budget.
    let mut busy = FreeBusy::new(range(Some("20060101T000000Z"), None));
    let mut budget = EvalBudget::new(Budget {
        max_instances: 1000,
        max_steps: 100_000,
    });
    assert_eq!(
        busy.add(&calendar, &zones(&calendar), &mut budget),
        Err(EvalError::Exhausted)
    );
}

#[test]
fn durations() {
    let cases: Vec<(i64, &str)> = alloc::vec![
        (3600, "PT1H"),
        (90, "PT1M30S"),
        (3630, "PT1H0M30S"),
        (86_400, "P1D"),
        (86_460, "P1DT1M"),
        (1, "PT1S"),
        (0, "PT0S"),
    ];
    for (seconds, text) in cases {
        assert_eq!(duration(seconds), text);
        assert_eq!(
            crate::icalendar::Duration::parse(text)
                .unwrap()
                .as_seconds(),
            seconds
        );
    }
    assert_eq!(BusyType::from_fbtype("free"), None);
    assert_eq!(
        BusyType::from_fbtype("Busy-Tentative"),
        Some(BusyType::BusyTentative)
    );
    assert_eq!(BusyType::BusyUnavailable.as_str(), "BUSY-UNAVAILABLE");
}

#[test]
fn many_objects_are_coalesced_as_they_come() {
    // The same busy hours in many objects: the periods are coalesced from
    // time to time, and the result does not depend on when.
    let calendar = object(
        "BEGIN:VFREEBUSY\nUID:f\nFREEBUSY:20060101T100000Z/PT1H,20060101T103000Z/PT1H\n\
         FREEBUSY;FBTYPE=BUSY-TENTATIVE:20060101T120000Z/PT1H\nEND:VFREEBUSY\n",
    );
    let other = object("BEGIN:VFREEBUSY\nUID:g\nFREEBUSY:20060101T113000Z/PT1H\nEND:VFREEBUSY\n");
    let all = range(Some("20060101T000000Z"), Some("20060102T000000Z"));
    let mut many = FreeBusy::new(all);
    let mut budget = EvalBudget::default();
    for _ in 0..1000 {
        many.add(&calendar, &zones(&calendar), &mut budget).unwrap();
    }
    many.add(&other, &zones(&other), &mut budget).unwrap();
    let mut once = FreeBusy::new(all);
    once.add(&calendar, &zones(&calendar), &mut budget).unwrap();
    once.add(&other, &zones(&other), &mut budget).unwrap();
    assert_eq!(many, once);
    assert_eq!(
        many.periods(),
        [
            period(BusyType::Busy, "20060101T100000Z", "20060101T123000Z"),
            period(
                BusyType::BusyTentative,
                "20060101T120000Z",
                "20060101T130000Z"
            ),
        ]
    );
}

#[test]
fn the_periods_kept_are_bounded() {
    // Disjoint busy hours from many objects, each with a budget of its
    // own: past the most periods kept, adding fails, then and after.
    let all = range(Some("20000101T000000Z"), Some("20300101T000000Z"));
    let mut busy = FreeBusy::new(all).with_max_periods(1000);
    let mut failed = None;
    for i in 0..60 {
        let calendar = object(&alloc::format!(
            "BEGIN:VEVENT\nUID:x{i}\nDTSTART:20000101T00{i:02}00Z\nDURATION:PT1S\n\
             RRULE:FREQ=HOURLY;COUNT=100\nEND:VEVENT\n"
        ));
        let mut own = EvalBudget::default();
        if busy.add(&calendar, &zones(&calendar), &mut own).is_err() {
            failed.get_or_insert(i);
        }
    }
    // 100 periods an object, coalesced from time to time: past 1000 (the
    // eleventh object), the next coalescing fails.
    assert!(failed.is_some_and(|i| (10..=20).contains(&i)), "{failed:?}");
    assert!(busy.periods().len() <= 2001);
    let calendar =
        object("BEGIN:VFREEBUSY\nUID:f\nFREEBUSY:20060101T100000Z/PT1H\nEND:VFREEBUSY\n");
    assert_eq!(
        busy.add(&calendar, &zones(&calendar), &mut EvalBudget::default()),
        Err(EvalError::Exhausted)
    );
    assert_eq!(FreeBusy::DEFAULT_MAX_PERIODS, 100_000);
}
