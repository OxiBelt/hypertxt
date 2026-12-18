//! Time ranges without an end: the same answers as ranges that end in
//! the year 9999, at about the cost of those for sets that end.

use alloc::string::String;

use super::super::evaluate::tests::{object, zones};
use super::super::*;
use crate::icalendar::Component;

const FAR: &str = "99991231T235959Z";

const EASTERN: &str = "BEGIN:VTIMEZONE\nTZID:US/Eastern\nBEGIN:DAYLIGHT\n\
    DTSTART:20000404T020000\nRRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=4\n\
    TZOFFSETFROM:-0500\nTZOFFSETTO:-0400\nEND:DAYLIGHT\nBEGIN:STANDARD\n\
    DTSTART:20001026T020000\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\n\
    TZOFFSETFROM:-0400\nTZOFFSETTO:-0500\nEND:STANDARD\nEND:VTIMEZONE\n";

fn range(start: &str, end: Option<&str>) -> TimeRange {
    let utc = |text: &str| xml::parse_utc(text).unwrap();
    TimeRange::new(Some(utc(start)), end.map(utc)).unwrap()
}

/// A filter on the components `name` in the range, or on their alarms.
fn filter(name: &str, alarm: bool, range: TimeRange) -> Filter {
    let comp = if alarm {
        CompFilter::new(name).with_comp_filter(CompFilter::new("VALARM").with_time_range(range))
    } else {
        CompFilter::new(name).with_time_range(range)
    };
    Filter::new(CompFilter::new("VCALENDAR").with_comp_filter(comp))
}

/// The result of `filter` on `calendar` and the steps it took from the
/// default budget.
fn run(calendar: &Component, filter: &Filter) -> (Result<bool, EvalError>, usize) {
    let mut budget = EvalBudget::DEFAULT;
    let result = filter.matches(calendar, &zones(calendar), &mut budget);
    let left = budget.remaining().max_steps;
    (result, EvalBudget::DEFAULT.remaining().max_steps - left)
}

/// A pseudo-random sequence (xorshift), the same on every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len() as u64) as usize]
    }
}

/// `name`, its parameters `extra` and the value of `kind` (UTC, a zone,
/// a date, floating) at `day` (days since 1970) and `hour`.
fn value(name: &str, extra: &str, kind: u64, day: i64, hour: i64) -> String {
    let date = crate::icalendar::Date::from_days(day).unwrap();
    let date = alloc::format!("{:04}{:02}{:02}", date.year(), date.month(), date.day());
    match kind {
        0 => alloc::format!("{name}{extra}:{date}T{hour:02}0000Z\n"),
        1 => alloc::format!("{name}{extra};TZID=US/Eastern:{date}T{hour:02}0000\n"),
        2 => alloc::format!("{name}{extra};VALUE=DATE:{date}\n"),
        _ => alloc::format!("{name}{extra}:{date}T{hour:02}0000\n"),
    }
}

/// A recurrence set of random rules, overrides and alarms.
fn random_set(r: &mut Rng) -> String {
    let name = r.pick(&["VEVENT", "VEVENT", "VTODO"]);
    let kind = r.below(4);
    let (day, hour) = (10_957 + r.below(30 * 365) as i64, r.below(24) as i64);
    let rule = r.pick(&[
        "",
        "RRULE:FREQ=DAILY;COUNT=300\n",
        "RRULE:FREQ=YEARLY\n",
        "RRULE:FREQ=MONTHLY;BYMONTHDAY=31\n",
        "RRULE:FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=29\n",
        "RRULE:FREQ=WEEKLY;UNTIL=20150101T000000Z\n",
        "RRULE:FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30\n",
    ]);
    let alarm = |r: &mut Rng| {
        let trigger = r.pick(&[
            "TRIGGER:-PT15M\n",
            "TRIGGER;RELATED=END:PT1H\n",
            "TRIGGER:-P400D\n",
            "TRIGGER:P30D\n",
            "TRIGGER;VALUE=DATE-TIME:20250301T100000Z\n",
            "TRIGGER:-P7D\nREPEAT:100\nDURATION:P1D\n",
        ]);
        alloc::format!("BEGIN:VALARM\nACTION:DISPLAY\n{trigger}END:VALARM\n")
    };
    let mut body = alloc::format!("BEGIN:{name}\nUID:u\n");
    body.push_str(&value("DTSTART", "", kind, day, hour));
    body.push_str(r.pick(&["", "DURATION:PT1H\n", "DURATION:P1D\n"]));
    body.push_str(rule);
    for _ in 0..r.below(3) {
        let at = day + r.below(4000) as i64 - 200;
        body.push_str(&value("RDATE", "", kind, at, hour));
    }
    if r.below(2) == 0 {
        body.push_str(&alarm(r));
    }
    body.push_str(&alloc::format!("END:{name}\n"));
    for _ in 0..r.below(4) {
        let id = day + 365 * r.below(20) as i64;
        let future = if r.below(4) == 0 {
            ";RANGE=THISANDFUTURE"
        } else {
            ""
        };
        let shift = [0, 1, -400, 3000, 20_000][r.below(5) as usize];
        body.push_str(&alloc::format!("BEGIN:{name}\nUID:u\n"));
        body.push_str(&value("RECURRENCE-ID", future, kind, id, hour));
        body.push_str(&value("DTSTART", "", kind, id + shift, hour));
        if r.below(2) == 0 {
            body.push_str(&alarm(r));
        }
        body.push_str(&alloc::format!("END:{name}\n"));
    }
    body
}

#[test]
fn open_ranges_answer_as_ranges_to_the_year_9999() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let mut compared = 0;
    for _ in 0..40 {
        let text = random_set(&mut r);
        let calendar = object(&alloc::format!("{EASTERN}{text}"));
        for _ in 0..3 {
            let start = alloc::format!(
                "{:04}{:02}{:02}T{:02}0000Z",
                1998 + r.below(45),
                1 + r.below(12),
                1 + r.below(28),
                r.below(24)
            );
            for (name, alarm) in [
                ("VEVENT", false),
                ("VEVENT", true),
                ("VTODO", false),
                ("VTODO", true),
            ] {
                let (open, _) = run(&calendar, &filter(name, alarm, range(&start, None)));
                let far = filter(name, alarm, range(&start, Some(FAR)));
                let (bounded, _) = run(&calendar, &far);
                if let Ok(bounded) = bounded {
                    assert_eq!(open, Ok(bounded), "{start} {name} {alarm}\n{text}");
                    compared += 1;
                }
            }
        }
    }
    assert!(compared > 300, "{compared}");
}

#[test]
fn ended_sets_cost_as_much_open_as_bounded() {
    let superseded: String = (0..300)
        .map(|i| {
            alloc::format!(
                "BEGIN:VEVENT\nUID:x\nRECURRENCE-ID;RANGE=THISANDFUTURE:2000{:02}{:02}T100000Z\n\
                 DTSTART:2000{:02}{:02}T110000Z\nEND:VEVENT\n",
                1 + i / 28 % 12,
                1 + i % 28,
                1 + i / 28 % 12,
                1 + i % 28
            )
        })
        .collect();
    for (rule, overrides) in [
        ("", ""),
        ("RRULE:FREQ=DAILY;COUNT=2000\n", ""),
        ("RRULE:FREQ=WEEKLY;BYDAY=MO,WE;UNTIL=20180101T000000Z\n", ""),
        ("RRULE:FREQ=YEARLY\n", superseded.as_str()),
    ] {
        let calendar = object(&alloc::format!(
            "{EASTERN}BEGIN:VEVENT\nUID:x\nDTSTART;TZID=US/Eastern:20150105T090000\n\
             DTEND;TZID=US/Eastern:20150105T100000\n{rule}END:VEVENT\n{overrides}"
        ));
        let (open, open_steps) = run(
            &calendar,
            &filter("VEVENT", false, range("20240101T000000Z", None)),
        );
        let far = filter("VEVENT", false, range("20240101T000000Z", Some(FAR)));
        let (bounded, bounded_steps) = run(&calendar, &far);
        assert_eq!(open, bounded, "{rule}");
        assert!(
            open_steps <= bounded_steps + bounded_steps / 10 + 200,
            "{rule}: {open_steps} open, {bounded_steps} bounded"
        );
    }
}

#[test]
fn open_alarm_ranges_use_windows() {
    // An hourly rule without an end: the first triggers in the range are
    // enough.
    let calendar = object(
        "BEGIN:VEVENT\nUID:a\nDTSTART:20000101T100000Z\nDURATION:PT1H\nRRULE:FREQ=HOURLY\n\
         BEGIN:VALARM\nACTION:DISPLAY\nTRIGGER:-PT15M\nEND:VALARM\n\
         BEGIN:VALARM\nACTION:DISPLAY\nTRIGGER;RELATED=END:P30D\nEND:VALARM\nEND:VEVENT\n",
    );
    let mut budget = EvalBudget::DEFAULT;
    let open = filter("VEVENT", true, range("20250101T000000Z", None));
    assert_eq!(
        open.matches(&calendar, &zones(&calendar), &mut budget),
        Ok(true)
    );
    let used = EvalBudget::DEFAULT.remaining().max_instances - budget.remaining().max_instances;
    assert!(used < 1000, "{used}");
    // A series that ended: its alarms are expanded once, and do not fire.
    let calendar = object(
        "BEGIN:VEVENT\nUID:a\nDTSTART:20000101T100000Z\nRRULE:FREQ=DAILY;COUNT=500\n\
         BEGIN:VALARM\nACTION:DISPLAY\nTRIGGER:-PT15M\nEND:VALARM\nEND:VEVENT\n",
    );
    let (result, steps) = run(
        &calendar,
        &filter("VEVENT", true, range("20250101T000000Z", None)),
    );
    let far = filter("VEVENT", true, range("20250101T000000Z", Some(FAR)));
    let (bounded, bounded_steps) = run(&calendar, &far);
    assert_eq!((result, bounded), (Ok(false), Ok(false)));
    assert!(
        steps <= bounded_steps + bounded_steps / 10 + 200,
        "{steps} {bounded_steps}"
    );
    // A rule that never produces costs about what the range to 9999 does.
    let calendar = object(
        "BEGIN:VEVENT\nUID:a\nDTSTART:20000101T100000Z\n\
         RRULE:FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30\nSUMMARY:x\nEND:VEVENT\n",
    );
    let (open, steps) = run(
        &calendar,
        &filter("VEVENT", false, range("20250101T000000Z", None)),
    );
    let far = filter("VEVENT", false, range("20250101T000000Z", Some(FAR)));
    let (bounded, bounded_steps) = run(&calendar, &far);
    assert_eq!((open, bounded), (Ok(false), Ok(false)));
    assert!(
        steps <= bounded_steps + bounded_steps / 10,
        "{steps} {bounded_steps}"
    );
}
