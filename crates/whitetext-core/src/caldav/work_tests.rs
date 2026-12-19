//! The bounds of the work of evaluations, shapings and free busy time:
//! long `TZID`s, time ranges without an end, alarms, shared budgets.

use alloc::string::String;

use super::super::evaluate::tests::{object, zones};
use super::super::*;
use crate::icalendar::{Budget, Component, TimeZone, Timezones};

fn utc(text: &str) -> crate::icalendar::LocalDateTime {
    xml::parse_utc(text).unwrap()
}

fn range(start: Option<&str>, end: Option<&str>) -> TimeRange {
    TimeRange::new(start.map(utc), end.map(utc)).unwrap()
}

fn filter_of(comp: CompFilter) -> Filter {
    Filter::new(CompFilter::new("VCALENDAR").with_comp_filter(comp))
}

/// The result of `comp` on `calendar` with `zones`, and the steps and
/// instances that it took from the default budget.
fn run(
    calendar: &Component,
    zones: &Timezones,
    comp: CompFilter,
) -> (Result<bool, EvalError>, usize, usize) {
    let mut budget = EvalBudget::default();
    let result = filter_of(comp).matches(calendar, zones, &mut budget);
    let used = EvalBudget::DEFAULT.remaining();
    let left = budget.remaining();
    (
        result,
        used.max_steps - left.max_steps,
        used.max_instances - left.max_instances,
    )
}

/// A zone of one offset named `tzid`, and a `VEVENT` in it.
fn in_zone(tzid: &str, event: &str) -> String {
    alloc::format!(
        "BEGIN:VTIMEZONE\nTZID:{tzid}\nBEGIN:STANDARD\nDTSTART:19700101T000000\n\
         TZOFFSETFROM:+0100\nTZOFFSETTO:+0100\nEND:STANDARD\nEND:VTIMEZONE\n\
         BEGIN:VEVENT\nUID:a\n{}END:VEVENT\n",
        event.replace("{tzid}", tzid)
    )
}

#[test]
fn long_tzids_are_refused_and_not_copied() {
    // Past TimeZone::MAX_TZID, a zone is refused.
    let long = "Z".repeat(TimeZone::MAX_TZID + 1);
    let calendar = object(&in_zone(&long, "DTSTART:20060101T000000Z\n"));
    assert!(Timezones::from_calendar(&calendar).is_err());
    // At it, the instances of a rule share the TZID, which is looked up
    // once: the work per instance is that of a short one.
    let event = "DTSTART;TZID={tzid}:20060101T000000\nDURATION:PT1M\nRRULE:FREQ=MINUTELY\n\
                 SUMMARY:x\n";
    let comp = || {
        CompFilter::new("VEVENT")
            .with_time_range(range(Some("20060101T000000Z"), Some("20060102T000000Z")))
            .with_prop_filter(PropFilter::new(
                "SUMMARY",
                PropCondition::Defined {
                    test: Some(PropTest::TextMatch(TextMatch::new("zz"))),
                    param_filters: alloc::vec::Vec::new(),
                },
            ))
    };
    let steps = |tzid: &str| {
        let calendar = object(&in_zone(tzid, event));
        let (result, steps, instances) = run(&calendar, &zones(&calendar), comp());
        assert_eq!((result, instances), (Ok(false), 1442));
        steps
    };
    let short = steps("Z");
    let long = steps(&"Z".repeat(TimeZone::MAX_TZID));
    assert!(long < short + 20 * TimeZone::MAX_TZID, "{short} {long}");
    // A long TZID that no zone holds costs its bytes once per property,
    // not per value of a list.
    let tzid = "Z".repeat(100_000);
    let list = alloc::vec!["19900101T000000"; 10_000].join(",");
    let calendar = object(&alloc::format!(
        "BEGIN:VEVENT\nUID:a\nDTSTART:20060101T000000Z\nRDATE;TZID={tzid}:{list}\nEND:VEVENT\n"
    ));
    let comp = CompFilter::new("VEVENT").with_prop_filter(PropFilter::new(
        "RDATE",
        PropCondition::Defined {
            test: Some(PropTest::TimeRange(range(
                Some("20060101T000000Z"),
                Some("20070101T000000Z"),
            ))),
            param_filters: alloc::vec::Vec::new(),
        },
    ));
    let (result, steps, _) = run(&calendar, &Timezones::new(), comp);
    assert_eq!(result, Ok(false));
    assert!(steps < 400_000, "{steps}");
}

#[test]
fn ranges_without_an_end_stop_at_the_first_instances() {
    // A rule without an end and a range without one: the first instances
    // that pass are enough, whatever the rule.
    for (rule, name) in [
        ("FREQ=DAILY", "VEVENT"),
        ("FREQ=HOURLY", "VEVENT"),
        ("FREQ=MINUTELY", "VEVENT"),
        ("FREQ=DAILY", "VTODO"),
        ("FREQ=YEARLY", "VEVENT"),
    ] {
        let calendar = object(&alloc::format!(
            "BEGIN:{name}\nUID:a\nDTSTART:20060101T100000Z\nDURATION:PT1H\nRRULE:{rule}\n\
             END:{name}\n"
        ));
        let comp = CompFilter::new(name).with_time_range(range(Some("20200101T000000Z"), None));
        let (result, steps, _) = run(&calendar, &zones(&calendar), comp);
        assert_eq!(result, Ok(true), "{rule}");
        assert!(steps < 50_000, "{rule}: {steps}");
    }
    // Overrides before the range (found alone) and in it; a master whose
    // instances are all before it does not pass, and costs few windows.
    let calendar = object(
        "BEGIN:VEVENT\nUID:a\nDTSTART:20060101T100000Z\nRRULE:FREQ=DAILY;UNTIL=20100101T000000Z\n\
         SUMMARY:master\nEND:VEVENT\n\
         BEGIN:VEVENT\nUID:a\nRECURRENCE-ID:20060102T100000Z\nDTSTART:20060102T120000Z\n\
         SUMMARY:early\nEND:VEVENT\n\
         BEGIN:VEVENT\nUID:a\nRECURRENCE-ID:20060103T100000Z\nDTSTART:20300103T120000Z\n\
         SUMMARY:moved\nEND:VEVENT\n",
    );
    let summary = |text: &str| {
        CompFilter::new("VEVENT")
            .with_time_range(range(Some("20200101T000000Z"), None))
            .with_prop_filter(PropFilter::new(
                "SUMMARY",
                PropCondition::Defined {
                    test: Some(PropTest::TextMatch(TextMatch::new(text))),
                    param_filters: alloc::vec::Vec::new(),
                },
            ))
    };
    for (text, expected) in [("master", false), ("early", false), ("moved", true)] {
        let (result, steps, _) = run(&calendar, &zones(&calendar), summary(text));
        assert_eq!(result, Ok(expected), "{text}");
        assert!(steps < 50_000, "{text}: {steps}");
    }
}

#[test]
fn alarms_share_the_expansion_of_their_set() {
    // A master and many overrides, each with an alarm: the set is
    // expanded once for all the alarms.
    let mut body = String::from(
        "BEGIN:VEVENT\nUID:u\nDTSTART:20060101T100000Z\nDURATION:PT1H\n\
         RRULE:FREQ=DAILY;COUNT=730\nBEGIN:VALARM\nTRIGGER:-PT15M\nEND:VALARM\nEND:VEVENT\n",
    );
    for day in 1..=200 {
        body.push_str(&alloc::format!(
            "BEGIN:VEVENT\nUID:u\nRECURRENCE-ID:2006{:02}{:02}T100000Z\nDTSTART:2006{:02}{:02}T110000Z\n\
             BEGIN:VALARM\nTRIGGER:-PT15M\nEND:VALARM\nEND:VEVENT\n",
            1 + (day - 1) / 28,
            1 + (day - 1) % 28,
            1 + (day - 1) / 28,
            1 + (day - 1) % 28,
        ));
    }
    let calendar = object(&body);
    let alarm = |start: &str, end: &str| {
        CompFilter::new("VEVENT").with_comp_filter(
            CompFilter::new("VALARM").with_time_range(range(Some(start), Some(end))),
        )
    };
    let (result, steps, _) = run(
        &calendar,
        &zones(&calendar),
        alarm("20090101T000000Z", "20090108T000000Z"),
    );
    assert_eq!(result, Ok(false));
    assert!(steps < 100_000, "{steps}");
    // The overrides' own alarms still fire, the master's of the others.
    let fires = |start, end| run(&calendar, &zones(&calendar), alarm(start, end)).0;
    assert_eq!(fires("20060102T104500Z", "20060102T104600Z"), Ok(true));
    assert_eq!(fires("20060102T094500Z", "20060102T094600Z"), Ok(false));
    assert_eq!(fires("20070102T094500Z", "20070102T094600Z"), Ok(true));
}

#[test]
fn recurrence_sets_charge_the_bytes_compared() {
    // UIDs that differ early are cheap to group; UIDs that share a long
    // prefix cost what comparing them reads.
    let grouped = |prefix: &str| {
        let body: String = (0..100)
            .map(|i| {
                alloc::format!(
                    "BEGIN:VEVENT\nUID:{prefix}{i}\nDTSTART:20060101T000000Z\nEND:VEVENT\n"
                )
            })
            .collect();
        let calendar = object(&body);
        let comp = CompFilter::new("VEVENT")
            .with_time_range(range(Some("20070101T000000Z"), Some("20070102T000000Z")));
        let (result, steps, _) = run(&calendar, &zones(&calendar), comp);
        assert_eq!(result, Ok(false));
        steps
    };
    let short = grouped("");
    let long = grouped(&"u".repeat(500));
    // 100 lookups, of several comparisons each, read the 500 bytes.
    assert!(long > short + 100 * 3 * 500, "{short} {long}");
    assert!(short < 50_000, "{short}");
}

#[test]
fn a_report_budget_is_shared() {
    let mut report = EvalBudget::new(Budget {
        max_instances: 10,
        max_steps: 1000,
    })
    .with_output(100);
    let most = EvalBudget::new(Budget {
        max_instances: 4,
        max_steps: 400,
    })
    .with_output(1000);
    let mut share = report.take(most);
    assert_eq!(
        (share.remaining(), share.remaining_output()),
        (
            Budget {
                max_instances: 4,
                max_steps: 400
            },
            100
        )
    );
    assert_eq!(report.remaining_output(), 0);
    // The object spends part of its share; the rest goes back.
    let calendar = object(
        "BEGIN:VEVENT\nUID:a\nDTSTART:20060101T000000Z\nRRULE:FREQ=DAILY;COUNT=2\nEND:VEVENT\n",
    );
    let comp = CompFilter::new("VEVENT")
        .with_time_range(range(Some("20060101T000000Z"), Some("20070101T000000Z")));
    assert_eq!(
        filter_of(comp).matches(&calendar, &zones(&calendar), &mut share),
        Ok(true)
    );
    let spent = 400 - share.remaining().max_steps;
    assert!(spent > 0);
    report.restore(share);
    assert_eq!(report.remaining().max_steps, 1000 - spent);
    assert_eq!(report.remaining().max_instances, 10 - 2);
    assert_eq!(report.remaining_output(), 100);
}

#[test]
fn report_budgets_grow_with_their_objects() {
    assert_eq!(EvalBudget::for_report(0), EvalBudget::DEFAULT);
    assert_eq!(EvalBudget::for_report(10), EvalBudget::DEFAULT);
    let thousand = EvalBudget::for_report(1000);
    assert_eq!(
        thousand.remaining(),
        Budget {
            max_steps: 20_000_000,
            max_instances: 200_000,
        }
    );
    assert_eq!(thousand.remaining_output(), 16 << 20);
    assert_eq!(EvalBudget::for_report(100_000), EvalBudget::REPORT_MAX);
    assert_eq!(EvalBudget::for_report(usize::MAX), EvalBudget::REPORT_MAX);
    // Many ordinary objects fit a report's budget, each capped at its
    // own.
    let calendar = object(&in_zone(
        "Z",
        "DTSTART;TZID={tzid}:20240105T090000\nDURATION:PT1H\nRRULE:FREQ=WEEKLY\n",
    ));
    let zones = zones(&calendar);
    let comp = CompFilter::new("VEVENT").with_time_range(range(Some("20240101T000000Z"), None));
    let filter = filter_of(comp);
    let mut report = EvalBudget::for_report(5000);
    for _ in 0..5000 {
        let mut share = report.take(EvalBudget::DEFAULT);
        assert_eq!(filter.matches(&calendar, &zones, &mut share), Ok(true));
        report.restore(share);
    }
}

#[test]
fn the_spread_of_a_zone_is_charged() {
    // The zone of a rule's start is looked up for its spread, charged as
    // a conversion is, even when it is unknown.
    let tzid = "Z".repeat(50_000);
    let calendar = object(&alloc::format!(
        "BEGIN:VEVENT\nUID:a\nDTSTART;TZID={tzid}:20060101T000000\nRRULE:FREQ=DAILY\n\
         END:VEVENT\n"
    ));
    let comp = CompFilter::new("VEVENT")
        .with_time_range(range(Some("20060101T000000Z"), Some("20070101T000000Z")));
    let (result, steps, _) = run(&calendar, &Timezones::new(), comp);
    assert_eq!(result, Ok(false));
    // The bytes of the property read, and those of the lookup.
    assert!(steps > 2 * tzid.len(), "{steps}");
}

#[cfg(feature = "caldav-scheduling")]
#[test]
fn a_spent_budget_gets_nothing_back() {
    let mut budget = EvalBudget::DEFAULT.with_output(100);
    budget.charge(1, 60).unwrap();
    budget.release(60);
    assert_eq!(budget.remaining_output(), 100);
    // A charge past the budget spends it, and what was held is not given
    // back after.
    budget.charge(1, 60).unwrap();
    assert_eq!(budget.charge(1, 1000), Err(EvalError::Exhausted));
    budget.release(60);
    assert_eq!(budget.remaining_output(), 0);
    assert_eq!(budget.remaining().max_steps, 0);
}
