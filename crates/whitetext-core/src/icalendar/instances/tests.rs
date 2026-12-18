use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::*;
use crate::icalendar::fixtures::{NEW_YORK, component, never_matching, new_york, utc};
use crate::icalendar::tz::TimeZone;
use crate::icalendar::value::Date;

fn calendar(body: &str) -> Component {
    component(&format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{NEW_YORK}{body}END:VCALENDAR\r\n"
    ))
}

/// A component of `kind` with the lines given.
fn item(kind: &str, lines: &[&str]) -> String {
    let mut text = format!("BEGIN:{kind}\r\nUID:1@example.com\r\n");
    for line in lines {
        text.push_str(line);
        text.push_str("\r\n");
    }
    text.push_str(&format!("END:{kind}\r\n"));
    text
}

fn event(lines: &[&str]) -> String {
    item("VEVENT", lines)
}

fn try_run(
    body: &str,
    zones: Option<Timezones>,
    range: (&str, &str),
    budget: Budget,
) -> Result<Expansion, InstanceError> {
    let calendar = calendar(body);
    let zones = zones.unwrap_or_else(|| Timezones::from_calendar(&calendar).unwrap());
    let components: Vec<&Component> = calendar
        .components
        .iter()
        .filter(|c| c.name != "VTIMEZONE")
        .collect();
    expand(&components, &zones, utc(range.0)..utc(range.1), budget)
}

fn run(body: &str, range: (&str, &str)) -> Expansion {
    try_run(body, None, range, Budget::DEFAULT).unwrap()
}

fn instant(seconds: i64) -> String {
    LocalDateTime::from_seconds(seconds).unwrap().to_string()
}

/// The starts and ends, in UTC.
fn spans(expansion: &Expansion) -> Vec<(String, String)> {
    expansion
        .instances
        .iter()
        .map(|i| (instant(i.start), instant(i.end)))
        .collect()
}

fn span(start: &str, end: &str) -> (String, String) {
    (start.to_string(), end.to_string())
}

const YEAR_2024: (&str, &str) = ("20240101T000000", "20250101T000000");
const YEAR_2007: (&str, &str) = ("20070101T000000", "20080101T000000");

#[test]
fn single_events() {
    let body = event(&[
        "DTSTART;TZID=America/New_York:20240101T090000",
        "DTEND;TZID=America/New_York:20240101T100000",
    ]);
    let found = run(&body, YEAR_2024);
    assert_eq!(found.master, Some(0));
    assert_eq!(spans(&found), [span("20240101T140000", "20240101T150000")]);
    let instance = &found.instances[0];
    assert_eq!(instance.source, Source::Master);
    assert_eq!(
        instance.recurrence_id,
        DateOrDateTime::DateTime(
            DateTime::parse("20240101T090000", Some("America/New_York")).unwrap()
        )
    );
    // The instances touching the range, edges included, are returned;
    // `overlaps` tells those in the half-open range of the VEVENT test.
    assert_eq!(
        overlaps(&body, ("20240101T000000", "20240101T140000")),
        [false]
    );
    assert_eq!(
        overlaps(&body, ("20240101T150000", "20240102T000000")),
        [false]
    );
    assert_eq!(
        overlaps(&body, ("20240101T145959", "20240101T150000")),
        [true]
    );
    assert_eq!(overlaps(&body, ("20240101T000000", "20240101T135959")), []);
    assert_eq!(overlaps(&body, ("20240101T150001", "20240102T000000")), []);
    // Without an end, a date-time start takes no time and must lie
    // within the range.
    let instant = event(&["DTSTART:20240101T140000Z"]);
    assert_eq!(
        overlaps(&instant, ("20240101T140000", "20240101T140001")),
        [true]
    );
    assert_eq!(
        overlaps(&instant, ("20240101T130000", "20240101T140000")),
        [false]
    );
}

/// Whether each instance found in `range` passes [`Instance::overlaps`].
fn overlaps(body: &str, range: (&str, &str)) -> Vec<bool> {
    let span = utc(range.0)..utc(range.1);
    let found = run(body, range);
    found.instances.iter().map(|i| i.overlaps(&span)).collect()
}

#[test]
fn nominal_days_follow_the_wall_clock() {
    let daily = |end: &str| {
        event(&[
            "DTSTART;TZID=America/New_York:20070309T090000",
            end,
            "RRULE:FREQ=DAILY;COUNT=4",
        ])
    };
    // P1D keeps 09:00 across the change on March 11, so one day is 23
    // hours long.
    assert_eq!(
        spans(&run(
            &daily("DURATION:P1D"),
            ("20070301T000000", "20070401T000000")
        )),
        [
            span("20070309T140000", "20070310T140000"),
            span("20070310T140000", "20070311T130000"),
            span("20070311T130000", "20070312T130000"),
            span("20070312T130000", "20070313T130000"),
        ]
    );
    // DTEND gives an exact duration of 24 hours.
    assert_eq!(
        spans(&run(
            &daily("DTEND;TZID=America/New_York:20070310T090000"),
            ("20070310T000000", "20070311T000000")
        )),
        [
            span("20070309T140000", "20070310T140000"),
            span("20070310T140000", "20070311T140000"),
        ]
    );
    // PT24H too.
    assert_eq!(
        spans(&run(
            &daily("DURATION:PT24H"),
            ("20070310T120000", "20070310T150000")
        ))[1],
        span("20070310T140000", "20070311T140000")
    );
}

#[test]
fn all_day_events() {
    let body = event(&[
        "DTSTART;VALUE=DATE:20240101",
        "RRULE:FREQ=DAILY;COUNT=5",
        "EXDATE;VALUE=DATE:20240103",
        "EXDATE:20240104T000000",
    ]);
    // Floating, in UTC without a default zone; one day each by default.
    let found = run(&body, YEAR_2024);
    assert_eq!(
        spans(&found),
        [
            span("20240101T000000", "20240102T000000"),
            span("20240102T000000", "20240103T000000"),
            span("20240105T000000", "20240106T000000"),
        ]
    );
    assert_eq!(
        found.instances[2].recurrence_id,
        DateOrDateTime::Date(Date::new(2024, 1, 5).unwrap())
    );
    // In a default zone for floating time.
    let zones = Timezones::new().with_floating(Some(new_york()));
    let found = try_run(&body, Some(zones), YEAR_2024, Budget::DEFAULT).unwrap();
    assert_eq!(found.instances[0].start, utc("20240101T050000"));
    // DTEND between dates counts nominal days.
    let two = event(&["DTSTART;VALUE=DATE:20240310", "DTEND;VALUE=DATE:20240312"]);
    let zones = Timezones::new().with_floating(Some(new_york()));
    let found = try_run(&two, Some(zones), YEAR_2024, Budget::DEFAULT).unwrap();
    assert_eq!(spans(&found), [span("20240310T050000", "20240312T040000")]);
}

#[test]
fn rdates_and_exdates() {
    let body = event(&[
        "DTSTART;TZID=America/New_York:20240101T090000",
        "DTEND;TZID=America/New_York:20240101T100000",
        "RRULE:FREQ=WEEKLY;COUNT=3",
        "RDATE;TZID=America/New_York:20240108T090000,20240109T090000",
        "RDATE;VALUE=PERIOD:20240110T170000Z/PT3H,20240111T170000Z/20240111T171500Z",
        "EXDATE:20240115T140000Z",
        "EXDATE;TZID=America/New_York:20240109T090000",
    ]);
    let found = run(&body, YEAR_2024);
    assert_eq!(
        spans(&found),
        [
            span("20240101T140000", "20240101T150000"),
            span("20240108T140000", "20240108T150000"),
            span("20240110T170000", "20240110T200000"),
            span("20240111T170000", "20240111T171500"),
        ]
    );
    assert!(found.instances.iter().all(|i| i.source == Source::Master));
    // An EXDATE date removes every instance on that day.
    let days = event(&[
        "DTSTART;TZID=America/New_York:20240101T090000",
        "RRULE:FREQ=HOURLY;COUNT=4",
        "EXDATE;VALUE=DATE:20240101",
        "RDATE;TZID=America/New_York:20240102T090000",
    ]);
    assert_eq!(
        spans(&run(&days, YEAR_2024)),
        [span("20240102T140000", "20240102T140000")]
    );
}

#[test]
fn overrides_replace_instances() {
    let master = event(&[
        "DTSTART;TZID=America/New_York:20240101T090000",
        "DURATION:PT1H",
        "RRULE:FREQ=WEEKLY;COUNT=3",
    ]);
    let moved = event(&[
        "RECURRENCE-ID;TZID=America/New_York:20240108T090000",
        "DTSTART;TZID=America/New_York:20240109T110000",
        "DTEND;TZID=America/New_York:20240109T120000",
    ]);
    let extra = event(&[
        "RECURRENCE-ID;TZID=America/New_York:20240102T090000",
        "DTSTART;TZID=America/New_York:20240102T090000",
    ]);
    // A RECURRENCE-ID in UTC matches the instance at the same instant;
    // without DTSTART, the override starts there.
    let utc_id = event(&["RECURRENCE-ID:20240115T140000Z", "DURATION:PT2H"]);
    let found = run(&format!("{moved}{master}{extra}{utc_id}"), YEAR_2024);
    assert_eq!(found.master, Some(1));
    assert_eq!(
        spans(&found),
        [
            span("20240101T140000", "20240101T150000"),
            span("20240102T140000", "20240102T140000"),
            span("20240109T160000", "20240109T170000"),
            span("20240115T140000", "20240115T160000"),
        ]
    );
    let sources: Vec<Source> = found.instances.iter().map(|i| i.source).collect();
    assert_eq!(
        sources,
        [
            Source::Master,
            Source::Override(2),
            Source::Override(0),
            Source::Override(3)
        ]
    );
    // An override moved into the range from far outside it.
    let far = event(&[
        "RECURRENCE-ID;TZID=America/New_York:20240115T090000",
        "DTSTART;TZID=America/New_York:20240601T090000",
    ]);
    let found = run(
        &format!("{master}{far}"),
        ("20240601T000000", "20240602T000000"),
    );
    assert_eq!(found.instances.len(), 1);
    assert_eq!(found.instances[0].source, Source::Override(1));
    // Overrides alone.
    let found = run(&moved, YEAR_2024);
    assert_eq!(found.master, None);
    assert_eq!(found.instances.len(), 1);
}

#[test]
fn this_and_future_moves_later_instances() {
    let master = event(&[
        "DTSTART;TZID=America/New_York:20240101T090000",
        "DTEND;TZID=America/New_York:20240101T100000",
        "RRULE:FREQ=DAILY;COUNT=5",
    ]);
    let future = event(&[
        "RECURRENCE-ID;RANGE=THISANDFUTURE;TZID=America/New_York:20240103T090000",
        "DTSTART;TZID=America/New_York:20240103T110000",
        "DTEND;TZID=America/New_York:20240103T113000",
    ]);
    let found = run(&format!("{master}{future}"), YEAR_2024);
    assert_eq!(
        spans(&found),
        [
            span("20240101T140000", "20240101T150000"),
            span("20240102T140000", "20240102T150000"),
            span("20240103T160000", "20240103T163000"),
            span("20240104T160000", "20240104T163000"),
            span("20240105T160000", "20240105T163000"),
        ]
    );
    let sources: Vec<Source> = found.instances.iter().map(|i| i.source).collect();
    assert_eq!(
        sources,
        [
            Source::Master,
            Source::Master,
            Source::Override(1),
            Source::Range(1),
            Source::Range(1)
        ]
    );
    // The recurrence identifiers stay the original starts.
    assert_eq!(
        found.instances[4].recurrence_id.to_string(),
        "20240105T090000"
    );
    // A shifted instance is found from a range only its move reaches.
    let found = run(
        &format!("{master}{future}"),
        ("20240105T160000", "20240105T161000"),
    );
    assert_eq!(found.instances.len(), 1);
}

#[test]
fn until_in_utc_is_compared_as_an_instant() {
    let rule = |until: &str| {
        event(&[
            "DTSTART;TZID=America/New_York:20240101T090000",
            &format!("RRULE:FREQ=DAILY;UNTIL={until}"),
        ])
    };
    assert_eq!(run(&rule("20240103T140000Z"), YEAR_2024).instances.len(), 3);
    assert_eq!(run(&rule("20240103T135959Z"), YEAR_2024).instances.len(), 2);
}

#[test]
fn infinite_rules_are_bounded() {
    let body = event(&[
        "DTSTART;TZID=America/New_York:19700105T090000",
        "DURATION:P3D",
        "RRULE:FREQ=WEEKLY",
    ]);
    // Decades later: only the weeks near the range are visited (2 800
    // weeks from 1970), with the zone's onsets of 2023 and 2024; the
    // instance that started three days before the range overlaps it.
    let found = try_run(
        &body,
        None,
        ("20240103T000000", "20240104T000000"),
        Budget {
            max_instances: 10,
            max_steps: 1_000,
        },
    )
    .unwrap();
    assert_eq!(spans(&found), [span("20240101T140000", "20240104T140000")]);
    assert!(!found.truncated);
    let found = try_run(
        &body,
        None,
        YEAR_2024,
        Budget {
            max_instances: 10,
            max_steps: 100_000,
        },
    )
    .unwrap();
    assert_eq!(found.instances.len(), 10);
    assert!(found.truncated);
    // A rule that never matches again ends within the step budget.
    let never = event(&[
        "DTSTART:20240101T000000Z",
        "RRULE:FREQ=SECONDLY;BYMONTH=2;BYMONTHDAY=30",
    ]);
    let found = try_run(
        &never,
        None,
        ("20240102T000000", "99991231T000000"),
        Budget {
            max_instances: 10,
            max_steps: 10_000,
        },
    )
    .unwrap();
    assert!(found.instances.is_empty());
    assert!(found.truncated);
}

#[test]
fn to_dos() {
    let due = item(
        "VTODO",
        &[
            "DUE;TZID=America/New_York:20240105T170000",
            "RRULE:FREQ=WEEKLY;COUNT=2",
        ],
    );
    assert_eq!(
        spans(&run(&due, YEAR_2024)),
        [
            span("20240105T220000", "20240105T220000"),
            span("20240112T220000", "20240112T220000"),
        ]
    );
    let both = item(
        "VTODO",
        &["DTSTART:20240105T100000Z", "DUE:20240105T120000Z"],
    );
    assert_eq!(
        spans(&run(&both, YEAR_2024)),
        [span("20240105T100000", "20240105T120000")]
    );
    // A to-do due at the end of the range is returned, for the VTODO
    // test of RFC 4791 §9.9 (start < DUE and end >= DUE) to match it,
    // though the VEVENT test does not.
    let range = ("20240101T000000", "20240105T220000");
    assert_eq!(overlaps(&due, range), [false]);
    let range = ("20240105T215959", "20240106T000000");
    assert_eq!(overlaps(&due, range), [true]);
    let undated = item("VTODO", &["SUMMARY:Someday"]);
    let found = run(&undated, YEAR_2024);
    assert!(found.undated);
    assert!(found.instances.is_empty());
    let journal = item("VJOURNAL", &["DTSTART;VALUE=DATE:20240105"]);
    assert_eq!(
        spans(&run(&journal, YEAR_2024)),
        [span("20240105T000000", "20240106T000000")]
    );
}

#[test]
fn refuses_inconsistent_components() {
    let fail = |body: &str| try_run(body, None, YEAR_2024, Budget::DEFAULT).unwrap_err();
    let master = event(&["DTSTART:20240101T090000Z", "RRULE:FREQ=DAILY"]);
    assert_eq!(fail(&format!("{master}{master}")), InstanceError::Structure);
    let id = event(&["RECURRENCE-ID:20240102T090000Z", "DTSTART:20240102T100000Z"]);
    assert_eq!(fail(&format!("{master}{id}{id}")), InstanceError::Structure);
    assert_eq!(
        fail(&event(&["SUMMARY:No start"])),
        InstanceError::MissingStart
    );
    assert_eq!(
        fail(&event(&["DTSTART;TZID=Mars/Olympus:20240101T090000"])),
        InstanceError::UnknownTimeZone
    );
    assert_eq!(
        fail(&event(&[
            "DTSTART:20240101T090000Z",
            "EXDATE;TZID=Mars/Olympus:20240102T090000"
        ])),
        InstanceError::UnknownTimeZone
    );
    assert_eq!(
        fail(&event(&[
            "DTSTART:20240101T090000Z",
            "RRULE:FREQ=DAILY;COUNT=0"
        ])),
        InstanceError::InvalidValue
    );
    assert_eq!(fail(&event(&["DTSTART:2024"])), InstanceError::InvalidValue);
    assert_eq!(
        InstanceError::Structure.to_string(),
        "conflicting recurrence components"
    );
}

#[test]
fn negative_and_odd_durations() {
    let backwards = event(&["DTSTART:20240101T090000Z", "DTEND:20240101T080000Z"]);
    assert_eq!(
        spans(&run(&backwards, YEAR_2024)),
        [span("20240101T090000", "20240101T090000")]
    );
    let negative = event(&["DTSTART:20240101T090000Z", "DURATION:-PT1H"]);
    assert_eq!(
        spans(&run(&negative, YEAR_2024)),
        [span("20240101T090000", "20240101T090000")]
    );
    // A UTC start keeps 24-hour days.
    let utc_days = event(&["DTSTART:20240101T090000Z", "DURATION:P1DT1H"]);
    assert_eq!(
        spans(&run(&utc_days, YEAR_2024)),
        [span("20240101T090000", "20240102T100000")]
    );
}

#[test]
fn daily_events_keep_their_wall_clock_for_years() {
    let body = event(&[
        "DTSTART;TZID=America/New_York:20200101T090000",
        "DURATION:P1D",
        "RRULE:FREQ=DAILY",
    ]);
    let found = run(&body, ("20240101T000000", "20280101T000000"));
    // From 2023-12-31, which ends in the range, to 2027-12-31.
    assert_eq!(found.instances.len(), 1462);
    assert!(!found.truncated);
    let ny = new_york();
    for instance in &found.instances {
        let start = ny.to_local(instance.start).unwrap();
        let end = ny.to_local(instance.end).unwrap();
        assert_eq!(start.to_string()[8..], *"T090000");
        assert_eq!(end.to_string()[8..], *"T090000");
        assert_eq!(end.date.days() - start.date.days(), 1);
    }
}

#[test]
fn extreme_ranges_do_not_overflow() {
    let calendar = calendar(&event(&[
        "DTSTART;TZID=America/New_York:00000101T000000",
        "DURATION:P4294967295DT4294967295S",
        "RRULE:FREQ=YEARLY;INTERVAL=1000",
        "RDATE;VALUE=PERIOD:99991231T235959Z/P1D",
    ]));
    let zones = Timezones::from_calendar(&calendar).unwrap();
    let components: Vec<&Component> = calendar.components_named("VEVENT").collect();
    for range in [i64::MIN..i64::MAX, i64::MAX - 1..i64::MAX, 0..1] {
        let found = expand(&components, &zones, range, Budget::DEFAULT).unwrap();
        assert!(found.instances.len() <= 11);
    }
}

#[test]
fn generated_starts_in_gaps_and_overlaps() {
    let hourly = |start: &str| {
        event(&[
            &format!("DTSTART;TZID=America/New_York:{start}"),
            "RRULE:FREQ=HOURLY;COUNT=5",
        ])
    };
    // 02:00 does not exist on 2007-03-11: it is 03:00 EDT, which the
    // next occurrence also is, so it counts once.
    let starts: Vec<String> = spans(&run(&hourly("20070311T000000"), YEAR_2007))
        .into_iter()
        .map(|(start, _)| start)
        .collect();
    assert_eq!(
        starts,
        [
            "20070311T050000",
            "20070311T060000",
            "20070311T070000",
            "20070311T080000"
        ]
    );
    // 01:00 occurs twice on 2007-11-04: the first, in EDT.
    let starts: Vec<String> = spans(&run(&hourly("20071104T000000"), YEAR_2007))
        .into_iter()
        .map(|(start, _)| start)
        .collect();
    assert_eq!(
        starts,
        [
            "20071104T040000",
            "20071104T050000",
            "20071104T070000",
            "20071104T080000",
            "20071104T090000"
        ]
    );
}

/// A daily event of 20 instances in the zone `H` of `zone`.
fn in_hostile_zone(zone: &str) -> String {
    let event = event(&[
        "DTSTART;TZID=H:20240101T090000",
        "RRULE:FREQ=DAILY;COUNT=20",
    ]);
    format!("{zone}{event}")
}

fn steps(max_steps: usize) -> Budget {
    Budget {
        max_instances: 100,
        max_steps,
    }
}

#[test]
fn time_zone_work_counts_against_the_budget() {
    // Every lookup goes back to year 1, but each year of the zone is
    // computed once per expansion.
    let one = in_hostile_zone(&never_matching(1));
    let found = try_run(&one, None, YEAR_2024, steps(100_000)).unwrap();
    assert_eq!(found.instances.len(), 20);
    assert!(!found.truncated);
    assert_eq!(spans(&found)[0], span("20240101T200000", "20240101T200000"));
    // The same work does not fit in 10 000 steps: the expansion stops
    // and says so, rather than use offsets found with part of the onsets.
    let found = try_run(&one, None, YEAR_2024, steps(10_000)).unwrap();
    assert!(found.instances.is_empty());
    assert!(found.truncated);
    // The largest zone accepted: truncated within the default budget.
    let most = in_hostile_zone(&never_matching(TimeZone::MAX_OBSERVANCES));
    let found = try_run(&most, None, YEAR_2024, Budget::DEFAULT).unwrap();
    assert!(found.truncated);
    // Sub-daily observance rules are refused with the zone.
    let secondly = never_matching(1).replace("FREQ=YEARLY", "FREQ=SECONDLY");
    let calendar = calendar(&secondly);
    assert_eq!(Timezones::from_calendar(&calendar), Err(InvalidValue));
}

#[test]
fn rules_share_one_budget() {
    // The first rule, which matches nothing (each minute has one
    // candidate, not two), spends the steps; the second, which matches
    // every day, gets none of its own.
    let body = event(&[
        "DTSTART:20240101T000000Z",
        "RRULE:FREQ=MINUTELY;BYSECOND=1;BYSETPOS=2",
        "RRULE:FREQ=DAILY",
    ]);
    let found = try_run(&body, None, YEAR_2024, steps(10_000)).unwrap();
    assert!(found.truncated);
    assert!(found.instances.len() <= 1, "{}", found.instances.len());
    let found = try_run(&body, None, YEAR_2024, steps(10_000_000)).unwrap();
    assert!(found.truncated);
    assert_eq!(found.instances.len(), 100);
    // A trailing semicolon is accepted in a rule.
    let body = event(&["DTSTART:20240101T000000Z", "RRULE:FREQ=DAILY;COUNT=3;"]);
    assert_eq!(run(&body, YEAR_2024).instances.len(), 3);
}

#[test]
fn explicit_ends_are_tested_strictly() {
    // RFC 4791 §9.9: with DTEND, start < DTEND and end > DTSTART, even
    // when DTEND equals DTSTART; without DTEND, a zero length matches at
    // the start of the range.
    let at_start = ("20240101T140000", "20240102T000000");
    for (lines, explicit, matched) in [
        (&["DTEND:20240101T140000Z"][..], true, false),
        (&["DURATION:PT0S"][..], false, true),
        (&[][..], false, true),
        (&["DTEND:20240101T150000Z"][..], true, true),
    ] {
        let mut all = alloc::vec!["DTSTART:20240101T140000Z"];
        all.extend_from_slice(lines);
        assert_eq!(overlaps(&event(&all), at_start), [matched], "{lines:?}");
        let found = run(&event(&all), YEAR_2024);
        assert_eq!(found.instances[0].explicit_end, explicit, "{lines:?}");
    }
    // An RDATE period with an end is explicit, one with a duration not.
    let periods = event(&[
        "DTSTART:20240101T140000Z",
        "RDATE;VALUE=PERIOD:20240102T140000Z/20240102T140000Z,\
         20240103T140000Z/PT0S",
    ]);
    let found = run(&periods, YEAR_2024);
    let explicit: Vec<bool> = found.instances.iter().map(|i| i.explicit_end).collect();
    assert_eq!(explicit, [false, true, false]);
    let range = ("20240102T140000", "20240104T000000");
    assert_eq!(overlaps(&periods, range), [false, true]);
}

#[test]
fn instances_share_their_zone() {
    // The instances of a rule, and the values of an RDATE list, hold one
    // copy of the TZID, however many they are.
    let found = run(
        &event(&[
            "DTSTART;TZID=America/New_York:20240101T090000",
            "RRULE:FREQ=DAILY;COUNT=5",
            "RDATE;TZID=America/New_York:20240201T090000,20240202T090000",
        ]),
        YEAR_2024,
    );
    let zones: Vec<&alloc::sync::Arc<str>> = found
        .instances
        .iter()
        .filter_map(|i| match &i.recurrence_id {
            DateOrDateTime::DateTime(DateTime {
                zone: Zone::Tzid(tzid),
                ..
            }) => Some(tzid),
            _ => None,
        })
        .collect();
    assert_eq!(zones.len(), 7);
    assert!(
        zones[..5]
            .iter()
            .all(|z| alloc::sync::Arc::ptr_eq(z, zones[0]))
    );
    assert!(alloc::sync::Arc::ptr_eq(zones[5], zones[6]));
}
