use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::icalendar::fixtures::local;
use crate::icalendar::value::{LocalDateTime, Zone};

fn floating(text: &str) -> DateOrDateTime {
    DateOrDateTime::DateTime(DateTime::parse(text, None).unwrap())
}

fn all(rule: &str, start: &DateOrDateTime) -> Vec<String> {
    Recur::parse(rule)
        .unwrap()
        .occurrences(start)
        .map(|at| at.to_string())
        .collect()
}

#[test]
fn parses_every_part() {
    let rule = Recur::parse(
        "freq=yearly;UNTIL=20201231T235959Z;INTERVAL=2;BYSECOND=0,60;BYMINUTE=59;\
         BYHOUR=0,23;BYDAY=MO,+1TU,-53su;BYMONTHDAY=1,-31;BYYEARDAY=+366,-1;\
         BYMONTH=12;BYSETPOS=-366,1;WKST=su",
    )
    .unwrap();
    assert_eq!(rule.frequency, Frequency::Yearly);
    assert_eq!(
        rule.until,
        Some(DateOrDateTime::DateTime(
            DateTime::parse("20201231T235959Z", None).unwrap()
        ))
    );
    assert_eq!(rule.interval(), 2);
    assert_eq!(rule.by_second, [0, 60]);
    assert_eq!(rule.by_hour, [0, 23]);
    assert_eq!(
        rule.by_day,
        [
            WeekdayNum {
                ordinal: None,
                weekday: Weekday::Monday
            },
            WeekdayNum {
                ordinal: Some(1),
                weekday: Weekday::Tuesday
            },
            WeekdayNum {
                ordinal: Some(-53),
                weekday: Weekday::Sunday
            },
        ]
    );
    assert_eq!(rule.by_month_day, [1, -31]);
    assert_eq!(rule.by_year_day, [366, -1]);
    assert_eq!(rule.by_set_pos, [-366, 1]);
    assert_eq!(rule.week_start(), Weekday::Sunday);
    assert_eq!(
        rule.to_string(),
        "FREQ=YEARLY;UNTIL=20201231T235959Z;INTERVAL=2;BYSECOND=0,60;BYMINUTE=59;\
         BYHOUR=0,23;BYDAY=MO,1TU,-53SU;BYMONTHDAY=1,-31;BYYEARDAY=366,-1;\
         BYMONTH=12;BYSETPOS=-366,1;WKST=SU"
    );
    assert_eq!(Recur::parse(&rule.to_string()).unwrap(), rule);
}

#[test]
fn round_trips() {
    for text in [
        "FREQ=DAILY",
        "FREQ=WEEKLY;COUNT=3;INTERVAL=1;WKST=MO",
        "FREQ=MONTHLY;UNTIL=19971224;BYDAY=-1FR",
        "FREQ=HOURLY;UNTIL=19971224T000000;BYMINUTE=0,30",
        "FREQ=YEARLY;BYDAY=TH;BYWEEKNO=-1,53",
        "FREQ=SECONDLY;BYSECOND=1;BYSETPOS=1",
    ] {
        let rule = Recur::parse(text).unwrap();
        assert_eq!(rule.to_string(), text);
        assert_eq!(rule.interval(), rule.interval.unwrap_or(1));
    }
    // Any order is read; FREQ is written first.
    let rule = Recur::parse("COUNT=2;FREQ=DAILY").unwrap();
    assert_eq!(rule.to_string(), "FREQ=DAILY;COUNT=2");
}

#[test]
fn refuses_malformed_rules() {
    for text in [
        "",
        "COUNT=1",
        "FREQ=DAILY;;",
        ";FREQ=DAILY",
        ";",
        "FREQ=DAILY;;COUNT=1",
        "FREQ=FORTNIGHTLY",
        "FREQ=DAILY;FREQ=DAILY",
        "FREQ=DAILY;COUNT=1;COUNT=2",
        "FREQ=DAILY;COUNT=2;UNTIL=19970101",
        "FREQ=DAILY;COUNT=0",
        "FREQ=DAILY;COUNT=-1",
        "FREQ=DAILY;INTERVAL=0",
        "FREQ=DAILY;INTERVAL=99999999999",
        "FREQ=DAILY;UNTIL=1997",
        "FREQ=DAILY;UNTIL=19970230",
        "FREQ=DAILY;UNTIL=19970101T250000Z",
        "FREQ=DAILY;BYSECOND=61",
        "FREQ=DAILY;BYSECOND=001",
        "FREQ=DAILY;BYMINUTE=60",
        "FREQ=DAILY;BYHOUR=24",
        "FREQ=DAILY;BYHOUR=+1",
        "FREQ=DAILY;BYHOUR=",
        "FREQ=DAILY;BYHOUR=1,",
        "FREQ=MONTHLY;BYMONTHDAY=0",
        "FREQ=MONTHLY;BYMONTHDAY=32",
        "FREQ=MONTHLY;BYMONTHDAY=-32",
        "FREQ=YEARLY;BYYEARDAY=367",
        "FREQ=YEARLY;BYYEARDAY=0001",
        "FREQ=YEARLY;BYWEEKNO=54",
        "FREQ=YEARLY;BYMONTH=0",
        "FREQ=YEARLY;BYMONTH=13",
        "FREQ=YEARLY;BYMONTH=-1",
        "FREQ=MONTHLY;BYDAY=XX",
        "FREQ=MONTHLY;BYDAY=0MO",
        "FREQ=MONTHLY;BYDAY=54MO",
        "FREQ=MONTHLY;BYDAY=M",
        "FREQ=MONTHLY;BYDAY=1éO",
        "FREQ=MONTHLY;BYSETPOS=0;BYDAY=MO",
        "FREQ=MONTHLY;BYSETPOS=367;BYDAY=MO",
        "FREQ=WEEKLY;WKST=XX",
        "FREQ=DAILY;RSCALE=GREGORIAN",
        "FREQ=DAILY;SKIP=FORWARD",
        "FREQ=DAILY;X-NAME=1",
        "FREQ",
    ] {
        assert_eq!(Recur::parse(text), Err(InvalidValue), "{text}");
    }
}

#[test]
fn accepts_one_trailing_semicolon() {
    for (text, written) in [
        ("FREQ=DAILY;", "FREQ=DAILY"),
        (
            "FREQ=WEEKLY;COUNT=3;BYDAY=MO;",
            "FREQ=WEEKLY;COUNT=3;BYDAY=MO",
        ),
    ] {
        let rule = Recur::parse(text).unwrap();
        assert_eq!(rule.to_string(), written);
        assert_eq!(Recur::parse(written), Ok(rule));
    }
}

#[test]
fn refuses_parts_the_frequency_forbids() {
    for text in [
        "FREQ=MONTHLY;BYWEEKNO=1",
        "FREQ=DAILY;BYYEARDAY=1",
        "FREQ=WEEKLY;BYYEARDAY=1",
        "FREQ=MONTHLY;BYYEARDAY=1",
        "FREQ=WEEKLY;BYMONTHDAY=1",
        "FREQ=WEEKLY;BYDAY=1MO",
        "FREQ=DAILY;BYDAY=-1MO",
        "FREQ=YEARLY;BYWEEKNO=1;BYDAY=1MO",
        "FREQ=MONTHLY;BYSETPOS=1",
        "FREQ=MONTHLY;BYSETPOS=1;WKST=MO;COUNT=2",
    ] {
        assert_eq!(Recur::parse(text), Err(InvalidValue), "{text}");
    }
    for text in [
        "FREQ=HOURLY;BYYEARDAY=1",
        "FREQ=YEARLY;BYWEEKNO=1;BYDAY=MO",
        "FREQ=DAILY;BYMONTHDAY=1",
        "FREQ=YEARLY;BYDAY=1MO",
    ] {
        assert!(Recur::parse(text).is_ok(), "{text}");
    }
}

#[test]
fn reads_rrule_properties() {
    let property = crate::icalendar::Property::new("RRULE", "FREQ=DAILY;COUNT=2");
    assert_eq!(property.recur().unwrap().count, Some(2));
}

#[test]
fn start_counts_even_when_the_rule_skips_it() {
    // A Wednesday start of a Monday rule: the start, then two Mondays.
    assert_eq!(
        all("FREQ=WEEKLY;COUNT=3;BYDAY=MO", &floating("20240103T100000")),
        ["20240103T100000", "20240108T100000", "20240115T100000"]
    );
}

#[test]
fn skips_dates_that_do_not_exist() {
    // February 29 only in leap years.
    assert_eq!(
        all("FREQ=YEARLY;COUNT=3", &floating("20000229T000000")),
        ["20000229T000000", "20040229T000000", "20080229T000000"]
    );
    // The 31st only in long months.
    assert_eq!(
        all("FREQ=MONTHLY;COUNT=4", &floating("20240131T080000")),
        [
            "20240131T080000",
            "20240331T080000",
            "20240531T080000",
            "20240731T080000"
        ]
    );
    // No fifth Monday in February 2024.
    assert_eq!(
        all(
            "FREQ=MONTHLY;COUNT=3;BYDAY=5MO",
            &floating("20240129T080000")
        ),
        ["20240129T080000", "20240429T080000", "20240729T080000"]
    );
}

#[test]
fn dates_ignore_times() {
    let start = DateOrDateTime::Date(Date::new(2024, 1, 1).unwrap());
    assert_eq!(
        all("FREQ=DAILY;COUNT=3;BYHOUR=9", &start),
        ["20240101T000000", "20240102T000000", "20240103T000000"]
    );
    // A date UNTIL includes its day.
    assert_eq!(
        all("FREQ=DAILY;UNTIL=20240102", &start),
        ["20240101T000000", "20240102T000000"]
    );
    // A sub-daily rule reaches midnight once a day.
    assert_eq!(
        all("FREQ=HOURLY;COUNT=3", &start),
        ["20240101T000000", "20240102T000000", "20240103T000000"]
    );
}

#[test]
fn week_numbers() {
    // Week 53 exists in 2015 and 2020 (ISO 8601, Monday start).
    assert_eq!(
        all(
            "FREQ=YEARLY;COUNT=3;BYWEEKNO=53;BYDAY=MO",
            &floating("20151228T000000")
        ),
        ["20151228T000000", "20201228T000000", "20261228T000000"]
    );
    // The last week; its Monday may fall in the year before or after.
    assert_eq!(
        all(
            "FREQ=YEARLY;COUNT=3;BYWEEKNO=-1;BYDAY=MO",
            &floating("20231225T000000")
        ),
        ["20231225T000000", "20241223T000000", "20251222T000000"]
    );
    // Week 1 starts in the previous December (2024-12-30, a Monday).
    assert_eq!(
        all(
            "FREQ=YEARLY;COUNT=2;BYWEEKNO=1;BYDAY=MO",
            &floating("20240101T000000")
        ),
        ["20240101T000000", "20241230T000000"]
    );
    // Without BYDAY, the weekday of DTSTART.
    assert_eq!(
        all(
            "FREQ=YEARLY;COUNT=2;BYWEEKNO=2",
            &floating("20240110T000000")
        ),
        ["20240110T000000", "20250108T000000"]
    );
}

#[test]
fn year_days_and_set_positions() {
    assert_eq!(
        all(
            "FREQ=YEARLY;COUNT=3;BYYEARDAY=-1",
            &floating("20231231T120000")
        ),
        ["20231231T120000", "20241231T120000", "20251231T120000"]
    );
    // The last second of each year, from a product of 527 040 times.
    let rule = "FREQ=YEARLY;COUNT=2;BYMONTH=12;BYMONTHDAY=31;BYHOUR=0,1,2,3,4,5,6,\
                7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23;BYMINUTE=0,1,2,3,4,5,\
                6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,\
                30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,\
                53,54,55,56,57,58,59;BYSECOND=59;BYSETPOS=-1";
    assert_eq!(
        all(rule, &floating("20231231T235959")),
        ["20231231T235959", "20241231T235959"]
    );
    // The last weekday of the month at both hours, positions in order.
    assert_eq!(
        all(
            "FREQ=MONTHLY;COUNT=4;BYDAY=MO,TU,WE,TH,FR;BYHOUR=9,17;BYSETPOS=-1,-2",
            &floating("20240131T090000")
        ),
        [
            "20240131T090000",
            "20240131T170000",
            "20240229T090000",
            "20240229T170000"
        ]
    );
}

#[test]
fn sub_daily_limits() {
    assert_eq!(
        all(
            "FREQ=HOURLY;COUNT=4;BYHOUR=0,12;BYMINUTE=15,45",
            &floating("20240101T001500")
        ),
        [
            "20240101T001500",
            "20240101T004500",
            "20240101T121500",
            "20240101T124500"
        ]
    );
    assert_eq!(
        all(
            "FREQ=SECONDLY;COUNT=3;BYMONTH=3;BYMINUTE=0;BYSECOND=0,30",
            &floating("20240229T235959")
        ),
        ["20240229T235959", "20240301T000000", "20240301T000030"]
    );
    assert_eq!(
        all(
            "FREQ=MINUTELY;INTERVAL=7;COUNT=3;BYHOUR=10",
            &floating("20240101T095800")
        ),
        ["20240101T095800", "20240101T100500", "20240101T101200"]
    );
}

#[test]
fn pathological_rules_end_within_the_budget() {
    let budget = Budget {
        max_instances: 10,
        max_steps: 50_000,
    };
    for (rule, start) in [
        ("FREQ=SECONDLY;BYMONTH=2;BYMONTHDAY=30", "20240101T000000"),
        ("FREQ=YEARLY;BYMONTHDAY=31;BYMONTH=2", "20240101T000000"),
        ("FREQ=MINUTELY;BYMONTH=2;BYMONTHDAY=30", "20240101T000000"),
        ("FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30", "20240101T000000"),
        ("FREQ=MONTHLY;BYMONTHDAY=30;BYMONTH=2", "20240101T000000"),
        (
            "FREQ=WEEKLY;BYMONTH=2;BYDAY=MO;BYHOUR=25",
            "20240101T000000",
        ),
        ("FREQ=YEARLY;BYWEEKNO=53;BYMONTH=6", "20240101T000000"),
    ] {
        let rule = match Recur::parse(rule) {
            Ok(rule) => rule,
            Err(_) => {
                let mut rule = Recur::parse("FREQ=WEEKLY;BYMONTH=2;BYDAY=MO").unwrap();
                rule.by_hour = vec![25];
                rule
            }
        };
        let mut occurrences = rule.occurrences(&floating(start)).with_budget(budget);
        assert_eq!(
            occurrences.next(),
            Some(local(start)),
            "{rule} starts with DTSTART"
        );
        assert_eq!(occurrences.next(), None, "{rule}");
        assert!(occurrences.steps() <= budget.max_steps + 400, "{rule}");
    }
    // No budget is needed when the years run out first.
    let mut yearly = Recur::parse("FREQ=YEARLY;BYMONTHDAY=31;BYMONTH=2")
        .unwrap()
        .occurrences(&floating("99000101T000000"));
    assert_eq!(yearly.by_ref().count(), 1);
    assert!(!yearly.truncated());
}

#[test]
fn budgets_report_truncation() {
    let rule = Recur::parse("FREQ=SECONDLY").unwrap();
    let mut capped = rule
        .occurrences(&floating("20240101T000000"))
        .with_budget(Budget {
            max_instances: 5,
            max_steps: 1_000,
        });
    assert_eq!(capped.by_ref().count(), 5);
    assert!(capped.truncated());
    let mut ended = Recur::parse("FREQ=DAILY;COUNT=5")
        .unwrap()
        .occurrences(&floating("20240101T000000"))
        .with_budget(Budget {
            max_instances: 5,
            max_steps: 1_000,
        });
    assert_eq!(ended.by_ref().count(), 5);
    assert!(!ended.truncated());
}

#[test]
fn years_past_9999_end_the_iteration() {
    let mut daily = Recur::parse("FREQ=DAILY;INTERVAL=1000")
        .unwrap()
        .occurrences(&floating("99950101T000000"));
    assert_eq!(daily.by_ref().count(), 2);
    assert!(!daily.truncated());
    let mut weekly = Recur::parse("FREQ=WEEKLY;BYDAY=SU")
        .unwrap()
        .occurrences(&floating("99991226T000000"));
    assert_eq!(weekly.by_ref().last(), Some(local("99991226T000000")));
    let mut secondly = Recur::parse("FREQ=SECONDLY")
        .unwrap()
        .occurrences(&floating("99991231T235958"));
    assert_eq!(secondly.by_ref().count(), 2);
    assert!(!secondly.truncated());
}

#[test]
fn bounds_skip_and_stop() {
    let rule = Recur::parse("FREQ=DAILY").unwrap();
    let start = floating("19700101T090000");
    // An infinite rule queried decades later stays cheap.
    let mut window = rule
        .occurrences(&start)
        .starting_at(local("20240301T000000"))
        .ending_at(local("20240303T235959"));
    let found: Vec<String> = window.by_ref().map(|at| at.to_string()).collect();
    assert_eq!(
        found,
        ["20240301T090000", "20240302T090000", "20240303T090000"]
    );
    assert!(window.steps() < 20, "{}", window.steps());
    // With COUNT, occurrences before the bound still count.
    let counted = Recur::parse("FREQ=DAILY;COUNT=5").unwrap();
    let found: Vec<String> = counted
        .occurrences(&start)
        .starting_at(local("19700103T090000"))
        .map(|at| at.to_string())
        .collect();
    assert_eq!(
        found,
        ["19700103T090000", "19700104T090000", "19700105T090000"]
    );
    let hourly = Recur::parse("FREQ=HOURLY;COUNT=100000").unwrap();
    let found: Vec<String> = hourly
        .occurrences(&start)
        .starting_at(local("19700201T000000"))
        .ending_at(local("19700201T020000"))
        .map(|at| at.to_string())
        .collect();
    assert_eq!(
        found,
        ["19700201T000000", "19700201T010000", "19700201T020000"]
    );
    // A DTSTART after the upper bound gives nothing.
    assert_eq!(
        rule.occurrences(&start)
            .ending_at(local("19691231T000000"))
            .next(),
        None
    );
}

#[test]
fn until_can_be_replaced() {
    let rule = Recur::parse("FREQ=DAILY;UNTIL=20240103T000000Z").unwrap();
    let start = DateOrDateTime::DateTime(DateTime {
        local: local("20240101T090000"),
        zone: Zone::Tzid(String::from("Asia/Tokyo")),
    });
    assert_eq!(rule.occurrences(&start).count(), 2);
    let until = Some(local("20240103T090000"));
    assert_eq!(rule.occurrences(&start).with_until(until).count(), 3);
    assert_eq!(
        rule.occurrences(&start).with_until(None).take(10).count(),
        10
    );
}

#[test]
fn rules_built_in_code_do_not_panic() {
    let mut rule = Recur::new(Frequency::Yearly);
    rule.interval = Some(0);
    rule.by_month = vec![0, 13, 255];
    rule.by_month_day = vec![0, 99, -99];
    rule.by_year_day = vec![i16::MIN, i16::MAX];
    rule.by_week_no = vec![i8::MIN, i8::MAX];
    rule.by_set_pos = vec![0, i16::MAX];
    rule.by_day = vec![WeekdayNum {
        ordinal: Some(i8::MIN),
        weekday: Weekday::Friday,
    }];
    rule.count = Some(0);
    assert_eq!(rule.occurrences(&floating("20240101T000000")).count(), 0);
    rule.count = None;
    let mut occurrences = rule
        .occurrences(&floating("20240101T000000"))
        .with_budget(Budget {
            max_instances: 10,
            max_steps: 10_000,
        });
    assert_eq!(occurrences.by_ref().count(), 1);
    for frequency in [Frequency::Yearly, Frequency::Weekly, Frequency::Minutely] {
        let mut large = Recur::new(frequency);
        large.interval = Some(u32::MAX);
        assert_eq!(large.occurrences(&floating("20240101T000000")).count(), 1);
    }
    assert_eq!(Weekday::of(Date::new(2024, 1, 1).unwrap()), Weekday::Monday);
    assert_eq!(Weekday::from_index(6), Some(Weekday::Sunday));
    assert_eq!(Weekday::from_index(7), None);
    let _ = LocalDateTime::midnight(Date::MAX);
}

#[test]
fn leap_seconds_are_not_distinct_occurrences() {
    // BYSECOND=60 would be the instant of the next minute's second 0.
    assert_eq!(
        all(
            "FREQ=MINUTELY;COUNT=3;BYSECOND=0,60",
            &floating("20240101T000000")
        ),
        ["20240101T000000", "20240101T000100", "20240101T000200"]
    );
    let mut only = Recur::parse("FREQ=MINUTELY;BYSECOND=60")
        .unwrap()
        .occurrences(&floating("20240101T000000"))
        .ending_at(local("20240102T000000"));
    assert_eq!(only.by_ref().count(), 1);
    assert!(!only.truncated());
}

#[test]
fn yearly_week_numbers_count_calendar_years() {
    // The period is the calendar year: the Monday of week 1 of 2025 is
    // in 2024, INTERVAL=2 skips the years 2025 to 2027, and week 1 of
    // 2030 begins in 2029.
    let start = floating("20240101T090000");
    let found: Vec<String> = Recur::parse("FREQ=YEARLY;INTERVAL=2;BYWEEKNO=1;BYDAY=MO")
        .unwrap()
        .occurrences(&start)
        .take(4)
        .map(|at| at.to_string())
        .collect();
    assert_eq!(
        found,
        [
            "20240101T090000",
            "20241230T090000",
            "20280103T090000",
            "20301230T090000"
        ]
    );
}

#[test]
fn periods_past_the_bounds_are_not_built() {
    // A rule that matches nothing ends at the first period past the upper
    // bound or UNTIL, not at year 9999 or with the budget.
    let rule = Recur::parse("FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30").unwrap();
    let start = floating("20000101T000000");
    let mut bounded = rule
        .occurrences(&start)
        .starting_at(local("20050101T000000"))
        .ending_at(local("20101231T235959"));
    assert_eq!(bounded.by_ref().count(), 0);
    assert!(!bounded.truncated());
    assert!(bounded.steps() < 6 * 40, "{}", bounded.steps());
    let mut until = Recur::parse("FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30;UNTIL=20101231")
        .unwrap()
        .occurrences(&start);
    assert_eq!(until.by_ref().count(), 1);
    assert!(until.steps() < 11 * 40, "{}", until.steps());
}
