//! The `RRULE` examples of RFC 5545 §3.8.5.3, all with `DTSTART` in
//! America/New_York; the occurrences are checked on its wall clock, with
//! UTC `UNTIL` values converted through the zone.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::*;
use crate::icalendar::fixtures::new_york;
use crate::icalendar::value::Zone;

/// The occurrences of `rule` from `start`, at most `n`.
fn expand(start: &str, rule: &str, n: usize) -> Vec<String> {
    let rule = Recur::parse(rule).unwrap();
    assert_eq!(Recur::parse(&rule.to_string()).unwrap(), rule);
    let start = DateOrDateTime::DateTime(DateTime::parse(start, Some("America/New_York")).unwrap());
    let mut occurrences = rule.occurrences(&start);
    if let Some(DateOrDateTime::DateTime(until)) = &rule.until
        && until.zone == Zone::Utc
    {
        let local = new_york().to_local(until.local.seconds()).ok();
        occurrences = occurrences.with_until(local);
    }
    occurrences.take(n).map(|at| at.to_string()).collect()
}

/// `YYYYMMDDT` and `time` for each day listed by year and month.
fn on(time: &str, days: &[(u16, u8, &[u8])]) -> Vec<String> {
    days.iter()
        .flat_map(|(year, month, days)| {
            days.iter()
                .map(move |day| format!("{year:04}{month:02}{day:02}T{time}"))
        })
        .collect()
}

fn range(first: u8, last: u8) -> Vec<u8> {
    (first..=last).collect()
}

/// A rule with an end: exactly `expected`.
fn finite(start: &str, rule: &str, expected: &[String]) {
    assert_eq!(expand(start, rule, expected.len() + 10), expected, "{rule}");
}

/// A rule without an end: `expected` first.
fn forever(start: &str, rule: &str, expected: &[String]) {
    assert_eq!(expand(start, rule, expected.len()), expected, "{rule}");
}

const NINE: &str = "090000";

#[test]
fn daily() {
    let start = "19970902T090000";
    finite(
        start,
        "FREQ=DAILY;COUNT=10",
        &on(NINE, &[(1997, 9, &range(2, 11))]),
    );
    finite(
        start,
        "FREQ=DAILY;UNTIL=19971224T000000Z",
        &on(
            NINE,
            &[
                (1997, 9, &range(2, 30)),
                (1997, 10, &range(1, 31)),
                (1997, 11, &range(1, 30)),
                (1997, 12, &range(1, 23)),
            ],
        ),
    );
    let odd: Vec<u8> = (1..=29).step_by(2).collect();
    let even: Vec<u8> = (2..=30).step_by(2).collect();
    forever(
        start,
        "FREQ=DAILY;INTERVAL=2",
        &on(
            NINE,
            &[
                (1997, 9, &even),
                (1997, 10, &even[..12]),
                (1997, 10, &[26, 28, 30]),
                (1997, 11, &odd),
                (1997, 12, &[1, 3]),
            ],
        ),
    );
    finite(
        start,
        "FREQ=DAILY;INTERVAL=10;COUNT=5",
        &on(NINE, &[(1997, 9, &[2, 12, 22]), (1997, 10, &[2, 12])]),
    );
}

#[test]
fn every_day_in_january() {
    let january = on(
        NINE,
        &[
            (1998, 1, &range(1, 31)),
            (1999, 1, &range(1, 31)),
            (2000, 1, &range(1, 31)),
        ],
    );
    let start = "19980101T090000";
    finite(
        start,
        "FREQ=YEARLY;UNTIL=20000131T140000Z;BYMONTH=1;BYDAY=SU,MO,TU,WE,TH,FR,SA",
        &january,
    );
    finite(
        start,
        "FREQ=DAILY;UNTIL=20000131T140000Z;BYMONTH=1",
        &january,
    );
}

#[test]
fn weekly() {
    let start = "19970902T090000";
    finite(
        start,
        "FREQ=WEEKLY;COUNT=10",
        &on(
            NINE,
            &[
                (1997, 9, &[2, 9, 16, 23, 30]),
                (1997, 10, &[7, 14, 21, 28]),
                (1997, 11, &[4]),
            ],
        ),
    );
    finite(
        start,
        "FREQ=WEEKLY;UNTIL=19971224T000000Z",
        &on(
            NINE,
            &[
                (1997, 9, &[2, 9, 16, 23, 30]),
                (1997, 10, &[7, 14, 21, 28]),
                (1997, 11, &[4, 11, 18, 25]),
                (1997, 12, &[2, 9, 16, 23]),
            ],
        ),
    );
    forever(
        start,
        "FREQ=WEEKLY;INTERVAL=2;WKST=SU",
        &on(
            NINE,
            &[
                (1997, 9, &[2, 16, 30]),
                (1997, 10, &[14, 28]),
                (1997, 11, &[11, 25]),
                (1997, 12, &[9, 23]),
                (1998, 1, &[6, 20]),
                (1998, 2, &[3, 17]),
            ],
        ),
    );
    let tuesdays_and_thursdays = on(
        NINE,
        &[
            (1997, 9, &[2, 4, 9, 11, 16, 18, 23, 25, 30]),
            (1997, 10, &[2]),
        ],
    );
    finite(
        start,
        "FREQ=WEEKLY;UNTIL=19971007T000000Z;WKST=SU;BYDAY=TU,TH",
        &tuesdays_and_thursdays,
    );
    finite(
        start,
        "FREQ=WEEKLY;COUNT=10;WKST=SU;BYDAY=TU,TH",
        &tuesdays_and_thursdays,
    );
    finite(
        "19970901T090000",
        "FREQ=WEEKLY;INTERVAL=2;UNTIL=19971224T000000Z;WKST=SU;BYDAY=MO,WE,FR",
        &on(
            NINE,
            &[
                (1997, 9, &[1, 3, 5, 15, 17, 19, 29]),
                (1997, 10, &[1, 3, 13, 15, 17, 27, 29, 31]),
                (1997, 11, &[10, 12, 14, 24, 26, 28]),
                (1997, 12, &[8, 10, 12, 22]),
            ],
        ),
    );
    finite(
        start,
        "FREQ=WEEKLY;INTERVAL=2;COUNT=8;WKST=SU;BYDAY=TU,TH",
        &on(
            NINE,
            &[(1997, 9, &[2, 4, 16, 18, 30]), (1997, 10, &[2, 14, 16])],
        ),
    );
}

#[test]
fn week_start_changes_the_days() {
    let start = "19970805T090000";
    finite(
        start,
        "FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=MO",
        &on(NINE, &[(1997, 8, &[5, 10, 19, 24])]),
    );
    finite(
        start,
        "FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=SU",
        &on(NINE, &[(1997, 8, &[5, 17, 19, 31])]),
    );
}

#[test]
fn monthly_by_day() {
    finite(
        "19970905T090000",
        "FREQ=MONTHLY;COUNT=10;BYDAY=1FR",
        &on(
            NINE,
            &[
                (1997, 9, &[5]),
                (1997, 10, &[3]),
                (1997, 11, &[7]),
                (1997, 12, &[5]),
                (1998, 1, &[2]),
                (1998, 2, &[6]),
                (1998, 3, &[6]),
                (1998, 4, &[3]),
                (1998, 5, &[1]),
                (1998, 6, &[5]),
            ],
        ),
    );
    finite(
        "19970905T090000",
        "FREQ=MONTHLY;UNTIL=19971224T000000Z;BYDAY=1FR",
        &on(
            NINE,
            &[
                (1997, 9, &[5]),
                (1997, 10, &[3]),
                (1997, 11, &[7]),
                (1997, 12, &[5]),
            ],
        ),
    );
    finite(
        "19970907T090000",
        "FREQ=MONTHLY;INTERVAL=2;COUNT=10;BYDAY=1SU,-1SU",
        &on(
            NINE,
            &[
                (1997, 9, &[7, 28]),
                (1997, 11, &[2, 30]),
                (1998, 1, &[4, 25]),
                (1998, 3, &[1, 29]),
                (1998, 5, &[3, 31]),
            ],
        ),
    );
    finite(
        "19970922T090000",
        "FREQ=MONTHLY;COUNT=6;BYDAY=-2MO",
        &on(
            NINE,
            &[
                (1997, 9, &[22]),
                (1997, 10, &[20]),
                (1997, 11, &[17]),
                (1997, 12, &[22]),
                (1998, 1, &[19]),
                (1998, 2, &[16]),
            ],
        ),
    );
    forever(
        "19970902T090000",
        "FREQ=MONTHLY;INTERVAL=2;BYDAY=TU",
        &on(
            NINE,
            &[
                (1997, 9, &[2, 9, 16, 23, 30]),
                (1997, 11, &[4, 11, 18, 25]),
                (1998, 1, &[6, 13, 20, 27]),
                (1998, 3, &[3, 10, 17, 24, 31]),
            ],
        ),
    );
}

#[test]
fn monthly_by_month_day() {
    forever(
        "19970928T090000",
        "FREQ=MONTHLY;BYMONTHDAY=-3",
        &on(
            NINE,
            &[
                (1997, 9, &[28]),
                (1997, 10, &[29]),
                (1997, 11, &[28]),
                (1997, 12, &[29]),
                (1998, 1, &[29]),
                (1998, 2, &[26]),
            ],
        ),
    );
    finite(
        "19970902T090000",
        "FREQ=MONTHLY;COUNT=10;BYMONTHDAY=2,15",
        &on(
            NINE,
            &[
                (1997, 9, &[2, 15]),
                (1997, 10, &[2, 15]),
                (1997, 11, &[2, 15]),
                (1997, 12, &[2, 15]),
                (1998, 1, &[2, 15]),
            ],
        ),
    );
    finite(
        "19970930T090000",
        "FREQ=MONTHLY;COUNT=10;BYMONTHDAY=1,-1",
        &on(
            NINE,
            &[
                (1997, 9, &[30]),
                (1997, 10, &[1, 31]),
                (1997, 11, &[1, 30]),
                (1997, 12, &[1, 31]),
                (1998, 1, &[1, 31]),
                (1998, 2, &[1]),
            ],
        ),
    );
    finite(
        "19970910T090000",
        "FREQ=MONTHLY;INTERVAL=18;COUNT=10;BYMONTHDAY=10,11,12,13,14,15",
        &on(
            NINE,
            &[(1997, 9, &range(10, 15)), (1999, 3, &range(10, 13))],
        ),
    );
    // An invalid date (February 30) is skipped, not moved.
    finite(
        "20070115T090000",
        "FREQ=MONTHLY;BYMONTHDAY=15,30;COUNT=5",
        &on(
            NINE,
            &[(2007, 1, &[15, 30]), (2007, 2, &[15]), (2007, 3, &[15, 30])],
        ),
    );
}

#[test]
fn yearly() {
    finite(
        "19970610T090000",
        "FREQ=YEARLY;COUNT=10;BYMONTH=6,7",
        &on(
            NINE,
            &[
                (1997, 6, &[10]),
                (1997, 7, &[10]),
                (1998, 6, &[10]),
                (1998, 7, &[10]),
                (1999, 6, &[10]),
                (1999, 7, &[10]),
                (2000, 6, &[10]),
                (2000, 7, &[10]),
                (2001, 6, &[10]),
                (2001, 7, &[10]),
            ],
        ),
    );
    let mut first_quarter = on(NINE, &[(1997, 3, &[10])]);
    for year in [1999, 2001, 2003] {
        first_quarter.extend(on(
            NINE,
            &[(year, 1, &[10]), (year, 2, &[10]), (year, 3, &[10])],
        ));
    }
    finite(
        "19970310T090000",
        "FREQ=YEARLY;INTERVAL=2;COUNT=10;BYMONTH=1,2,3",
        &first_quarter,
    );
    finite(
        "19970101T090000",
        "FREQ=YEARLY;INTERVAL=3;COUNT=10;BYYEARDAY=1,100,200",
        &on(
            NINE,
            &[
                (1997, 1, &[1]),
                (1997, 4, &[10]),
                (1997, 7, &[19]),
                (2000, 1, &[1]),
                (2000, 4, &[9]),
                (2000, 7, &[18]),
                (2003, 1, &[1]),
                (2003, 4, &[10]),
                (2003, 7, &[19]),
                (2006, 1, &[1]),
            ],
        ),
    );
    forever(
        "19970519T090000",
        "FREQ=YEARLY;BYDAY=20MO",
        &on(
            NINE,
            &[(1997, 5, &[19]), (1998, 5, &[18]), (1999, 5, &[17])],
        ),
    );
    forever(
        "19970512T090000",
        "FREQ=YEARLY;BYWEEKNO=20;BYDAY=MO",
        &on(
            NINE,
            &[(1997, 5, &[12]), (1998, 5, &[11]), (1999, 5, &[17])],
        ),
    );
    forever(
        "19970313T090000",
        "FREQ=YEARLY;BYMONTH=3;BYDAY=TH",
        &on(
            NINE,
            &[
                (1997, 3, &[13, 20, 27]),
                (1998, 3, &[5, 12, 19, 26]),
                (1999, 3, &[4, 11, 18, 25]),
            ],
        ),
    );
    forever(
        "19970605T090000",
        "FREQ=YEARLY;BYDAY=TH;BYMONTH=6,7,8",
        &on(
            NINE,
            &[
                (1997, 6, &[5, 12, 19, 26]),
                (1997, 7, &[3, 10, 17, 24, 31]),
                (1997, 8, &[7, 14, 21, 28]),
                (1998, 6, &[4, 11, 18, 25]),
                (1998, 7, &[2, 9, 16, 23, 30]),
                (1998, 8, &[6, 13, 20, 27]),
                (1999, 6, &[3, 10, 17, 24]),
                (1999, 7, &[1, 8, 15, 22, 29]),
                (1999, 8, &[5, 12, 19, 26]),
            ],
        ),
    );
    forever(
        "19961105T090000",
        "FREQ=YEARLY;INTERVAL=4;BYMONTH=11;BYDAY=TU;BYMONTHDAY=2,3,4,5,6,7,8",
        &on(
            NINE,
            &[(1996, 11, &[5]), (2000, 11, &[7]), (2004, 11, &[2])],
        ),
    );
}

#[test]
fn limited_by_day_and_month_day() {
    // Friday the 13th; DTSTART comes first (the example's EXDATE removes
    // it from the recurrence set).
    let mut thirteenths = Vec::from(["19970902T090000".to_string()]);
    thirteenths.extend(on(
        NINE,
        &[
            (1998, 2, &[13]),
            (1998, 3, &[13]),
            (1998, 11, &[13]),
            (1999, 8, &[13]),
            (2000, 10, &[13]),
        ],
    ));
    forever(
        "19970902T090000",
        "FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13",
        &thirteenths,
    );
    forever(
        "19970913T090000",
        "FREQ=MONTHLY;BYDAY=SA;BYMONTHDAY=7,8,9,10,11,12,13",
        &on(
            NINE,
            &[
                (1997, 9, &[13]),
                (1997, 10, &[11]),
                (1997, 11, &[8]),
                (1997, 12, &[13]),
                (1998, 1, &[10]),
                (1998, 2, &[7]),
                (1998, 3, &[7]),
                (1998, 4, &[11]),
                (1998, 5, &[9]),
                (1998, 6, &[13]),
            ],
        ),
    );
}

#[test]
fn set_positions() {
    finite(
        "19970904T090000",
        "FREQ=MONTHLY;COUNT=3;BYDAY=TU,WE,TH;BYSETPOS=3",
        &on(NINE, &[(1997, 9, &[4]), (1997, 10, &[7]), (1997, 11, &[6])]),
    );
    forever(
        "19970929T090000",
        "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-2",
        &on(
            NINE,
            &[
                (1997, 9, &[29]),
                (1997, 10, &[30]),
                (1997, 11, &[27]),
                (1997, 12, &[30]),
                (1998, 1, &[29]),
                (1998, 2, &[26]),
                (1998, 3, &[30]),
            ],
        ),
    );
}

fn times(date: &str, times: &[&str]) -> Vec<String> {
    times.iter().map(|t| format!("{date}T{t}")).collect()
}

#[test]
fn sub_daily() {
    let start = "19970902T090000";
    // 17:00Z is 13:00 EDT, so the converted UNTIL ends at 12:00; the
    // example's 15:00 reads the UNTIL on the wall clock.
    finite(
        start,
        "FREQ=HOURLY;INTERVAL=3;UNTIL=19970902T170000Z",
        &times("19970902", &["090000", "120000"]),
    );
    let rule = Recur::parse("FREQ=HOURLY;INTERVAL=3;UNTIL=19970902T170000Z").unwrap();
    let start_value = DateOrDateTime::DateTime(DateTime::parse(start, None).unwrap());
    let wall: Vec<String> = rule
        .occurrences(&start_value)
        .map(|at| at.to_string())
        .collect();
    assert_eq!(wall, times("19970902", &["090000", "120000", "150000"]));
    finite(
        start,
        "FREQ=MINUTELY;INTERVAL=15;COUNT=6",
        &times(
            "19970902",
            &["090000", "091500", "093000", "094500", "100000", "101500"],
        ),
    );
    finite(
        start,
        "FREQ=MINUTELY;INTERVAL=90;COUNT=4",
        &times("19970902", &["090000", "103000", "120000", "133000"]),
    );
    let mut day: Vec<String> = Vec::new();
    for date in ["19970902", "19970903"] {
        for hour in 9..=16 {
            for minute in [0, 20, 40] {
                day.push(format!("{date}T{hour:02}{minute:02}00"));
            }
        }
    }
    forever(
        start,
        "FREQ=DAILY;BYHOUR=9,10,11,12,13,14,15,16;BYMINUTE=0,20,40",
        &day,
    );
    forever(
        start,
        "FREQ=MINUTELY;INTERVAL=20;BYHOUR=9,10,11,12,13,14,15,16",
        &day,
    );
}
