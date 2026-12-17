use alloc::format;
use alloc::string::{String, ToString};

use super::*;
use crate::icalendar::fixtures::{
    NEW_YORK, RDATES, component, local, never_matching, new_york, utc, zone,
};

const EST: UtcOffset = UtcOffset(-5 * 3600);
const EDT: UtcOffset = UtcOffset(-4 * 3600);

#[test]
fn reads_observances() {
    let ny = new_york();
    assert_eq!(ny.tzid(), "America/New_York");
    assert_eq!(ny.observances().len(), 7);
    let first = &ny.observances()[0];
    assert_eq!(first.kind, ObservanceKind::Daylight);
    assert_eq!(first.start, local("19670430T020000"));
    assert_eq!((first.offset_from, first.offset_to), (EST, EDT));
    assert_eq!(first.names, ["EDT"]);
    assert!(first.rule.is_some());
    assert_eq!(ny.observances()[2].dates, [local("19750223T020000")]);
    assert_eq!(ny.spread(), 3600);
}

#[test]
fn offsets_follow_rules() {
    let ny = new_york();
    for (instant, offset) in [
        // Before the first onset: the earliest observance's TZOFFSETFROM.
        ("19600101T000000", EST),
        ("19670430T065959", EST),
        ("19670430T070000", EDT),
        ("19671029T055959", EDT),
        ("19671029T060000", EST),
        // The 1974 and 1975 onsets of DTSTART and RDATE.
        ("19740106T065959", EST),
        ("19740106T070000", EDT),
        ("19741027T060000", EST),
        ("19750223T065959", EST),
        ("19750223T070000", EDT),
        // The first Sunday in April from 1987.
        ("19900401T065959", EST),
        ("19900401T070000", EDT),
        // The last onset of a rule ending with UNTIL, inclusive.
        ("20061029T055959", EDT),
        ("20061029T060000", EST),
        // The rules since 2007.
        ("20070311T065959", EST),
        ("20070311T070000", EDT),
        ("20071104T055959", EDT),
        ("20071104T060000", EST),
        ("20250309T070000", EDT),
        ("20251102T060000", EST),
        ("25000701T000000", EDT),
        ("99991231T235959", EST),
    ] {
        assert_eq!(ny.offset_at(utc(instant)), Ok(offset), "{instant}");
    }
}

#[test]
fn local_times_in_gaps_and_overlaps() {
    let ny = new_york();
    for (wall, instant) in [
        ("20070101T120000", "20070101T170000"),
        ("20070701T120000", "20070701T160000"),
        // 02:30 does not exist: read with EST, it is 03:30 EDT (§3.3.5).
        ("20070311T023000", "20070311T073000"),
        ("20070311T020000", "20070311T070000"),
        ("20070311T030000", "20070311T070000"),
        ("20070311T015959", "20070311T065959"),
        // 01:30 occurs twice: the first, in EDT.
        ("20071104T013000", "20071104T053000"),
        ("20071104T010000", "20071104T050000"),
        ("20071104T020000", "20071104T070000"),
        ("20071104T005959", "20071104T045959"),
        // The 1975 onset from an RDATE.
        ("19750223T023000", "19750223T073000"),
    ] {
        assert_eq!(ny.to_utc(local(wall)), Ok(utc(instant)), "{wall}");
    }
    assert_eq!(
        ny.to_local(utc("20070311T070000")),
        Ok(local("20070311T030000"))
    );
    assert_eq!(
        ny.to_local(utc("20071104T060000")),
        Ok(local("20071104T010000"))
    );
}

#[test]
fn rdate_observances() {
    let fictitious = zone(RDATES);
    for (instant, offset) in [
        ("19670601T000000", EDT),
        ("19671029T060000", EST),
        ("19680428T065959", EST),
        ("19680428T070000", EDT),
        ("19681027T060000", EST),
        ("19690427T070000", EDT),
        ("19691026T055959", EDT),
        ("19691026T060000", EST),
        ("20240701T000000", EST),
    ] {
        assert_eq!(fictitious.offset_at(utc(instant)), Ok(offset), "{instant}");
    }
    assert_eq!(
        fictitious.to_utc(local("19690427T023000")),
        Ok(utc("19690427T073000"))
    );
    // UTC RDATE values are moved to the clock before the onset.
    let text = RDATES.replace("RDATE:19690427T020000", "RDATE:19690427T070000Z");
    assert_eq!(zone(&text), fictitious);
}

#[test]
fn fixed_zones() {
    let tokyo = TimeZone::fixed("Asia/Tokyo", UtcOffset(9 * 3600)).unwrap();
    assert_eq!(tokyo.offset_at(i64::MIN), Ok(UtcOffset(9 * 3600)));
    assert_eq!(tokyo.offset_at(i64::MAX), Ok(UtcOffset(9 * 3600)));
    assert_eq!(
        tokyo.to_utc(local("20240101T090000")),
        Ok(utc("20240101T000000"))
    );
    assert_eq!(tokyo.spread(), 0);
}

#[test]
fn tzid_escapes_are_decoded() {
    let zone = TimeZone::from_component(&component(
        "BEGIN:VTIMEZONE\r\nTZID:(UTC+01:00) Amsterdam\\, Berlin\r\n\
         BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n\
         TZOFFSETFROM:+0100\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\n\
         END:VTIMEZONE\r\n",
    ))
    .unwrap();
    assert_eq!(zone.tzid(), "(UTC+01:00) Amsterdam, Berlin");
}

#[test]
fn long_tzids_are_refused() {
    let zone = |tzid: &str| {
        TimeZone::from_component(&component(&format!(
            "BEGIN:VTIMEZONE\r\nTZID:{tzid}\r\n\
             BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n\
             TZOFFSETFROM:+0100\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\n\
             END:VTIMEZONE\r\n"
        )))
    };
    let longest = "Z".repeat(TimeZone::MAX_TZID);
    assert!(zone(&longest).is_ok());
    assert_eq!(zone(&format!("{longest}Z")), Err(InvalidValue));
    // Counted once decoded.
    assert!(zone(&format!("{}\\,", "Z".repeat(TimeZone::MAX_TZID - 1))).is_ok());
    assert!(TimeZone::fixed(&longest, UtcOffset(0)).is_ok());
    assert_eq!(
        TimeZone::fixed(&format!("{longest}Z"), UtcOffset(0)),
        Err(InvalidValue)
    );
}

fn refused(text: &str) {
    assert_eq!(
        TimeZone::from_component(&component(text)),
        Err(InvalidValue),
        "{text}"
    );
}

#[test]
fn refuses_malformed_zones() {
    let edits: [(&str, &str); 12] = [
        ("TZID:Fictitious\r\n", ""),
        ("TZID:Fictitious\r\n", "TZID:A\r\nTZID:B\r\n"),
        ("TZOFFSETTO:-0500\r\n", ""),
        (
            "TZOFFSETFROM:-0500\r\n",
            "TZOFFSETFROM:-0500\r\nTZOFFSETFROM:-0500\r\n",
        ),
        ("TZOFFSETTO:-0500\r\n", "TZOFFSETTO:-05\r\n"),
        ("DTSTART:19671029T020000\r\n", ""),
        (
            "DTSTART:19671029T020000\r\n",
            "DTSTART:19671029T020000Z\r\n",
        ),
        (
            "DTSTART:19671029T020000\r\n",
            "DTSTART;VALUE=DATE:19671029\r\n",
        ),
        (
            "DTSTART:19671029T020000\r\n",
            "DTSTART;TZID=X:19671029T020000\r\n",
        ),
        (
            "RDATE:19690427T020000\r\n",
            "RDATE;TZID=X:19690427T020000\r\n",
        ),
        (
            "RDATE:19690427T020000\r\n",
            "RDATE;VALUE=PERIOD:19690427T020000/PT1H\r\n",
        ),
        ("RDATE:19690427T020000\r\n", "RRULE:FREQ=YEARLY;COUNT=0\r\n"),
    ];
    for (from, to) in edits {
        assert!(RDATES.contains(from));
        refused(&RDATES.replacen(from, to, 1));
    }
    refused("BEGIN:VTIMEZONE\r\nTZID:Empty\r\nEND:VTIMEZONE\r\n");
    refused(
        "BEGIN:VTIMEZONE\r\nTZID:Other\r\nBEGIN:X-RULE\r\nEND:X-RULE\r\n\
         END:VTIMEZONE\r\n",
    );
    refused("BEGIN:VEVENT\r\nTZID:X\r\nEND:VEVENT\r\n");
    // Unknown subcomponents are ignored.
    let extra = RDATES.replace(
        "END:VTIMEZONE",
        "BEGIN:X-RULE\r\nEND:X-RULE\r\nEND:VTIMEZONE",
    );
    assert_eq!(zone(&extra), zone(RDATES));
}

fn calendar(zones: &[&str]) -> Component {
    let mut text = String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n");
    for zone in zones {
        text.push_str(zone);
    }
    text.push_str("END:VCALENDAR\r\n");
    component(&text)
}

fn date_time(text: &str, tzid: Option<&str>) -> DateOrDateTime {
    DateOrDateTime::DateTime(DateTime::parse(text, tzid).unwrap())
}

#[test]
fn resolves_values() {
    let zones = Timezones::from_calendar(&calendar(&[NEW_YORK, RDATES])).unwrap();
    assert_eq!(zones.get("America/New_York"), Some(&new_york()));
    assert!(zones.get("america/new_york").is_none());
    let ny = Some("America/New_York");
    assert_eq!(
        zones.to_utc(&date_time("20240101T090000", ny)),
        Ok(utc("20240101T140000"))
    );
    assert_eq!(
        zones.to_utc(&date_time("20240101T090000Z", None)),
        Ok(utc("20240101T090000"))
    );
    assert_eq!(
        zones.to_utc(&date_time("20240101T090000", Some("Mars/Olympus"))),
        Err(TzError::UnknownTimeZone)
    );
    // Floating times and dates in UTC without a default zone.
    assert_eq!(
        zones.to_utc(&date_time("20240101T090000", None)),
        Ok(utc("20240101T090000"))
    );
    let date = DateOrDateTime::Date(Date::new(2024, 7, 1).unwrap());
    assert_eq!(zones.to_utc(&date), Ok(utc("20240701T000000")));
    let zones = zones.with_floating(Some(new_york()));
    assert_eq!(zones.to_utc(&date), Ok(utc("20240701T040000")));
    assert_eq!(
        zones.to_utc(&date_time("20240101T090000", None)),
        Ok(utc("20240101T140000"))
    );
    assert_eq!(
        zones.floating().map(TimeZone::tzid),
        Some("America/New_York")
    );
    assert_eq!(
        zones.utc_to_local(&Zone::Floating, utc("20240101T140000")),
        Ok(local("20240101T090000"))
    );
    assert_eq!(
        zones.offset_at(&Zone::Tzid("Fictitious".into()), 0),
        Ok(EST)
    );
    assert_eq!(zones.spread(&Zone::Utc), Ok(0));
    assert_eq!(
        zones.spread(&Zone::Tzid("X".into())),
        Err(TzError::UnknownTimeZone)
    );
    assert_eq!(
        zones.local_to_utc(&Zone::Tzid("X".into()), local("20240101T000000")),
        Err(TzError::UnknownTimeZone)
    );
}

#[test]
fn calendars_with_conflicting_zones_are_refused() {
    assert_eq!(
        Timezones::from_calendar(&calendar(&[NEW_YORK, NEW_YORK])),
        Err(InvalidValue)
    );
    let broken = RDATES.replace("TZOFFSETTO:-0400\r\n", "");
    assert_eq!(
        Timezones::from_calendar(&calendar(&[NEW_YORK, &broken])),
        Err(InvalidValue)
    );
    let mut zones = Timezones::new();
    assert!(zones.insert(new_york()).is_none());
    assert!(zones.insert(new_york()).is_some());
}

/// An observance with the lines given between `DTSTART` and the offsets.
fn observance(lines: &str) -> String {
    format!(
        "BEGIN:VTIMEZONE\r\nTZID:H\r\nBEGIN:STANDARD\r\n\
         DTSTART:19700101T000000\r\n{lines}TZOFFSETFROM:+0000\r\n\
         TZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
    )
}

#[test]
fn refuses_hostile_zones() {
    // Sub-daily rules: onsets every second.
    refused(&observance(
        "RRULE:FREQ=SECONDLY;BYMONTH=2;BYMONTHDAY=30\r\n",
    ));
    refused(&observance("RRULE:FREQ=HOURLY\r\n"));
    zone(&observance("RRULE:FREQ=DAILY\r\n"));
    // Several times a day: onsets every second.
    for times in ["BYHOUR=0,1", "BYMINUTE=0,1", "BYSECOND=0,1"] {
        refused(&observance(&format!("RRULE:FREQ=DAILY;{times}\r\n")));
    }
    zone(&observance(
        "RRULE:FREQ=DAILY;BYHOUR=2;BYMINUTE=0;BYSECOND=0\r\n",
    ));
    // More than one RRULE in an observance.
    let until = "RRULE:FREQ=YEARLY;UNTIL=99991231T000000\r\n";
    refused(&observance(&until.repeat(2)));
    zone(&observance(until));
    // Too many observances.
    let max = TimeZone::MAX_OBSERVANCES;
    assert_eq!(zone(&never_matching(max)).observances().len(), max);
    refused(&never_matching(max + 1));
    // Too many listed onsets, from RDATE or COUNT.
    let rdates = |n: usize| {
        let dates: Vec<String> = (0..n)
            .map(|i| format!("{:04}0101T000000", 2000 + i))
            .collect();
        let lines: Vec<String> = dates
            .chunks(100)
            .map(|chunk| format!("RDATE:{}\r\n", chunk.join(",")))
            .collect();
        observance(&lines.concat())
    };
    // DTSTART is listed too.
    zone(&rdates(TimeZone::MAX_LISTED_ONSETS - 1));
    refused(&rdates(TimeZone::MAX_LISTED_ONSETS));
    let count = |n: usize| observance(&format!("RRULE:FREQ=YEARLY;COUNT={n}\r\n"));
    zone(&count(TimeZone::MAX_LISTED_ONSETS));
    refused(&count(TimeZone::MAX_LISTED_ONSETS + 1));
    // A COUNT rule that never reaches its count within BUILD_STEPS.
    refused(&observance(
        "RRULE:FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30;COUNT=2\r\n",
    ));
}

/// The steps and the iterations of the year walk of the lookups that
/// `lookups` makes, with one cache.
fn work(mut lookups: impl FnMut(&mut Onsets, &mut Meter)) -> (usize, usize) {
    let mut onsets = Onsets::default();
    let mut meter = Meter::new(usize::MAX);
    lookups(&mut onsets, &mut meter);
    (meter.used, onsets.visits)
}

/// The steps of the offset lookups at `instants`, with one cache.
fn steps(tz: &TimeZone, instants: impl IntoIterator<Item = i64> + Clone) -> usize {
    work(|onsets, meter| {
        for instant in instants.clone() {
            tz.offset_with(onsets, meter, instant).unwrap();
        }
    })
    .0
}

#[test]
fn lookups_are_bounded() {
    let hostile = zone(&never_matching(1));
    let now = utc("20240701T000000");
    // The lookup goes back to year 1, a year at a time, and finds only
    // DTSTART; a second lookup passes the years computed with one query.
    let once = steps(&hostile, [now]);
    assert!(once > 2024 && once < TimeZone::LOOKUP_STEPS, "{once}");
    assert_eq!(steps(&hostile, [now, now + 86_400]), once + 1);
    assert_eq!(hostile.offset_at(now), Ok(UtcOffset(-11 * 3600)));
    // Eight such observances need more than LOOKUP_STEPS: the lookups
    // fail rather than give an offset found with part of the onsets.
    let eight = zone(&never_matching(8));
    assert!(steps(&eight, [now]) > TimeZone::LOOKUP_STEPS);
    let exhausted = TzError::Exhausted;
    assert_eq!(eight.offset_at(now), Err(exhausted));
    assert_eq!(eight.to_utc(local("20240701T000000")), Err(exhausted));
    assert_eq!(eight.to_local(now), Err(exhausted));
    let mut zones = Timezones::new();
    zones.insert(eight);
    let h = DateOrDateTime::DateTime(DateTime::parse("20240701T000000", Some("H")).unwrap());
    assert_eq!(zones.to_utc(&h), Err(exhausted));
    // A year of daily lookups in New York computes about two years of
    // its rules.
    let ny = new_york();
    let days = (0..366).map(|day| now + day * 86_400);
    let year = steps(&ny, days);
    assert!(year < 366 + 400, "{year}");
    // A daily rule, so far from DTSTART, costs its year only.
    let daily = zone(&observance("RRULE:FREQ=DAILY;BYMONTH=3;BYDAY=SU\r\n"));
    assert_eq!(daily.offset_at(now), Ok(UtcOffset(3600)));
    assert!(steps(&daily, [now]) < 4 * 366, "{}", steps(&daily, [now]));
}

#[test]
fn work_is_bounded_by_the_steps() {
    // Lookups a minute apart in a zone whose rule has no onsets, from
    // year 1: each walks back to year 1, past the years computed.
    let hostile = zone(&never_matching(1));
    for start in ["20240701T000000", "99900701T000000"] {
        let start = utc(start);
        let once = steps(&hostile, [start]);
        let minutes = (0..10_000).map(|minute| start + minute * 60);
        let (used, visits) = work(|onsets, meter| {
            for instant in minutes.clone() {
                hostile.offset_with(onsets, meter, instant).unwrap();
            }
        });
        assert_eq!(used, once + 9_999);
        assert!(visits <= 2 * used, "{visits} {used}");
    }
    // 255 observances without rules, at distinct offsets, so that each
    // conversion of a local time looks the offset up 256 times, and one
    // with a rule without onsets.
    let mut text = String::from("BEGIN:VTIMEZONE\r\nTZID:W\r\n");
    for i in 0..255 {
        let minutes: i32 = -720 + i * 5;
        let sign = if minutes < 0 { '-' } else { '+' };
        let offset = format!("{sign}{:02}{:02}", minutes.abs() / 60, minutes.abs() % 60);
        text.push_str(&format!(
            "BEGIN:STANDARD\r\nDTSTART:00010101T000000\r\n\
             TZOFFSETFROM:{offset}\r\nTZOFFSETTO:{offset}\r\nEND:STANDARD\r\n"
        ));
    }
    text.push_str(
        "BEGIN:STANDARD\r\nDTSTART:00010102T000000\r\n\
         RRULE:FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30\r\n\
         TZOFFSETFROM:-1200\r\nTZOFFSETTO:-1200\r\nEND:STANDARD\r\n\
         END:VTIMEZONE\r\n",
    );
    let wide = zone(&text);
    let start = utc("99900101T000000");
    let (used, visits) = work(|onsets, meter| {
        for hour in 0..100 {
            let reading = clamp_local(start + hour * 3600);
            wide.utc_with(onsets, meter, reading).unwrap();
        }
    });
    assert!(used > 100 * 256, "{used}");
    assert!(visits <= 2 * used, "{visits} {used}");
}

#[test]
fn years_with_too_many_onsets_fail() {
    // A daily rule over two months of 2024 gives 60 onsets that year;
    // over three, 91.
    let months = |list: &str| zone(&observance(&format!("RRULE:FREQ=DAILY;BYMONTH={list}\r\n")));
    let now = utc("20240701T000000");
    assert_eq!(months("1,2").offset_at(now), Ok(UtcOffset(3600)));
    assert_eq!(months("1,2,3").offset_at(now), Err(TzError::Exhausted));
    let daily = zone(&observance("RRULE:FREQ=DAILY\r\n"));
    assert_eq!(daily.offset_at(now), Err(TzError::Exhausted));
    // Not before the rule starts.
    assert_eq!(daily.offset_at(-1), Ok(UtcOffset(0)));
}

#[test]
fn readings_outside_the_years_0_to_9999() {
    let east = TimeZone::fixed("East", UtcOffset(3600)).unwrap();
    let last = utc("99991231T225959");
    assert_eq!(east.to_local(last), Ok(local("99991231T235959")));
    assert_eq!(east.to_local(last + 1), Err(TzError::OutOfRange));
    let zones = Timezones::new();
    assert_eq!(
        zones.utc_to_local(&Zone::Utc, last + 3601),
        Err(TzError::OutOfRange)
    );
    assert_eq!(
        TzError::Exhausted.to_string(),
        "time zone lookup past its budget"
    );
}
