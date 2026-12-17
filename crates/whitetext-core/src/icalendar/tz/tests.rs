use alloc::format;
use alloc::string::{String, ToString};

use super::*;
use crate::icalendar::fixtures::{NEW_YORK, RDATES, component, local, new_york, utc, zone};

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
    assert_eq!(first.rules.len(), 1);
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
        assert_eq!(ny.offset_at(utc(instant)), offset, "{instant}");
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
        assert_eq!(ny.to_utc(local(wall)), utc(instant), "{wall}");
    }
    assert_eq!(
        ny.to_local(utc("20070311T070000")),
        Some(local("20070311T030000"))
    );
    assert_eq!(
        ny.to_local(utc("20071104T060000")),
        Some(local("20071104T010000"))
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
        assert_eq!(fictitious.offset_at(utc(instant)), offset, "{instant}");
    }
    assert_eq!(
        fictitious.to_utc(local("19690427T023000")),
        utc("19690427T073000")
    );
    // UTC RDATE values are moved to the clock before the onset.
    let text = RDATES.replace("RDATE:19690427T020000", "RDATE:19690427T070000Z");
    assert_eq!(zone(&text), fictitious);
}

#[test]
fn fixed_zones() {
    let tokyo = TimeZone::fixed("Asia/Tokyo", UtcOffset(9 * 3600));
    assert_eq!(tokyo.offset_at(i64::MIN), UtcOffset(9 * 3600));
    assert_eq!(tokyo.offset_at(i64::MAX), UtcOffset(9 * 3600));
    assert_eq!(
        tokyo.to_utc(local("20240101T090000")),
        utc("20240101T000000")
    );
    assert_eq!(tokyo.spread(), 0);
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
        Some(utc("20240101T140000"))
    );
    assert_eq!(
        zones.to_utc(&date_time("20240101T090000Z", None)),
        Some(utc("20240101T090000"))
    );
    assert_eq!(
        zones.to_utc(&date_time("20240101T090000", Some("Mars/Olympus"))),
        None
    );
    // Floating times and dates in UTC without a default zone.
    assert_eq!(
        zones.to_utc(&date_time("20240101T090000", None)),
        Some(utc("20240101T090000"))
    );
    let date = DateOrDateTime::Date(Date::new(2024, 7, 1).unwrap());
    assert_eq!(zones.to_utc(&date), Some(utc("20240701T000000")));
    let zones = zones.with_floating(Some(new_york()));
    assert_eq!(zones.to_utc(&date), Some(utc("20240701T040000")));
    assert_eq!(
        zones.to_utc(&date_time("20240101T090000", None)),
        Some(utc("20240101T140000"))
    );
    assert_eq!(
        zones.floating().map(TimeZone::tzid),
        Some("America/New_York")
    );
    assert_eq!(
        zones.utc_to_local(&Zone::Floating, utc("20240101T140000")),
        Some(local("20240101T090000"))
    );
    assert_eq!(
        zones.offset_at(&Zone::Tzid("Fictitious".to_string()), 0),
        Some(EST)
    );
    assert_eq!(zones.spread(&Zone::Utc), Some(0));
    assert_eq!(zones.spread(&Zone::Tzid("X".to_string())), None);
    assert_eq!(
        zones.local_to_utc(&Zone::Tzid("X".to_string()), local("20240101T000000")),
        None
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

#[test]
fn lookups_are_bounded() {
    // An observance whose onsets come every second for a century: the
    // lookup searches a window back from the instant, not from DTSTART.
    let busy = format!(
        "BEGIN:VTIMEZONE\r\nTZID:Busy\r\nBEGIN:STANDARD\r\n\
         DTSTART:19000101T000000\r\nRRULE:FREQ=SECONDLY\r\n\
         TZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n\
         BEGIN:DAYLIGHT\r\nDTSTART:19000101T000000\r\n\
         RRULE:FREQ=SECONDLY;COUNT={}\r\nTZOFFSETFROM:+0000\r\n\
         TZOFFSETTO:+0100\r\nEND:DAYLIGHT\r\nEND:VTIMEZONE\r\n",
        u32::MAX
    );
    let busy = zone(&busy);
    let offset = busy.offset_at(utc("20000101T000000"));
    assert!(offset == UtcOffset(0) || offset == UtcOffset(3600));
}
