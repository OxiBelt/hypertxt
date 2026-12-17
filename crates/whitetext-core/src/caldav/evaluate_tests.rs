use alloc::string::String;
use alloc::vec::Vec;

use super::super::fixtures::*;
use super::super::*;
use super::{contains, failure_table};
use crate::icalendar::{self, Budget, Component, TimeZone, Timezones, UtcOffset};
use crate::webdav::xml::Limits;

pub(crate) fn parse(text: &str) -> Component {
    Component::parse(text.as_bytes(), &icalendar::Limits::DEFAULT).unwrap()
}

/// A calendar object holding `body`, components written line by line.
pub(crate) fn object(body: &str) -> Component {
    parse(&alloc::format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//test//EN\n{body}END:VCALENDAR\n"
    ))
}

pub(crate) fn zones(calendar: &Component) -> Timezones {
    Timezones::from_calendar(calendar).unwrap()
}

fn utc(text: &str) -> icalendar::LocalDateTime {
    xml::parse_utc(text).unwrap()
}

fn range(start: Option<&str>, end: Option<&str>) -> TimeRange {
    TimeRange::new(start.map(utc), end.map(utc)).unwrap()
}

/// The names of the Appendix B resources that match the query `body`.
fn query_names(body: &str) -> Vec<&'static str> {
    let query = CalendarQuery::parse(body.as_bytes(), &Limits::DEFAULT).unwrap();
    let mut budget = EvalBudget::DEFAULT;
    APPENDIX_B
        .iter()
        .filter(|(_, text)| {
            let calendar = parse(text);
            query
                .filter
                .matches(&calendar, &zones(&calendar), &mut budget)
                .unwrap()
        })
        .map(|(name, _)| *name)
        .collect()
}

fn filter_of(comp: CompFilter) -> Filter {
    Filter::new(CompFilter::new("VCALENDAR").with_comp_filter(comp))
}

/// Whether `body` (components) matches a filter on a `name` component
/// with the time range from `start` to `end`.
fn in_range(body: &str, name: &str, start: Option<&str>, end: Option<&str>) -> bool {
    let calendar = object(body);
    let filter = filter_of(CompFilter::new(name).with_time_range(range(start, end)));
    filter
        .matches(&calendar, &zones(&calendar), &mut EvalBudget::default())
        .unwrap()
}

fn matches(body: &str, comp: CompFilter) -> Result<bool, EvalError> {
    let calendar = object(body);
    filter_of(comp).matches(&calendar, &zones(&calendar), &mut EvalBudget::default())
}

fn text(name: &str, text: TextMatch) -> PropFilter {
    PropFilter::new(
        name,
        PropCondition::Defined {
            test: Some(PropTest::TextMatch(text)),
            param_filters: Vec::new(),
        },
    )
}

#[test]
fn appendix_b_queries() {
    // RFC 4791 §7.8.1 to §7.8.10, against the data of Appendix B. The
    // responses of the RFC show data that differs from Appendix B in
    // places (an "Event #2 bis bis" override, an `X-ABC-GUID`); the
    // resources that match do not depend on it.
    assert_eq!(query_names(QUERY_7_8_1), ["abcd2.ics", "abcd3.ics"]);
    assert_eq!(query_names(QUERY_7_8_2), ["abcd2.ics", "abcd3.ics"]);
    assert_eq!(query_names(QUERY_7_8_3), ["abcd2.ics", "abcd3.ics"]);
    assert_eq!(query_names(QUERY_7_8_4), ["abcd8.ics"]);
    assert_eq!(query_names(QUERY_7_8_6), ["abcd3.ics"]);
    assert_eq!(query_names(QUERY_7_8_7), ["abcd3.ics"]);
    assert_eq!(
        query_names(QUERY_7_8_8),
        ["abcd1.ics", "abcd2.ics", "abcd3.ics"]
    );
    assert_eq!(query_names(QUERY_7_8_9), ["abcd4.ics", "abcd5.ics"]);
    // A server that supports the property finds nothing; one that does
    // not answers with the supported-filter precondition, as §7.8.10.
    assert_eq!(query_names(QUERY_7_8_10), [] as [&str; 0]);
    // §7.8.5: with the `DUE` dates of Appendix B, the alarms fire on the
    // evening before, outside the range...
    assert_eq!(query_names(QUERY_7_8_5), [] as [&str; 0]);
    // ...but the to-do that the response shows, due at noon in New York,
    // has its alarm at 16:50 UTC, in the range.
    let task = alloc::format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//x//EN\n{}{}",
        APPENDIX_B[0]
            .1
            .split("BEGIN:VEVENT")
            .next()
            .unwrap()
            .split_once("EN\n")
            .unwrap()
            .1,
        "BEGIN:VTODO\nDTSTAMP:20060205T235300Z\n\
         DUE;TZID=US/Eastern:20060106T120000\nSUMMARY:Task #2\n\
         UID:E10BA47467C5C69BB74E8720@example.com\nBEGIN:VALARM\n\
         ACTION:AUDIO\nTRIGGER;RELATED=START:-PT10M\nEND:VALARM\n\
         END:VTODO\nEND:VCALENDAR\n"
    );
    let calendar = parse(&task);
    let query = CalendarQuery::parse(QUERY_7_8_5.as_bytes(), &Limits::DEFAULT).unwrap();
    assert!(
        query
            .filter
            .matches(&calendar, &zones(&calendar), &mut EvalBudget::default())
            .unwrap()
    );
}

#[test]
fn appendix_b_with_a_floating_zone() {
    // Floating dates in New York: abcd5 is due at 05:00 UTC on January 6,
    // its alarm at 04:50.
    let mut budget = EvalBudget::DEFAULT;
    let filter = filter_of(
        CompFilter::new("VTODO").with_comp_filter(
            CompFilter::new("VALARM")
                .with_time_range(range(Some("20060106T044500Z"), Some("20060106T045500Z"))),
        ),
    );
    let new_york = TimeZone::fixed("NY", UtcOffset(-5 * 3600)).unwrap();
    let found: Vec<&str> = APPENDIX_B
        .iter()
        .filter(|(_, text)| {
            let calendar = parse(text);
            let zones = zones(&calendar).with_floating(Some(new_york.clone()));
            filter.matches(&calendar, &zones, &mut budget).unwrap()
        })
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(found, ["abcd5.ics"]);
}

const AT_10: &str = "DTSTART:20060104T100000Z\n";

fn event(lines: &str) -> String {
    alloc::format!("BEGIN:VEVENT\nUID:e\n{lines}END:VEVENT\n")
}

#[test]
fn vevent_table() {
    let check = |lines: &str, start: &str, end: &str| {
        in_range(&event(lines), "VEVENT", Some(start), Some(end))
    };
    // DTEND: start < DTEND and end > DTSTART.
    let dtend = "DTSTART:20060104T100000Z\nDTEND:20060104T110000Z\n";
    assert!(check(dtend, "20060104T103000Z", "20060104T103100Z"));
    assert!(!check(dtend, "20060104T110000Z", "20060104T120000Z"));
    assert!(!check(dtend, "20060104T090000Z", "20060104T100000Z"));
    // DTEND equal to DTSTART is tested strictly on both sides.
    let empty = "DTSTART:20060104T100000Z\nDTEND:20060104T100000Z\n";
    assert!(!check(empty, "20060104T100000Z", "20060104T110000Z"));
    assert!(check(empty, "20060104T090000Z", "20060104T100001Z"));
    // A positive DURATION.
    let hour = "DTSTART:20060104T100000Z\nDURATION:PT1H\n";
    assert!(!check(hour, "20060104T110000Z", "20060104T120000Z"));
    assert!(check(hour, "20060104T105959Z", "20060104T120000Z"));
    // A zero DURATION, or no end at a date-time: start <= DTSTART.
    for lines in ["DTSTART:20060104T100000Z\nDURATION:PT0S\n", AT_10] {
        assert!(check(lines, "20060104T100000Z", "20060104T110000Z"));
        assert!(!check(lines, "20060104T090000Z", "20060104T100000Z"));
    }
    // A date: one day.
    let day = "DTSTART;VALUE=DATE:20060104\n";
    assert!(check(day, "20060104T235900Z", "20060105T000000Z"));
    assert!(!check(day, "20060105T000000Z", "20060106T000000Z"));
    // Open ranges.
    assert!(in_range(
        &event(day),
        "VEVENT",
        None,
        Some("20060104T000001Z")
    ));
    assert!(!in_range(
        &event(day),
        "VEVENT",
        Some("20060105T000000Z"),
        None
    ));
}

#[test]
fn floating_times_use_the_floating_zone() {
    let calendar = object(&event("DTSTART:20060104T100000\nDURATION:PT1H\n"));
    let filter = filter_of(
        CompFilter::new("VEVENT")
            .with_time_range(range(Some("20060104T150000Z"), Some("20060104T150100Z"))),
    );
    let utc_zones = zones(&calendar);
    assert!(
        !filter
            .matches(&calendar, &utc_zones, &mut EvalBudget::default())
            .unwrap()
    );
    let new_york = TimeZone::fixed("NY", UtcOffset(-5 * 3600)).unwrap();
    let zones = utc_zones.with_floating(Some(new_york));
    assert!(
        filter
            .matches(&calendar, &zones, &mut EvalBudget::default())
            .unwrap()
    );
}

fn todo(lines: &str) -> String {
    alloc::format!("BEGIN:VTODO\nUID:t\n{lines}END:VTODO\n")
}

#[test]
fn vtodo_table() {
    let check = |lines: &str, start: &str, end: &str| {
        in_range(&todo(lines), "VTODO", Some(start), Some(end))
    };
    // DTSTART and DURATION: start <= DTSTART+DURATION and (end > DTSTART
    // or end >= DTSTART+DURATION).
    let duration = "DTSTART:20060104T100000Z\nDURATION:PT1H\n";
    assert!(check(duration, "20060104T110000Z", "20060104T120000Z"));
    assert!(!check(duration, "20060104T110001Z", "20060104T120000Z"));
    assert!(!check(duration, "20060104T090000Z", "20060104T100000Z"));
    // DTSTART and DUE: (start < DUE or start <= DTSTART) and (end >
    // DTSTART or end >= DUE).
    let due = "DTSTART:20060104T100000Z\nDUE:20060104T110000Z\n";
    assert!(!check(due, "20060104T110000Z", "20060104T120000Z"));
    assert!(!check(due, "20060104T090000Z", "20060104T100000Z"));
    assert!(check(due, "20060104T103000Z", "20060104T103100Z"));
    // DTSTART alone: start <= DTSTART and end > DTSTART.
    assert!(check(AT_10, "20060104T100000Z", "20060104T100001Z"));
    assert!(!check(AT_10, "20060104T090000Z", "20060104T100000Z"));
    // DUE alone: start < DUE and end >= DUE.
    let only_due = "DUE:20060104T110000Z\n";
    assert!(check(only_due, "20060104T100000Z", "20060104T110000Z"));
    assert!(!check(only_due, "20060104T110000Z", "20060104T120000Z"));
    // COMPLETED and CREATED.
    let both = "CREATED:20060101T100000Z\nCOMPLETED:20060103T100000Z\n";
    assert!(check(both, "20060102T000000Z", "20060102T010000Z"));
    assert!(!check(both, "20060104T000000Z", "20060105T000000Z"));
    assert!(!check(both, "20051230T000000Z", "20051231T000000Z"));
    let completed = "COMPLETED:20060103T100000Z\n";
    assert!(check(completed, "20060103T100000Z", "20060103T100001Z"));
    assert!(check(completed, "20060103T090000Z", "20060103T100000Z"));
    assert!(!check(completed, "20060103T100001Z", "20060103T110000Z"));
    let created = "CREATED:20060101T100000Z\n";
    assert!(!check(created, "20051201T000000Z", "20060101T100000Z"));
    assert!(check(created, "20051201T000000Z", "20060101T100001Z"));
    assert!(check(created, "20070101T000000Z", "20070102T000000Z"));
    // Neither: always.
    assert!(check("SUMMARY:x\n", "20070101T000000Z", "20070102T000000Z"));
    // An unreadable COMPLETED never matches.
    assert!(!check(
        "COMPLETED:yesterday\n",
        "20000101T000000Z",
        "20300101T000000Z"
    ));
}

#[test]
fn recurring_to_dos_use_each_instance() {
    let lines = "DTSTART:20060102T100000Z\nDUE:20060102T110000Z\nRRULE:FREQ=DAILY;COUNT=3\n";
    assert!(in_range(
        &todo(lines),
        "VTODO",
        Some("20060104T103000Z"),
        Some("20060104T103100Z")
    ));
    assert!(!in_range(
        &todo(lines),
        "VTODO",
        Some("20060105T103000Z"),
        Some("20060105T103100Z")
    ));
}

#[test]
fn vjournal_and_vfreebusy_tables() {
    let journal = |lines: &str| alloc::format!("BEGIN:VJOURNAL\nUID:j\n{lines}END:VJOURNAL\n");
    let all = (Some("19000101T000000Z"), Some("21000101T000000Z"));
    assert!(!in_range(&journal("SUMMARY:x\n"), "VJOURNAL", all.0, all.1));
    let day = journal("DTSTART;VALUE=DATE:20060104\n");
    assert!(in_range(
        &day,
        "VJOURNAL",
        Some("20060104T120000Z"),
        Some("20060104T130000Z")
    ));
    assert!(!in_range(&day, "VJOURNAL", Some("20060105T000000Z"), all.1));
    let at = journal(AT_10);
    assert!(in_range(
        &at,
        "VJOURNAL",
        Some("20060104T100000Z"),
        Some("20060104T100001Z")
    ));
    assert!(!in_range(
        &at,
        "VJOURNAL",
        Some("20060104T090000Z"),
        Some("20060104T100000Z")
    ));
    // VFREEBUSY: DTSTART and DTEND, start <= DTEND inclusive.
    let busy = |lines: &str| alloc::format!("BEGIN:VFREEBUSY\nUID:f\n{lines}END:VFREEBUSY\n");
    let bounded = busy("DTSTART:20060101T000000Z\nDTEND:20060102T000000Z\n");
    assert!(in_range(
        &bounded,
        "VFREEBUSY",
        Some("20060102T000000Z"),
        all.1
    ));
    assert!(!in_range(
        &bounded,
        "VFREEBUSY",
        all.0,
        Some("20060101T000000Z")
    ));
    // Otherwise the FREEBUSY periods, strictly.
    let periods =
        busy("FREEBUSY;FBTYPE=FREE:20060103T100000Z/PT1H,20060105T100000Z/20060105T110000Z\n");
    assert!(in_range(
        &periods,
        "VFREEBUSY",
        Some("20060105T105959Z"),
        all.1
    ));
    assert!(!in_range(
        &periods,
        "VFREEBUSY",
        Some("20060105T110000Z"),
        all.1
    ));
    assert!(!in_range(
        &periods,
        "VFREEBUSY",
        Some("20060103T110000Z"),
        Some("20060105T100000Z")
    ));
    assert!(!in_range(&busy("SUMMARY:x\n"), "VFREEBUSY", all.0, all.1));
    // Components that §9.9 does not cover never match.
    assert!(!in_range(
        "BEGIN:X-THING\nDTSTART:20060101T000000Z\nEND:X-THING\n",
        "X-THING",
        all.0,
        all.1
    ));
}

/// Whether the alarm filter with the range matches `body`.
fn alarm(body: &str, start: &str, end: &str) -> bool {
    matches(
        body,
        CompFilter::new("VEVENT").with_comp_filter(
            CompFilter::new("VALARM").with_time_range(range(Some(start), Some(end))),
        ),
    )
    .unwrap()
}

#[test]
fn alarms_of_every_instance_and_repetition() {
    // Daily at 10:00 for ten days; triggers at 9:45, 9:50 and 9:55.
    let body = event(
        "DTSTART:20060102T100000Z\nDURATION:PT1H\nRRULE:FREQ=DAILY;COUNT=10\n\
         BEGIN:VALARM\nACTION:DISPLAY\nTRIGGER:-PT15M\nREPEAT:2\nDURATION:PT5M\n\
         END:VALARM\n",
    );
    assert!(alarm(&body, "20060105T095500Z", "20060105T095600Z"));
    assert!(alarm(&body, "20060111T094500Z", "20060111T094501Z"));
    assert!(!alarm(&body, "20060105T095600Z", "20060105T100000Z"));
    assert!(!alarm(&body, "20060112T094500Z", "20060112T100000Z"));
    // An override without the alarm takes the instance away.
    let overridden = alloc::format!(
        "{body}{}",
        event("RECURRENCE-ID:20060105T100000Z\nDTSTART:20060105T140000Z\nDURATION:PT1H\n")
    );
    assert!(!alarm(&overridden, "20060105T095500Z", "20060105T095600Z"));
    assert!(alarm(&overridden, "20060106T095500Z", "20060106T095600Z"));
    // Related to the end.
    let end = event(
        "DTSTART:20060102T100000Z\nDTEND:20060102T110000Z\n\
         BEGIN:VALARM\nTRIGGER;RELATED=END:PT5M\nEND:VALARM\n",
    );
    assert!(alarm(&end, "20060102T110500Z", "20060102T110501Z"));
    assert!(!alarm(&end, "20060102T100500Z", "20060102T100501Z"));
    // Absolute, with a huge repetition count: constant time.
    let absolute = event(
        "DTSTART:20060102T100000Z\nBEGIN:VALARM\n\
         TRIGGER;VALUE=DATE-TIME:20060101T000000Z\nREPEAT:4000000000\n\
         DURATION:PT1M\nEND:VALARM\n",
    );
    assert!(alarm(&absolute, "20060101T000000Z", "20060101T000001Z"));
    assert!(alarm(&absolute, "20130101T000000Z", "20130101T000100Z"));
    assert!(!alarm(&absolute, "20130101T000001Z", "20130101T000100Z"));
    assert!(alarm(&absolute, "20151231T000000Z", "20151231T000100Z"));
    let twice = absolute.replace("REPEAT:4000000000", "REPEAT:2");
    assert!(alarm(&twice, "20060101T000200Z", "20060101T000201Z"));
    assert!(!alarm(&twice, "20060101T000300Z", "20130101T000000Z"));
}

#[test]
fn property_filters() {
    let body = event(
        "DTSTART:20060104T100000Z\nDURATION:PT1H\nSUMMARY:Lunch\\, then a walk\n\
         CATEGORIES:WORK,Meeting\\,big\nATTENDEE;PARTSTAT=ACCEPTED:mailto:a@x\n\
         ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:b@x\nDTSTAMP:20060101T000000Z\n",
    );
    let found =
        |filter: PropFilter| matches(&body, CompFilter::new("VEVENT").with_prop_filter(filter));
    let tm = |t: &str| TextMatch::new(t);
    // TEXT values are unescaped; the default collation folds case.
    assert_eq!(found(text("SUMMARY", tm("LUNCH, THEN"))), Ok(true));
    let mut octet = tm("LUNCH");
    octet.collation = Collation::Octet;
    assert_eq!(found(text("SUMMARY", octet)), Ok(false));
    // Lists are matched item by item.
    assert_eq!(found(text("CATEGORIES", tm("meeting,big"))), Ok(true));
    assert_eq!(found(text("CATEGORIES", tm("WORK,Meeting"))), Ok(false));
    // A negated match: none of the values holds the text.
    let mut not_work = tm("work");
    not_work.negate = true;
    assert_eq!(found(text("CATEGORIES", not_work.clone())), Ok(false));
    // The property must exist, even negated.
    assert_eq!(found(text("LOCATION", not_work)), Ok(false));
    // Text is compared as given, whitespace included; empty text is in
    // every value.
    assert_eq!(found(text("SUMMARY", tm(" Lunch"))), Ok(false));
    assert_eq!(found(text("SUMMARY", tm(""))), Ok(true));
    // Any occurrence: each with its own parameters.
    let partstat = |value: &str| {
        PropFilter::new(
            "ATTENDEE",
            PropCondition::Defined {
                test: Some(PropTest::TextMatch(tm("b@x"))),
                param_filters: alloc::vec![ParamFilter::new(
                    "PARTSTAT",
                    ParamCondition::Defined(Some(tm(value)))
                )],
            },
        )
    };
    assert_eq!(found(partstat("needs-action")), Ok(true));
    assert_eq!(found(partstat("ACCEPTED")), Ok(false));
    let no_role = PropFilter::new(
        "ATTENDEE",
        PropCondition::Defined {
            test: None,
            param_filters: alloc::vec![ParamFilter::new("ROLE", ParamCondition::IsNotDefined)],
        },
    );
    assert_eq!(found(no_role), Ok(true));
    // is-not-defined.
    assert_eq!(
        found(PropFilter::new("LOCATION", PropCondition::IsNotDefined)),
        Ok(true)
    );
    assert_eq!(
        found(PropFilter::new("SUMMARY", PropCondition::IsNotDefined)),
        Ok(false)
    );
    // Time ranges on properties.
    let time = |name: &str, start: &str, end: &str| {
        PropFilter::new(
            name,
            PropCondition::Defined {
                test: Some(PropTest::TimeRange(range(Some(start), Some(end)))),
                param_filters: Vec::new(),
            },
        )
    };
    assert_eq!(
        found(time("DTSTAMP", "20060101T000000Z", "20060101T000001Z")),
        Ok(true)
    );
    assert_eq!(
        found(time("DTSTAMP", "20051231T000000Z", "20060101T000000Z")),
        Ok(false)
    );
    // DTEND from DTSTART plus DURATION, as the note of §9.9 has it.
    assert_eq!(
        found(time("DTEND", "20060104T110000Z", "20060104T110001Z")),
        Ok(true)
    );
    assert_eq!(
        found(time("DTEND", "20060104T100000Z", "20060104T110000Z")),
        Ok(false)
    );
}

#[test]
fn component_conditions() {
    let body = event(AT_10);
    assert_eq!(
        matches(&body, CompFilter::is_not_defined("VTODO")),
        Ok(true)
    );
    let calendar = object(&body);
    let top = Filter::new(CompFilter::is_not_defined("VCALENDAR"));
    assert_eq!(
        top.matches(&calendar, &zones(&calendar), &mut EvalBudget::default()),
        Ok(false)
    );
    // The time range and the property filters must hold for one component.
    let body = alloc::format!(
        "{}{}",
        event("DTSTART:20060104T100000Z\nSUMMARY:a\n").replace("UID:e", "UID:1"),
        event("DTSTART:20070104T100000Z\nSUMMARY:b\n").replace("UID:e", "UID:2")
    );
    let both = |summary: &str| {
        CompFilter::new("VEVENT")
            .with_time_range(range(Some("20060104T000000Z"), Some("20060105T000000Z")))
            .with_prop_filter(text("SUMMARY", TextMatch::new(summary)))
    };
    assert_eq!(matches(&body, both("a")), Ok(true));
    assert_eq!(matches(&body, both("b")), Ok(false));
}

#[test]
fn collations() {
    let mut odd = TextMatch::new("x");
    odd.collation = Collation::from_id("i;unicode-casemap");
    let mut octet = TextMatch::new("x");
    octet.collation = Collation::Octet;
    let filter =
        |m: TextMatch| filter_of(CompFilter::new("VEVENT").with_prop_filter(text("UID", m)));
    let default = SupportedCollationSet::default();
    assert_eq!(
        filter(TextMatch::new("x")).unsupported_collation(&default),
        None
    );
    assert_eq!(filter(octet.clone()).unsupported_collation(&default), None);
    let only_casemap = SupportedCollationSet {
        collations: alloc::vec![Collation::AsciiCasemap],
    };
    assert_eq!(
        filter(octet).unsupported_collation(&only_casemap),
        Some(&Collation::Octet)
    );
    let advertised = SupportedCollationSet {
        collations: alloc::vec![odd.collation.clone()],
    };
    assert_eq!(
        filter(odd.clone()).unsupported_collation(&advertised),
        Some(&odd.collation)
    );
    // Evaluation refuses it too, before looking at the data.
    let calendar = object("");
    let error = filter(odd.clone())
        .matches(&calendar, &Timezones::new(), &mut EvalBudget::default())
        .unwrap_err();
    assert_eq!(error, EvalError::UnsupportedCollation(odd.collation));
    assert_eq!(error.condition(), Some(condition::SUPPORTED_COLLATION));
    assert_eq!(EvalError::Exhausted.condition(), None);
}

#[test]
fn substring_search() {
    let find = |hay: &str, needle: &str, fold: bool| {
        contains(
            hay.as_bytes(),
            needle.as_bytes(),
            &failure_table(needle.as_bytes(), fold),
            fold,
        )
    };
    assert!(find("aaab", "aab", false));
    assert!(find("abababc", "ababc", false));
    assert!(!find("ababab", "abc", false));
    assert!(find("xABaBc", "abab", true));
    assert!(!find("xABaBc", "abab", false));
    assert!(find("anything", "", false));
    assert!(!find("", "a", true));
    // Folding is ASCII only.
    assert!(!find("É", "é", true));
}

#[test]
fn hostile_inputs_finish() {
    // A rule with a huge count, queried far away: the budget runs out.
    let body = event("DTSTART:20060101T000000Z\nRRULE:FREQ=SECONDLY;COUNT=4000000000\n");
    let far = CompFilter::new("VEVENT")
        .with_time_range(range(Some("20900101T000000Z"), Some("20900102T000000Z")));
    assert_eq!(matches(&body, far), Err(EvalError::Exhausted));
    // Queried near its start, it matches within the budget.
    let near = CompFilter::new("VEVENT")
        .with_time_range(range(Some("20060101T000010Z"), Some("20060101T000011Z")));
    assert_eq!(matches(&body, near), Ok(true));
    // Many components share the budget.
    let many: String = (0..5000)
        .map(|i| {
            alloc::format!(
                "BEGIN:VEVENT\nUID:{i}\nDTSTART:20060101T000000Z\nRRULE:FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30\nEND:VEVENT\n"
            )
        })
        .collect();
    let calendar = object(&many);
    let filter =
        filter_of(CompFilter::new("VEVENT").with_time_range(range(Some("21000101T000000Z"), None)));
    let mut budget = EvalBudget::new(Budget {
        max_instances: 10_000,
        max_steps: 200_000,
    });
    assert_eq!(
        filter.matches(&calendar, &zones(&calendar), &mut budget),
        Err(EvalError::Exhausted)
    );
    assert_eq!(budget.remaining().max_steps, 0);
    // A spent budget fails at once.
    assert_eq!(
        filter.matches(&calendar, &zones(&calendar), &mut budget),
        Err(EvalError::Exhausted)
    );
}

#[test]
fn deep_trees() {
    // Components nested far deeper than any filter: the evaluation goes
    // only as deep as the filter.
    let mut deep = Component::new("X-LEAF");
    for _ in 0..2000 {
        deep = Component::new("VEVENT").with_component(deep);
    }
    let calendar = Component::new("VCALENDAR").with_component(deep);
    let mut nested = CompFilter::new("VEVENT");
    for _ in 0..(Filter::MAX_DEPTH - 2) {
        nested = CompFilter::new("VEVENT").with_comp_filter(nested);
    }
    let filter = filter_of(nested.clone());
    assert_eq!(
        filter.matches(&calendar, &Timezones::new(), &mut EvalBudget::default()),
        Ok(true)
    );
    // A filter built deeper than the most is refused.
    let filter = filter_of(CompFilter::new("VEVENT").with_comp_filter(nested));
    assert_eq!(
        filter.matches(&calendar, &Timezones::new(), &mut EvalBudget::default()),
        Err(EvalError::TooDeep)
    );
    // Dropping the tree iteratively is the caller's business; take it
    // apart here so that the test does not recurse 2000 levels deep.
    let mut calendar = calendar;
    let mut stack = core::mem::take(&mut calendar.components);
    while let Some(mut c) = stack.pop() {
        stack.append(&mut c.components);
    }
}

#[test]
fn invalid_data_does_not_match() {
    let all = (Some("19000101T000000Z"), Some("21000101T000000Z"));
    // Unknown TZID, unreadable value, two masters.
    assert!(!in_range(
        &event("DTSTART;TZID=Nowhere:20060101T000000\n"),
        "VEVENT",
        all.0,
        all.1
    ));
    assert!(!in_range(
        &event("DTSTART:tomorrow\n"),
        "VEVENT",
        all.0,
        all.1
    ));
    let twice = alloc::format!("{}{}", event(AT_10), event(AT_10));
    assert!(!in_range(&twice, "VEVENT", all.0, all.1));
    assert!(!in_range(
        &event("SUMMARY:no start\n"),
        "VEVENT",
        all.0,
        all.1
    ));
}

/// The steps that `filter` takes on `body` from the default budget, or
/// the error.
fn steps(body: &str, comp: CompFilter) -> Result<usize, EvalError> {
    let calendar = object(body);
    let mut budget = EvalBudget::default();
    filter_of(comp).matches(&calendar, &zones(&calendar), &mut budget)?;
    Ok(EvalBudget::DEFAULT.remaining().max_steps - budget.remaining().max_steps)
}

/// `count` overrides of `UID:u`, one an hour from 2200 on.
fn far_overrides(count: usize) -> String {
    (0..count)
        .map(|i| {
            alloc::format!(
                "BEGIN:VEVENT\nUID:u\nRECURRENCE-ID:22{:02}{:02}{:02}T{:02}0000Z\nEND:VEVENT\n",
                i / 8064,
                1 + i / 672 % 12,
                1 + i / 24 % 28,
                i % 24
            )
        })
        .collect()
}

#[test]
fn recurrence_sets_are_tested_in_one_pass() {
    // Overrides outside the range, a master with many instances in it:
    // each override is looked up among the instances that pass, rather
    // than among all of them.
    let mut body = String::from(
        "BEGIN:VEVENT\nUID:u\nDTSTART:20000101T000000Z\nRRULE:FREQ=HOURLY;COUNT=5000\n\
         SUMMARY:a\nEND:VEVENT\n",
    );
    body.push_str(&far_overrides(1000));
    let filter = |name: &str| {
        CompFilter::new("VEVENT")
            .with_time_range(range(Some("19990101T000000Z"), Some("21000101T000000Z")))
            .with_prop_filter(text(name, TextMatch::new("a")))
    };
    assert_eq!(matches(&body, filter("LOCATION")), Ok(false));
    assert_eq!(matches(&body, filter("SUMMARY")), Ok(true));
    // An override in range passes, one out of range does not.
    let calendar = object(&alloc::format!(
        "{}BEGIN:VEVENT\nUID:u\nRECURRENCE-ID:20000101T050000Z\nDTSTART:20500101T000000Z\n\
         SUMMARY:moved\nEND:VEVENT\n",
        far_overrides(3)
    ));
    let moved = |start: &str, end: &str| {
        filter_of(
            CompFilter::new("VEVENT")
                .with_time_range(range(Some(start), Some(end)))
                .with_prop_filter(text("SUMMARY", TextMatch::new("moved"))),
        )
        .matches(&calendar, &zones(&calendar), &mut EvalBudget::default())
    };
    assert_eq!(moved("20500101T000000Z", "20500102T000000Z"), Ok(true));
    assert_eq!(moved("20000101T000000Z", "20000102T000000Z"), Ok(false));
}

#[test]
fn lists_are_split_on_demand() {
    // A long list whose first item matches: each filter reads that item
    // only, and is charged for it.
    let mut list = String::from("hit");
    for _ in 0..20_000 {
        list.push_str(",\\,\\;y");
    }
    let body = event(&alloc::format!(
        "DTSTART:20000101T000000Z\nCATEGORIES:{list}\n"
    ));
    let mut first = CompFilter::new("VEVENT");
    for _ in 0..100 {
        first = first.with_prop_filter(text("CATEGORIES", TextMatch::new("hit")));
    }
    assert!(steps(&body, first).unwrap() < 20_000);
    // Read to the end, every item is charged: the list cannot be read
    // more often than the budget allows.
    let mut none = TextMatch::new("none");
    none.negate = true;
    let mut last = CompFilter::new("VEVENT");
    for _ in 0..100 {
        last = last.with_prop_filter(text("CATEGORIES", none.clone()));
    }
    assert_eq!(steps(&body, last), Err(EvalError::Exhausted));
}

#[test]
fn property_lookups_are_charged() {
    // Each lookup examines every property: many filters on a component
    // with many properties exhaust the budget.
    let props: String = (0..10_000).map(|i| alloc::format!("X-A{i}:x\n")).collect();
    let body = event(&alloc::format!("DTSTART:20000101T000000Z\n{props}"));
    let mut absent = CompFilter::new("VEVENT");
    for _ in 0..1000 {
        absent = absent.with_prop_filter(PropFilter::new("X-NOPE", PropCondition::IsNotDefined));
    }
    assert_eq!(steps(&body, absent), Err(EvalError::Exhausted));
    // So does a long name compared again and again.
    let long = alloc::format!("X-{}", "A".repeat(10_000));
    let body = event(&alloc::format!("{long}:x\n"));
    let mut same = CompFilter::new("VEVENT");
    let defined = PropCondition::Defined {
        test: None,
        param_filters: Vec::new(),
    };
    for _ in 0..200 {
        same = same.with_prop_filter(PropFilter::new(&long, defined.clone()));
    }
    assert_eq!(steps(&body, same), Err(EvalError::Exhausted));
}

#[test]
fn recurrence_sets_only_for_time_ranges() {
    // Alarms with long UIDs that share a prefix: grouping them by UID
    // costs their bytes, so it is done only for a time range.
    let prefix = "x".repeat(10_000);
    let alarms: String = (0..100)
        .map(|i| alloc::format!("BEGIN:VALARM\nUID:{prefix}{i}\nTRIGGER:-PT1M\nEND:VALARM\n"))
        .collect();
    let body = event(&alloc::format!("DTSTART:20000101T000000Z\n{alarms}"));
    let mut plain = CompFilter::new("VEVENT");
    for _ in 0..200 {
        plain = plain.with_comp_filter(CompFilter::new("VALARM"));
    }
    assert!(steps(&body, plain).unwrap() < 300_000);
    let mut timed = CompFilter::new("VEVENT");
    for _ in 0..200 {
        timed = timed.with_comp_filter(
            CompFilter::new("VALARM")
                .with_time_range(range(Some("19991231T235900Z"), Some("20000101T000000Z"))),
        );
    }
    assert_eq!(steps(&body, timed), Err(EvalError::Exhausted));
}

#[test]
fn values_of_other_types_are_matched_as_written() {
    // RFC 7986, RFC 9074 and RFC 9253 types: URIs, durations, date-times.
    for line in [
        "SOURCE:http://x/a\\,b\n",
        "IMAGE;VALUE=URI:http://x/a\\,b\n",
        "CONFERENCE;VALUE=URI:http://x/a\\,b\n",
        "LINK;LINKREL=x:http://x/a\\,b\n",
    ] {
        let body = event(&alloc::format!("DTSTART:20000101T000000Z\n{line}"));
        let name = line.split([':', ';']).next().unwrap();
        let found = |t: &str| {
            matches(
                &body,
                CompFilter::new("VEVENT").with_prop_filter(text(name, TextMatch::new(t))),
            )
        };
        assert_eq!(found("a\\,b"), Ok(true), "{line}");
        assert_eq!(found("a,b"), Ok(false), "{line}");
    }
}
