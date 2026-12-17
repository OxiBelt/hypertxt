use alloc::string::{String, ToString};
use alloc::vec;

use super::*;

const EVENT: &str = "BEGIN:VCALENDAR\r\n\
VERSION:2.0\r\n\
PRODID:-//Example Corp.//CalDAV Client//EN\r\n\
BEGIN:VTIMEZONE\r\n\
TZID:US-Eastern\r\n\
BEGIN:STANDARD\r\n\
DTSTART:19671029T020000\r\n\
RRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=11\r\n\
TZOFFSETFROM:-0400\r\n\
TZOFFSETTO:-0500\r\n\
END:STANDARD\r\n\
END:VTIMEZONE\r\n\
BEGIN:VEVENT\r\n\
UID:74855313FA803DA593CD579A@example.com\r\n\
DTSTAMP:20060206T001102Z\r\n\
DTSTART;TZID=US-Eastern:20060102T100000\r\n\
DURATION:PT1H\r\n\
SUMMARY:Event #1\\, with a comma\r\n\
DESCRIPTION:Go Steelers!\r\n Second part\r\n\
ATTENDEE;CN=\"Doe, Jane\";ROLE=REQ-PARTICIPANT;DELEGATED-FROM=\"mailto:a@e\r\n xample.com\",\"mailto:b@example.com\":mailto:jane@example.com\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

fn parse(text: &str) -> Result<Component, ParseError> {
    Component::parse(text.as_bytes(), &Limits::DEFAULT)
}

#[test]
fn parses_a_calendar() {
    let calendar = parse(EVENT).unwrap();
    assert_eq!(calendar.name, "VCALENDAR");
    assert_eq!(calendar.property("version").unwrap().value, "2.0");
    assert_eq!(calendar.components.len(), 2);
    let timezone = calendar.components_named("VTIMEZONE").next().unwrap();
    assert_eq!(timezone.components[0].name, "STANDARD");
    let event = calendar.components_named("vevent").next().unwrap();
    assert_eq!(
        event.property("SUMMARY").unwrap().text(),
        "Event #1, with a comma"
    );
    assert_eq!(
        event.property("DESCRIPTION").unwrap().value,
        "Go Steelers!Second part"
    );
    let attendee = event.property("ATTENDEE").unwrap();
    assert_eq!(attendee.value, "mailto:jane@example.com");
    assert_eq!(attendee.parameter_value("cn"), Some("Doe, Jane"));
    assert_eq!(
        attendee.parameter("DELEGATED-FROM").unwrap().values,
        ["mailto:a@example.com", "mailto:b@example.com"]
    );
    let start = event
        .property("DTSTART")
        .unwrap()
        .date_or_date_time()
        .unwrap();
    assert_eq!(
        start,
        DateOrDateTime::DateTime(DateTime {
            local: LocalDateTime {
                date: Date::new(2006, 1, 2).unwrap(),
                time: Time::new(10, 0, 0).unwrap(),
            },
            zone: Zone::Tzid(String::from("US-Eastern")),
        })
    );
    assert_eq!(
        event.property("DURATION").unwrap().duration().unwrap(),
        Duration {
            negative: false,
            days: 0,
            seconds: 3600
        }
    );
}

#[test]
fn writes_and_reads_back() {
    let calendar = parse(EVENT).unwrap();
    let text = calendar.to_text().unwrap();
    assert!(text.lines().all(|line| line.len() <= 75 + 1));
    assert!(text.ends_with("END:VCALENDAR\r\n"));
    assert_eq!(parse(&text).unwrap(), calendar);
}

#[test]
fn folds_without_splitting_utf8() {
    let summary = "日本語のとても長い件名".repeat(6);
    let calendar = Component::new("VCALENDAR").with_component(
        Component::new("VEVENT").with_property(Property::text_property("SUMMARY", &summary)),
    );
    let text = calendar.to_text().unwrap();
    for line in text.split("\r\n") {
        assert!(line.len() <= 75, "{line}");
    }
    let again = parse(&text).unwrap();
    assert_eq!(
        again.components[0].property("SUMMARY").unwrap().text(),
        summary
    );
}

#[test]
fn unfolds_inside_utf8_and_accepts_bare_lf() {
    let mut bytes = b"BEGIN:VCALENDAR\nX-A:\xe6\x97".to_vec();
    bytes.extend_from_slice(b"\n \xa5\n\nEND:VCALENDAR");
    let calendar = Component::parse(&bytes, &Limits::DEFAULT).unwrap();
    assert_eq!(calendar.property("X-A").unwrap().value, "日");
}

#[test]
fn decodes_and_encodes_rfc_6868_escapes() {
    let calendar = parse("BEGIN:VCALENDAR\r\nX-P;X-Q=a^nb^^c^'d^e:v\r\nEND:VCALENDAR\r\n").unwrap();
    let value = calendar.properties[0].parameter_value("X-Q").unwrap();
    assert_eq!(value, "a\nb^c\"d^e");
    let text = calendar.to_text().unwrap();
    assert!(text.contains("X-Q=a^nb^^c^'d^^e:v"), "{text}");
    assert_eq!(parse(&text).unwrap(), calendar);
}

#[test]
fn quotes_parameter_values_with_separators() {
    let property = Property::new("ATTENDEE", "mailto:x@example.com")
        .with_parameter(Parameter::new("cn", "Doe; Jane: x, y"));
    let text = Component::new("VEVENT")
        .with_property(property)
        .to_text()
        .unwrap();
    assert!(text.contains("ATTENDEE;CN=\"Doe; Jane: x, y\":mailto:x@example.com"));
}

#[test]
fn parses_several_objects() {
    let two = "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\nBEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n";
    let all = Component::parse_all(two.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(parse(two).unwrap_err().kind(), ParseErrorKind::Structure);
}

#[test]
fn refuses_malformed_input() {
    for (text, kind) in [
        ("", ParseErrorKind::Structure),
        ("VERSION:2.0\r\n", ParseErrorKind::Structure),
        ("BEGIN:VCALENDAR\r\n", ParseErrorKind::Unbalanced),
        (
            "BEGIN:VCALENDAR\r\nEND:VEVENT\r\n",
            ParseErrorKind::Unbalanced,
        ),
        ("END:VCALENDAR\r\n", ParseErrorKind::Unbalanced),
        (
            "BEGIN:VCALENDAR\r\nX-A\r\nEND:VCALENDAR",
            ParseErrorKind::Syntax,
        ),
        (
            "BEGIN:VCALENDAR\r\n:x\r\nEND:VCALENDAR",
            ParseErrorKind::Syntax,
        ),
        (
            "BEGIN:VCALENDAR\r\nX_A:x\r\nEND:VCALENDAR",
            ParseErrorKind::Syntax,
        ),
        (
            "BEGIN:VCALENDAR\r\nX-A;P:x\r\nEND:VCALENDAR",
            ParseErrorKind::Syntax,
        ),
        (
            "BEGIN:VCALENDAR\r\nX-A;P=\"x:x\r\nEND:VCALENDAR",
            ParseErrorKind::Syntax,
        ),
        (
            "BEGIN:VCALENDAR\r\nX-A;P=a\"b\":x\r\nEND:VCALENDAR",
            ParseErrorKind::Syntax,
        ),
        (
            "BEGIN:VCALENDAR\r\nX-A;P=\"a\"b:x\r\nEND:VCALENDAR",
            ParseErrorKind::Syntax,
        ),
        (
            "BEGIN:VCALENDAR\r\nX-A:a\u{1}b\r\nEND:VCALENDAR",
            ParseErrorKind::InvalidChar,
        ),
        (
            "BEGIN:VCALENDAR\r\nX-A:a\rb\r\nEND:VCALENDAR",
            ParseErrorKind::InvalidChar,
        ),
        (
            "BEGIN;X=1:VCALENDAR\r\nEND:VCALENDAR",
            ParseErrorKind::Syntax,
        ),
        ("BEGIN:V CAL\r\nEND:V CAL", ParseErrorKind::Syntax),
        (" BEGIN:VCALENDAR\r\nEND:VCALENDAR", ParseErrorKind::Syntax),
    ] {
        assert_eq!(parse(text).unwrap_err().kind(), kind, "{text:?}");
    }
    assert_eq!(
        Component::parse(
            b"BEGIN:VCALENDAR\r\nX-A:\xff\r\nEND:VCALENDAR",
            &Limits::DEFAULT
        )
        .unwrap_err()
        .kind(),
        ParseErrorKind::Encoding
    );
}

#[test]
fn enforces_limits() {
    let mut deep = String::new();
    for _ in 0..17 {
        deep.push_str("BEGIN:X\r\n");
    }
    for _ in 0..17 {
        deep.push_str("END:X\r\n");
    }
    assert_eq!(parse(&deep).unwrap_err().kind(), ParseErrorKind::Limit);
    let limits = Limits {
        max_lines: 3,
        ..Limits::DEFAULT
    };
    let four = "BEGIN:VCALENDAR\r\nA:1\r\nB:2\r\nEND:VCALENDAR\r\n";
    assert_eq!(
        Component::parse(four.as_bytes(), &limits)
            .unwrap_err()
            .kind(),
        ParseErrorKind::Limit
    );
    let limits = Limits {
        max_parameters: 1,
        max_parameter_values: 2,
        ..Limits::DEFAULT
    };
    for text in [
        "BEGIN:VCALENDAR\r\nA;P=1;Q=2:1\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nA;P=1,2,3:1\r\nEND:VCALENDAR\r\n",
    ] {
        assert_eq!(
            Component::parse(text.as_bytes(), &limits)
                .unwrap_err()
                .kind(),
            ParseErrorKind::Limit
        );
    }
}

#[test]
fn writing_refuses_invalid_names() {
    for component in [
        Component::new("V EVENT"),
        Component::new("VEVENT").with_property(Property::new("", "x")),
        Component::new("VEVENT").with_property(Property::new("END", "VEVENT")),
        Component::new("VEVENT")
            .with_property(Property::new("X", "x").with_parameter(Parameter::new("A=B", "x"))),
    ] {
        assert_eq!(component.to_text(), Err(InvalidName));
    }
}

#[test]
fn writes_deep_trees_in_order() {
    let tree = Component::new("A")
        .with_property(Property::new("P", "1"))
        .with_component(
            Component::new("B")
                .with_component(Component::new("C").with_property(Property::new("Q", "2"))),
        )
        .with_component(Component::new("D"));
    assert_eq!(
        tree.to_text().unwrap(),
        "BEGIN:A\r\nP:1\r\nBEGIN:B\r\nBEGIN:C\r\nQ:2\r\nEND:C\r\nEND:B\r\nBEGIN:D\r\nEND:D\r\nEND:A\r\n"
    );
}

#[test]
fn reads_dates_and_times() {
    assert_eq!(Date::parse("19970714").unwrap().to_string(), "19970714");
    for bad in [
        "1997071",
        "19971314",
        "19970230",
        "19000229",
        "1997-07-14",
        "+9970714",
    ] {
        assert_eq!(Date::parse(bad), Err(InvalidValue), "{bad}");
    }
    assert!(Date::parse("20000229").is_ok());
    let date = Date::new(1970, 1, 1).unwrap();
    assert_eq!(date.days(), 0);
    assert_eq!(date.weekday(), 3);
    for days in [-719_528, -1, 0, 59, 11_016, 2_932_896] {
        assert_eq!(Date::from_days(days).unwrap().days(), days);
    }
    assert_eq!(Date::from_days(-719_529), None);
    assert_eq!(Date::from_days(2_932_897), None);
    assert_eq!(Date::from_days(i64::MAX), None);
    assert_eq!(Date::new(2024, 12, 31).unwrap().ordinal(), 366);

    let utc = DateTime::parse("19980119T070000Z", None).unwrap();
    assert_eq!(utc.zone, Zone::Utc);
    assert_eq!(utc.local.seconds(), 885_193_200);
    assert_eq!(utc.to_string(), "19980119T070000Z");
    assert_eq!(
        DateTime::parse("19980118T230000", None).unwrap().zone,
        Zone::Floating
    );
    for bad in [
        "19980119T240000",
        "19980119T076000",
        "19980119T0700",
        "19980119 070000",
    ] {
        assert_eq!(DateTime::parse(bad, None), Err(InvalidValue), "{bad}");
    }
    assert!(DateTime::parse("19981231T235960Z", None).is_ok());
    let local = LocalDateTime::from_seconds(-1).unwrap();
    assert_eq!(local.to_string(), "19691231T235959");
}

#[test]
fn reads_durations() {
    for (text, days, seconds, negative) in [
        ("P15DT5H0M20S", 15, 5 * 3600 + 20, false),
        ("P7W", 49, 0, false),
        ("-PT15M", 0, 900, true),
        ("+PT1H", 0, 3600, false),
        ("PT1H30M", 0, 5400, false),
        ("PT45S", 0, 45, false),
        ("P2D", 2, 0, false),
        ("PT0S", 0, 0, false),
    ] {
        let duration = Duration::parse(text).unwrap();
        assert_eq!(
            duration,
            Duration {
                negative,
                days,
                seconds
            },
            "{text}"
        );
        assert_eq!(Duration::parse(&duration.to_string()).unwrap(), duration);
    }
    for bad in [
        "",
        "P",
        "PT",
        "P1",
        "1D",
        "P1DT",
        "PT1H5S",
        "PT5S1M",
        "PT1M1H",
        "P1W2D",
        "P-1D",
        "PT1.5H",
        "P99999999999D",
        "PT9999999999S",
    ] {
        assert_eq!(Duration::parse(bad), Err(InvalidValue), "{bad}");
    }
    assert_eq!(Duration::parse("-P1DT1S").unwrap().as_seconds(), -86_401);
    assert_eq!(Duration::parse("PT3600S").unwrap().to_string(), "PT1H0M0S");
    assert_eq!(Duration::default().to_string(), "P0D");
}

#[test]
fn reads_periods_offsets_and_lists() {
    let period = Period::parse("19970101T180000Z/PT5H30M", None).unwrap();
    assert_eq!(period.to_string(), "19970101T180000Z/PT5H30M0S");
    assert!(Period::parse("19970101T180000Z/19970102T070000Z", None).is_ok());
    assert_eq!(
        Period::parse("19970101T180000Z/-PT1H", None),
        Err(InvalidValue)
    );
    assert_eq!(Period::parse("19970101T180000Z", None), Err(InvalidValue));

    assert_eq!(UtcOffset::parse("-0500").unwrap(), UtcOffset(-18_000));
    assert_eq!(UtcOffset::parse("+013015").unwrap(), UtcOffset(5415));
    assert_eq!(UtcOffset::parse("-0000").unwrap(), UtcOffset(0));
    assert_eq!(UtcOffset(5415).to_string(), "+013015");
    assert_eq!(UtcOffset(-18_000).to_string(), "-0500");
    for bad in ["0500", "+05", "+2400", "+0560", "+05000"] {
        assert_eq!(UtcOffset::parse(bad), Err(InvalidValue), "{bad}");
    }

    let rdate =
        Property::new("RDATE", "19970304,19970504").with_parameter(Parameter::new("VALUE", "DATE"));
    assert_eq!(
        rdate.date_list().unwrap(),
        vec![
            DateOrPeriod::Date(DateOrDateTime::Date(Date::new(1997, 3, 4).unwrap())),
            DateOrPeriod::Date(DateOrDateTime::Date(Date::new(1997, 5, 4).unwrap())),
        ]
    );
    let periods = Property::new("RDATE", "19960403T020000Z/19960403T040000Z")
        .with_parameter(Parameter::new("VALUE", "PERIOD"));
    assert!(matches!(
        periods.date_list().unwrap()[0],
        DateOrPeriod::Period(_)
    ));
    let unknown = Property::new("DTSTART", "x").with_parameter(Parameter::new("VALUE", "TEXT"));
    assert_eq!(unknown.date_or_date_time(), Err(InvalidValue));
}

#[test]
fn escapes_text() {
    let text = "a\\b;c,d\ne\r\nf";
    let escaped = escape_text(text);
    assert_eq!(escaped, "a\\\\b\\;c\\,d\\ne\\nf");
    assert_eq!(unescape_text(&escaped), "a\\b;c,d\ne\nf");
    assert_eq!(unescape_text("x\\Ny\\q\\"), "x\ny\\q\\");
    assert_eq!(split_list("a\\,b,c\\\\,d"), ["a\\,b", "c\\\\", "d"]);
    assert_eq!(split_list(""), [""]);
}

#[test]
fn value_parsers_refuse_non_ascii() {
    assert_eq!(Date::parse("202é101"), Err(InvalidValue));
    assert_eq!(DateTime::parse("20240101T1é000", None), Err(InvalidValue));
    assert_eq!(UtcOffset::parse("+1é0"), Err(InvalidValue));
    let calendar = Component::parse(
        b"BEGIN:VCALENDAR\r\nDTSTART;VALUE=DATE:202\xc3\xa9101\r\nEND:VCALENDAR\r\n",
        &Limits::DEFAULT,
    )
    .unwrap();
    assert_eq!(
        calendar.properties[0].date_or_date_time(),
        Err(InvalidValue)
    );
}

#[test]
fn writes_names_in_upper_case_and_refuses_structure_names() {
    let tree = Component::new("VCALENDAR").with_component(Component {
        name: String::from("vevent"),
        properties: vec![Property {
            name: String::from("summary"),
            parameters: vec![Parameter {
                name: String::from("language"),
                values: vec![String::from("en")],
            }],
            value: String::from("x"),
        }],
        components: vec![],
    });
    let text = tree.to_text().unwrap();
    assert!(text.contains("BEGIN:VEVENT\r\nSUMMARY;LANGUAGE=en:x\r\nEND:VEVENT"));
    let injected = Component::new("VCALENDAR").with_property(Property {
        name: String::from("begin"),
        parameters: vec![],
        value: String::from("VEVENT"),
    });
    assert_eq!(injected.to_text(), Err(InvalidName));
}

#[test]
fn reads_with_a_byte_order_mark_and_utc_with_tzid() {
    let calendar = Component::parse(
        b"\xEF\xBB\xBFBEGIN:VCALENDAR\r\nDTSTART;TZID=X:20240101T000000Z\r\nX-P;Q=a^Nb:v\r\nEND:VCALENDAR\r\n",
        &Limits::DEFAULT,
    )
    .unwrap();
    let start = calendar.properties[0].date_or_date_time().unwrap();
    assert!(matches!(
        start,
        DateOrDateTime::DateTime(DateTime {
            zone: Zone::Utc,
            ..
        })
    ));
    // Only `^n` is a line break (RFC 6868 §3).
    assert_eq!(calendar.properties[1].parameter_value("Q"), Some("a^Nb"));
}
