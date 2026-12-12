use super::*;
use alloc::string::ToString;

fn at(secs: i64) -> HttpDate {
    HttpDate::from_unix_secs(secs).unwrap()
}

#[test]
fn parses_the_rfc_example_and_the_obsolete_formats() {
    // RFC 8594 §3; the day name is checked for syntax only, so the
    // example's Saturday for a Monday is read and written as Monday.
    let s = Sunset::parse_lines(["Sat, 31 Dec 2018 23:59:59 GMT"]).unwrap();
    assert_eq!(s.date(), at(1_546_300_799));
    assert_eq!(s.to_header_value(), "Mon, 31 Dec 2018 23:59:59 GMT");
    assert_eq!(s.to_string(), "Mon, 31 Dec 2018 23:59:59 GMT");
    for obsolete in [
        "Monday, 31-Dec-18 23:59:59 GMT",
        "Mon Dec 31 23:59:59 2018",
        " \tMon, 31 Dec 2018 23:59:59 GMT\t ",
    ] {
        assert_eq!(Sunset::parse_lines([obsolete]), Ok(s), "{obsolete}");
    }
}

#[test]
fn reads_two_digit_years_relative_to_now() {
    let line = ["Thursday, 31-Dec-70 23:59:59 GMT"];
    assert_eq!(Sunset::parse_lines(line).unwrap().date(), at(31_535_999));
    // From 2027, a two-digit year is at most 50 years ahead: 70 is 2070,
    // and 80 is 1980.
    let now = at(1_798_761_600); // 2027-01-01
    assert_eq!(
        Sunset::parse_lines_at(line, now).unwrap().date(),
        at(3_187_295_999)
    );
    assert_eq!(
        Sunset::parse_lines_at(["Wednesday, 31-Dec-80 23:59:59 GMT"], now)
            .unwrap()
            .date(),
        at(347_155_199)
    );
}

#[test]
fn refuses_other_values() {
    for bad in [
        "",
        "@1546300799",
        "1546300799",
        "Mon, 31 Dec 2018 23:59:59 UTC",
        "Mon, 31 Dec 2018 23:59:59 GMT, Mon, 31 Dec 2018 23:59:59 GMT",
        "Mon, 32 Dec 2018 23:59:59 GMT",
    ] {
        assert_eq!(Sunset::parse_lines([bad]), Err(ParseError::Date), "{bad}");
    }
    let line = "Mon, 31 Dec 2018 23:59:59 GMT";
    assert_eq!(Sunset::parse_lines([line, line]), Err(ParseError::Repeated));
    assert_eq!(
        Sunset::parse_lines(core::iter::empty::<&[u8]>()),
        Err(ParseError::Missing)
    );
}

#[test]
fn compares_with_now() {
    let s = Sunset::new(at(1_546_300_799));
    assert!(s.has_passed_at(at(1_546_300_799)));
    assert!(s.has_passed_at(at(1_546_300_800)));
    assert!(!s.has_passed_at(at(1_546_300_798)));
    assert_eq!(Sunset::from(at(0)), Sunset::new(HttpDate::UNIX_EPOCH));
}

#[cfg(feature = "deprecation")]
#[test]
fn checks_the_deprecation_is_not_later() {
    use crate::deprecation::Deprecation;
    let s = Sunset::new(at(1_719_791_999));
    assert!(s.allows_deprecation(Deprecation::new(1_688_169_599).unwrap()));
    assert!(s.allows_deprecation(Deprecation::new(1_719_791_999).unwrap()));
    assert!(!s.allows_deprecation(Deprecation::new(1_719_792_000).unwrap()));
}

#[test]
fn round_trips_from_the_header_value() {
    for secs in [i64::from(i32::MIN), -1, 0, 1_546_300_799, 253_402_300_799] {
        let s = Sunset::new(at(secs));
        let v = s.to_header_value();
        assert_eq!(Sunset::parse_lines([v.as_bytes()]), Ok(s), "{secs}");
    }
}
