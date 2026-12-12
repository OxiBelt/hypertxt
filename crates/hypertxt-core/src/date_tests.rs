use super::*;
use alloc::string::ToString;

const SUNDAY_1994: i64 = 784_111_777;

fn parse(text: &str) -> Result<i64, InvalidDate> {
    HttpDate::parse(text.as_bytes()).map(|d| d.unix_secs())
}

#[test]
fn three_formats() {
    // RFC 9110 §5.6.7.
    assert_eq!(parse("Sun, 06 Nov 1994 08:49:37 GMT"), Ok(SUNDAY_1994));
    assert_eq!(parse("Sunday, 06-Nov-94 08:49:37 GMT"), Ok(SUNDAY_1994));
    assert_eq!(parse("Sun Nov  6 08:49:37 1994"), Ok(SUNDAY_1994));
    assert_eq!(parse("Sun Nov 06 08:49:37 1994"), Ok(SUNDAY_1994));
    assert_eq!(parse("Thu, 01 Jan 1970 00:00:00 GMT"), Ok(0));
    assert_eq!(
        parse("Wednesday, 31-Dec-69 23:59:59 GMT"),
        Ok(3_155_759_999)
    );
}

#[test]
fn formats_imf_fixdate() {
    let at = |secs| HttpDate::from_unix_secs(secs).unwrap().to_string();
    assert_eq!(at(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(at(SUNDAY_1994), "Sun, 06 Nov 1994 08:49:37 GMT");
    assert_eq!(at(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
    assert_eq!(at(1_796_947_199), "Thu, 10 Dec 2026 23:59:59 GMT");
    assert_eq!(at(-1), "Wed, 31 Dec 1969 23:59:59 GMT");
    assert_eq!(at(MAX_SECS), "Fri, 31 Dec 9999 23:59:59 GMT");
    assert_eq!(at(MIN_SECS), "Sat, 01 Jan 0000 00:00:00 GMT");
    let date = HttpDate::from_unix_secs(SUNDAY_1994).unwrap();
    assert_eq!(
        date.to_header_value().as_bytes(),
        b"Sun, 06 Nov 1994 08:49:37 GMT"
    );
    assert_eq!(
        alloc::format!("{date:?}"),
        "HttpDate(Sun, 06 Nov 1994 08:49:37 GMT)"
    );
    assert_eq!("Sun, 06 Nov 1994 08:49:37 GMT".parse(), Ok(date));
    assert_eq!(HttpDate::try_from(&date.to_header_value()), Ok(date));
}

#[test]
fn round_trips_across_the_range() {
    let mut secs = MIN_SECS;
    while secs < MAX_SECS {
        let date = HttpDate::from_unix_secs(secs).unwrap();
        assert_eq!(HttpDate::parse(date.to_string().as_bytes()), Ok(date));
        secs += 7_777_777;
    }
    assert_eq!(HttpDate::from_unix_secs(MIN_SECS - 1), None);
    assert_eq!(HttpDate::from_unix_secs(MAX_SECS + 1), None);
    let max = HttpDate::from_unix_secs(MAX_SECS).unwrap();
    assert_eq!(max.checked_add_secs(1), None);
    assert_eq!(max.checked_add_secs(i64::MAX), None);
    assert_eq!(
        HttpDate::UNIX_EPOCH
            .checked_add_secs(60)
            .unwrap()
            .unix_secs(),
        60
    );
}

#[test]
fn refuses_malformed_dates() {
    let bad = [
        "",
        "Sun, 06 Nov 1994 08:49:37 UTC",
        "sun, 06 Nov 1994 08:49:37 GMT",
        "Sun, 06 nov 1994 08:49:37 GMT",
        "Sun, 6 Nov 1994 08:49:37 GMT",
        "Sun, 06 Nov 94 08:49:37 GMT",
        "Sun,  06 Nov 1994 08:49:37 GMT",
        " Sun, 06 Nov 1994 08:49:37 GMT",
        "Sun, 06 Nov 1994 08:49:37 GMT ",
        "Sun, 06 Nov 1994 24:00:00 GMT",
        "Sun, 06 Nov 1994 23:60:00 GMT",
        "Sun, 06 Nov 1994 23:59:61 GMT",
        "Sun, 31 Nov 1994 08:49:37 GMT",
        "Sun, 29 Feb 1900 08:49:37 GMT",
        "Sun, 00 Nov 1994 08:49:37 GMT",
        "Sun, 06 Nov 1994 08-49-37 GMT",
        "Sun, 06 Nov 1994 +8:49:37 GMT",
        "Sund, 06 Nov 1994 08:49:37 GMT",
        "Sun., 06-Nov-94 08:49:37 GMT",
        "Sunday, 06-Nov-1994 08:49:37 GMT",
        "Sunday, 06 Nov 94 08:49:37 GMT",
        "Sun Nov 6 08:49:37 1994",
        "Sun Nov  6 08:49:37 94",
        "Sun Nov    08:49:37 1994",
        ",,,,,,,,,,,,,,,,,,,,,,,,,,,,,,",
        "\u{e9}\u{e9}\u{e9}\u{e9}",
    ];
    for text in bad {
        assert_eq!(parse(text), Err(InvalidDate), "{text:?}");
    }
}

#[test]
fn accepts_any_weekday_and_leap_seconds() {
    // The day name is not checked against the date.
    assert_eq!(parse("Mon, 06 Nov 1994 08:49:37 GMT"), Ok(SUNDAY_1994));
    // A leap second reads as the first second of the next minute.
    assert_eq!(parse("Sun, 06 Nov 1994 08:49:60 GMT"), Ok(SUNDAY_1994 + 23));
    assert_eq!(parse("Fri, 29 Feb 2008 00:00:00 GMT"), Ok(1_204_243_200));
}

#[test]
fn two_digit_years_relative_to_now() {
    let now = HttpDate::parse(b"Fri, 11 Dec 2026 00:00:00 GMT").unwrap();
    let year = |text: &str| {
        let date = HttpDate::parse_at(text.as_bytes(), now).unwrap();
        civil_from_days(date.unix_secs().div_euclid(SECS_PER_DAY)).0
    };
    assert_eq!(year("Sunday, 06-Nov-94 08:49:37 GMT"), 1994);
    assert_eq!(year("Monday, 06-Nov-76 08:49:37 GMT"), 2076);
    assert_eq!(year("Monday, 06-Nov-77 08:49:37 GMT"), 1977);
    assert_eq!(year("Monday, 06-Nov-26 08:49:37 GMT"), 2026);
    // Exactly 50 years ahead is not more than 50 years ahead; a second
    // later is.
    let later = HttpDate::parse(b"Wed, 01 Jan 2070 00:00:00 GMT").unwrap();
    let date = HttpDate::parse_at(b"Monday, 01-Jan-20 00:00:00 GMT", later).unwrap();
    assert_eq!(
        civil_from_days(date.unix_secs().div_euclid(SECS_PER_DAY)).0,
        2120
    );
    let date = HttpDate::parse_at(b"Monday, 01-Jan-20 00:00:01 GMT", later).unwrap();
    assert_eq!(
        civil_from_days(date.unix_secs().div_euclid(SECS_PER_DAY)).0,
        2020
    );
    // A late century: 2099 reads `00` as 2100.
    let late = HttpDate::parse(b"Thu, 01 Jan 2099 00:00:00 GMT").unwrap();
    let date = HttpDate::parse_at(b"Friday, 01-Jan-00 00:00:00 GMT", late).unwrap();
    assert_eq!(
        civil_from_days(date.unix_secs().div_euclid(SECS_PER_DAY)).0,
        2100
    );
    // In 2099, `00` is 2100, which has no 29 February: the date is
    // refused rather than moved to 2000.
    assert_eq!(
        HttpDate::parse_at(b"Tuesday, 29-Feb-00 00:00:00 GMT", late),
        Err(InvalidDate)
    );
    let date = HttpDate::parse_at(b"Tuesday, 29-Feb-00 00:00:00 GMT", now).unwrap();
    assert_eq!(
        civil_from_days(date.unix_secs().div_euclid(SECS_PER_DAY)).0,
        2000
    );
    // Four-digit years are read as written, however far ahead.
    let far = HttpDate::parse_at(b"Sat, 01 Jan 2500 00:00:00 GMT", now).unwrap();
    assert_eq!(
        far,
        HttpDate::parse(b"Sat, 01 Jan 2500 00:00:00 GMT").unwrap()
    );
    assert_eq!(
        HttpDate::parse_at(b"Monday, 32-Nov-76 08:49:37 GMT", now),
        Err(InvalidDate)
    );
}

#[test]
fn retry_after() {
    assert_eq!(RetryAfter::parse(b"120"), Ok(RetryAfter::Delay(120)));
    assert_eq!(RetryAfter::parse(b"0"), Ok(RetryAfter::Delay(0)));
    assert_eq!(
        RetryAfter::parse(b"99999999999999999999999"),
        Ok(RetryAfter::Delay(u64::MAX))
    );
    let date = RetryAfter::parse(b"Fri, 31 Dec 1999 23:59:59 GMT").unwrap();
    assert_eq!(date.to_string(), "Fri, 31 Dec 1999 23:59:59 GMT");
    assert_eq!(RetryAfter::Delay(5).to_string(), "5");
    let now = HttpDate::parse(b"Fri, 11 Dec 2026 00:00:00 GMT").unwrap();
    let rfc850 = b"Monday, 06-Nov-76 08:49:37 GMT";
    let Ok(RetryAfter::Date(date)) = RetryAfter::parse_at(rfc850, now) else {
        panic!("not a date");
    };
    assert_eq!(date, HttpDate::parse_at(rfc850, now).unwrap());
    assert_ne!(Ok(RetryAfter::Date(date)), RetryAfter::parse(rfc850));
    assert_eq!(RetryAfter::parse_at(b"7", now), Ok(RetryAfter::Delay(7)));
    for bad in [&b""[..], b"-1", b"1.5", b" 120", b"12 0"] {
        assert_eq!(RetryAfter::parse(bad), Err(InvalidDate), "{bad:?}");
    }
}
