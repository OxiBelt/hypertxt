//! The `cookie-date` algorithm of the user agent (draft-ietf-httpbis-
//! rfc6265bis-22 §5.1.1), which reads the many date formats that servers
//! have sent in `Expires` attributes.

use crate::date::HttpDate;

/// Parses a `cookie-date` (§5.1.1): the date-tokens between delimiters
/// name a time, a day of the month, a month and a year, each taken from
/// the first token that fits it. Two-digit years from 70 to 99 are in the
/// 1900s, from 0 to 69 in the 2000s. Returns `None` if a part is missing
/// or out of range, the year is before 1601, or the date does not exist.
///
/// ```
/// use whitetext_core::cookie::parse_cookie_date;
///
/// let imf = parse_cookie_date(b"Wed, 21 Oct 2015 07:28:00 GMT").unwrap();
/// assert_eq!(imf.unix_secs(), 1_445_412_480);
/// // The RFC 850 and asctime forms, and what servers made of them.
/// assert_eq!(parse_cookie_date(b"Wednesday, 21-Oct-15 07:28:00 GMT"), Some(imf));
/// assert_eq!(parse_cookie_date(b"Wed Oct 21 07:28:00 2015"), Some(imf));
/// assert_eq!(parse_cookie_date(b"21 october 2015 7:28:0"), Some(imf));
/// assert_eq!(parse_cookie_date(b"Wed, 21 Oct 2015"), None);
/// ```
pub fn parse_cookie_date(bytes: &[u8]) -> Option<HttpDate> {
    let mut time = None;
    let mut day = None;
    let mut month = None;
    let mut year = None;
    for token in bytes.split(|&b| is_delimiter(b)).filter(|t| !t.is_empty()) {
        if time.is_none()
            && let Some(found) = parse_time(token)
        {
            time = Some(found);
        } else if day.is_none()
            && let Some(found) = leading_digits(token, 1, 2)
        {
            day = Some(found);
        } else if month.is_none()
            && let Some(found) = parse_month(token)
        {
            month = Some(found);
        } else if year.is_none()
            && let Some(found) = leading_digits(token, 2, 4)
        {
            year = Some(found);
        }
    }
    let (hour, minute, second) = time?;
    let (day, month, mut year) = (day?, month?, year?);
    match year {
        70..=99 => year += 1900,
        0..=69 => year += 2000,
        _ => {}
    }
    if !(1..=31).contains(&day) || year < 1601 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    HttpDate::from_date_time(
        i64::from(year),
        month,
        day as u8,
        hour as u8,
        minute as u8,
        second as u8,
    )
}

/// `delimiter = %x09 / %x20-2F / %x3B-40 / %x5B-60 / %x7B-7E`.
const fn is_delimiter(b: u8) -> bool {
    matches!(b, 0x09 | 0x20..=0x2f | 0x3b..=0x40 | 0x5b..=0x60 | 0x7b..=0x7e)
}

/// `min` to `max` digits, then nothing or a non-digit and anything
/// (`day-of-month`, `year`).
fn leading_digits(token: &[u8], min: usize, max: usize) -> Option<u16> {
    let count = token.iter().take_while(|b| b.is_ascii_digit()).count();
    if count < min || count > max {
        return None;
    }
    Some(
        token[..count]
            .iter()
            .fold(0, |n, d| n * 10 + u16::from(d - b'0')),
    )
}

/// `time = hms-time [ non-digit *OCTET ]`, where `hms-time` is three
/// fields of one or two digits separated by colons.
fn parse_time(token: &[u8]) -> Option<(u16, u16, u16)> {
    let mut rest = token;
    let mut fields = [0; 3];
    for (i, field) in fields.iter_mut().enumerate() {
        let count = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        if !(1..=2).contains(&count) {
            return None;
        }
        *field = rest[..count]
            .iter()
            .fold(0, |n, d| n * 10 + u16::from(d - b'0'));
        rest = &rest[count..];
        if i < 2 {
            rest = rest.strip_prefix(b":")?;
        }
    }
    // A digit right after the third field would make it a third digit.
    if rest.first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    Some((fields[0], fields[1], fields[2]))
}

/// `month`: the first three letters name it, whatever follows.
fn parse_month(token: &[u8]) -> Option<u8> {
    const MONTHS: [&[u8; 3]; 12] = [
        b"jan", b"feb", b"mar", b"apr", b"may", b"jun", b"jul", b"aug", b"sep", b"oct", b"nov",
        b"dec",
    ];
    let prefix = token.get(..3)?;
    MONTHS
        .iter()
        .position(|m| prefix.eq_ignore_ascii_case(*m))
        .map(|i| i as u8 + 1)
}

#[cfg(test)]
mod tests {
    use super::parse_cookie_date;

    fn secs(text: &str) -> Option<i64> {
        parse_cookie_date(text.as_bytes()).map(|d| d.unix_secs())
    }

    #[test]
    fn reads_the_usual_formats() {
        let expected = Some(784_111_777);
        assert_eq!(secs("Sun, 06 Nov 1994 08:49:37 GMT"), expected);
        assert_eq!(secs("Sunday, 06-Nov-94 08:49:37 GMT"), expected);
        assert_eq!(secs("Sun Nov  6 08:49:37 1994"), expected);
        assert_eq!(secs("Sun, 06-Nov-1994 08:49:37 UTC"), expected);
        assert_eq!(secs("6 Nov 1994 8:49:37"), expected);
        assert_eq!(secs("1994 Nov 06 08:49:37"), expected);
    }

    #[test]
    fn two_digit_years() {
        assert_eq!(secs("01 Jan 70 00:00:00"), Some(0));
        assert_eq!(secs("01 Jan 69 00:00:00"), Some(3_124_224_000));
        assert_eq!(secs("31 Dec 99 23:59:59"), Some(946_684_799));
    }

    #[test]
    fn first_match_wins() {
        // `12` is the day, so `21` is the year (2021) and `2015` is unused.
        assert_eq!(
            secs("12 Oct 21 2015 07:28:00"),
            parse_cookie_date(b"12 Oct 2021 07:28:00").map(|d| d.unix_secs())
        );
        // The second time is ignored.
        assert_eq!(secs("01 Jan 1970 00:00:00 12:34:56"), Some(0));
    }

    #[test]
    fn suffixes_after_digits_and_month_names() {
        assert_eq!(secs("1st January 1970 00:00:00"), Some(0));
        assert_eq!(secs("01 Jan 1970z 00:00:00xyz"), Some(0));
        assert_eq!(secs("01 JANUARY 1970 00:00:00"), Some(0));
    }

    #[test]
    fn refuses_missing_or_out_of_range_parts() {
        assert_eq!(secs(""), None);
        assert_eq!(secs("01 Jan 1970"), None);
        assert_eq!(secs("Jan 1970 00:00:00"), None);
        assert_eq!(secs("32 Jan 1970 00:00:00"), None);
        assert_eq!(secs("00 Jan 1970 00:00:00"), None);
        assert_eq!(secs("01 Jan 1600 00:00:00"), None);
        assert_eq!(secs("01 Jan 1970 24:00:00"), None);
        assert_eq!(secs("01 Jan 1970 00:60:00"), None);
        assert_eq!(secs("01 Jan 1970 00:00:60"), None);
        assert_eq!(secs("31 Feb 2015 00:00:00"), None);
        assert_eq!(secs("29 Feb 2023 00:00:00"), None);
        assert!(secs("29 Feb 2024 00:00:00").is_some());
    }

    #[test]
    fn three_digit_fields_are_not_times_or_days() {
        // `001` is no day of the month (one or two digits) but a year.
        assert_eq!(secs("001 Jan 1970 00:00:00"), None);
        assert_eq!(secs("01 Jan 1970 000:00:00"), None);
        assert_eq!(secs("01 Jan 1970 00:00:000"), None);
        // Five-digit years are no years.
        assert_eq!(secs("01 Jan 19700 00:00:00"), None);
    }

    #[test]
    fn earliest_and_latest_years() {
        assert!(secs("01 Jan 1601 00:00:00").is_some());
        assert!(secs("31 Dec 9999 23:59:59").is_some());
    }
}
