//! Test fixtures shared by the recurrence, time zone and instance tests.

use alloc::string::String;

use super::{Component, DateTime, Limits, LocalDateTime, TimeZone};

/// America/New_York since 1967, the example of RFC 5545 §3.6.5: `RRULE`
/// observances with `UNTIL`, and one with an `RDATE`.
pub(crate) const NEW_YORK: &str = "BEGIN:VTIMEZONE\r\n\
TZID:America/New_York\r\n\
BEGIN:DAYLIGHT\r\n\
DTSTART:19670430T020000\r\n\
RRULE:FREQ=YEARLY;BYMONTH=4;BYDAY=-1SU;UNTIL=19730429T070000Z\r\n\
TZOFFSETFROM:-0500\r\n\
TZOFFSETTO:-0400\r\n\
TZNAME:EDT\r\n\
END:DAYLIGHT\r\n\
BEGIN:STANDARD\r\n\
DTSTART:19671029T020000\r\n\
RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU;UNTIL=20061029T060000Z\r\n\
TZOFFSETFROM:-0400\r\n\
TZOFFSETTO:-0500\r\n\
TZNAME:EST\r\n\
END:STANDARD\r\n\
BEGIN:DAYLIGHT\r\n\
DTSTART:19740106T020000\r\n\
RDATE:19750223T020000\r\n\
TZOFFSETFROM:-0500\r\n\
TZOFFSETTO:-0400\r\n\
TZNAME:EDT\r\n\
END:DAYLIGHT\r\n\
BEGIN:DAYLIGHT\r\n\
DTSTART:19760425T020000\r\n\
RRULE:FREQ=YEARLY;BYMONTH=4;BYDAY=-1SU;UNTIL=19860427T070000Z\r\n\
TZOFFSETFROM:-0500\r\n\
TZOFFSETTO:-0400\r\n\
TZNAME:EDT\r\n\
END:DAYLIGHT\r\n\
BEGIN:DAYLIGHT\r\n\
DTSTART:19870405T020000\r\n\
RRULE:FREQ=YEARLY;BYMONTH=4;BYDAY=1SU;UNTIL=20060402T070000Z\r\n\
TZOFFSETFROM:-0500\r\n\
TZOFFSETTO:-0400\r\n\
TZNAME:EDT\r\n\
END:DAYLIGHT\r\n\
BEGIN:DAYLIGHT\r\n\
DTSTART:20070311T020000\r\n\
RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n\
TZOFFSETFROM:-0500\r\n\
TZOFFSETTO:-0400\r\n\
TZNAME:EDT\r\n\
END:DAYLIGHT\r\n\
BEGIN:STANDARD\r\n\
DTSTART:20071104T020000\r\n\
RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n\
TZOFFSETFROM:-0400\r\n\
TZOFFSETTO:-0500\r\n\
TZNAME:EST\r\n\
END:STANDARD\r\n\
END:VTIMEZONE\r\n";

/// A zone whose observances have `RDATE` onsets only (from the examples
/// of RFC 5545 §3.6.5).
pub(crate) const RDATES: &str = "BEGIN:VTIMEZONE\r\n\
TZID:Fictitious\r\n\
BEGIN:STANDARD\r\n\
DTSTART:19671029T020000\r\n\
RDATE:19681027T020000,19691026T020000\r\n\
TZOFFSETFROM:-0400\r\n\
TZOFFSETTO:-0500\r\n\
TZNAME:EST\r\n\
END:STANDARD\r\n\
BEGIN:DAYLIGHT\r\n\
DTSTART:19680428T020000\r\n\
RDATE:19690427T020000\r\n\
TZOFFSETFROM:-0500\r\n\
TZOFFSETTO:-0400\r\n\
TZNAME:EDT\r\n\
END:DAYLIGHT\r\n\
END:VTIMEZONE\r\n";

/// Parses one component.
pub(crate) fn component(text: &str) -> Component {
    Component::parse(text.as_bytes(), &Limits::DEFAULT).unwrap()
}

/// Reads a `VTIMEZONE`.
pub(crate) fn zone(text: &str) -> TimeZone {
    TimeZone::from_component(&component(text)).unwrap()
}

/// America/New_York.
pub(crate) fn new_york() -> TimeZone {
    zone(NEW_YORK)
}

/// A wall clock reading written `YYYYMMDDTHHMMSS`.
pub(crate) fn local(text: &str) -> LocalDateTime {
    DateTime::parse(text, None).unwrap().local
}

/// The instant written `YYYYMMDDTHHMMSS` (in UTC, without the `Z`).
pub(crate) fn utc(text: &str) -> i64 {
    local(text).seconds()
}

/// A zone of `n` observances from year 1 whose rule never matches (there
/// is no 30th of February), the shape of a hostile `VTIMEZONE`.
pub(crate) fn never_matching(n: usize) -> String {
    let mut text = String::from("BEGIN:VTIMEZONE\r\nTZID:H\r\n");
    for _ in 0..n {
        text.push_str(
            "BEGIN:STANDARD\r\nDTSTART:00010101T000000\r\n\
             RRULE:FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30\r\n\
             TZOFFSETFROM:-1200\r\nTZOFFSETTO:-1100\r\nEND:STANDARD\r\n",
        );
    }
    text.push_str("END:VTIMEZONE\r\n");
    text
}
