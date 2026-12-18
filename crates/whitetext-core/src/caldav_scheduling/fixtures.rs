//! The calendar data of RFC 6638 Appendix B, for the tests.

use alloc::string::String;

/// B.1: the event that Cyrus creates (the request body).
pub(super) const B1_CREATE: &str = "BEGIN:VCALENDAR\r\n\
VERSION:2.0\r\n\
PRODID:-//Example Corp.//CalDAV Client//EN\r\n\
BEGIN:VEVENT\r\n\
UID:9263504FD3AD\r\n\
SEQUENCE:0\r\n\
DTSTAMP:20090602T185254Z\r\n\
DTSTART:20090602T160000Z\r\n\
DTEND:20090602T170000Z\r\n\
TRANSP:OPAQUE\r\n\
SUMMARY:Lunch\r\n\
ORGANIZER;CN=\"Cyrus Daboo\":mailto:cyrus@example.com\r\n\
ATTENDEE;CN=\"Cyrus Daboo\";CUTYPE=INDIVIDUAL;PARTSTAT=ACCEPTED:\r\n \
mailto:cyrus@example.com\r\n\
ATTENDEE;CN=\"Wilfredo Sanchez Vega\";CUTYPE=INDIVIDUAL;PARTSTAT\r\n \
=NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:wilfredo@\r\n \
example.com\r\n\
ATTENDEE;CN=\"Bernard Desruisseaux\";CUTYPE=INDIVIDUAL;PARTSTAT=\r\n \
NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:bernard@ex\r\n \
ample.net\r\n\
ATTENDEE;CN=\"Mike Douglass\";CUTYPE=INDIVIDUAL;PARTSTAT=NEEDS-A\r\n \
CTION;RSVP=TRUE:mailto:mike@example.org\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

/// The time zone of B.7 and B.8.
pub(super) const MONTREAL: &str = "BEGIN:VTIMEZONE\r\n\
TZID:America/Montreal\r\n\
BEGIN:STANDARD\r\n\
DTSTART:20071104T020000\r\n\
RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n\
TZNAME:EST\r\n\
TZOFFSETFROM:-0400\r\n\
TZOFFSETTO:-0500\r\n\
END:STANDARD\r\n\
BEGIN:DAYLIGHT\r\n\
DTSTART:20070311T020000\r\n\
RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n\
TZNAME:EDT\r\n\
TZOFFSETFROM:-0500\r\n\
TZOFFSETTO:-0400\r\n\
END:DAYLIGHT\r\n\
END:VTIMEZONE\r\n";

/// The master of the daily event of B.7 and B.8, with `extra` lines.
pub(super) fn b7_master(extra: &str) -> String {
    alloc::format!(
        "BEGIN:VEVENT\r\n\
UID:9263504FD3AD\r\n\
SEQUENCE:0\r\n\
DTSTAMP:20090602T185254Z\r\n\
DTSTART;TZID=America/Montreal:20090601T150000\r\n\
DTEND;TZID=America/Montreal:20090601T160000\r\n\
RRULE:FREQ=DAILY;INTERVAL=1;COUNT=5\r\n\
{extra}\
TRANSP:OPAQUE\r\n\
SUMMARY:Review Internet-Draft\r\n\
ORGANIZER;CN=\"Cyrus Daboo\":mailto:cyrus@example.com\r\n\
ATTENDEE;CN=\"Cyrus Daboo\";CUTYPE=INDIVIDUAL;PARTSTAT=ACCEPTED:\r\n \
mailto:cyrus@example.com\r\n\
ATTENDEE;CN=\"Bernard Desruisseaux\";CUTYPE=INDIVIDUAL;PARTSTAT=\r\n \
ACCEPTED;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:bernard@exampl\r\n \
e.net\r\n\
END:VEVENT\r\n"
    )
}

/// The override of the second instance in B.7, with Bernard's `PARTSTAT`.
pub(super) fn b7_override(partstat: &str) -> String {
    alloc::format!(
        "BEGIN:VEVENT\r\n\
UID:9263504FD3AD\r\n\
SEQUENCE:0\r\n\
DTSTAMP:20090603T183823Z\r\n\
RECURRENCE-ID;TZID=America/Montreal:20090602T150000\r\n\
DTSTART;TZID=America/Montreal:20090602T150000\r\n\
DTEND;TZID=America/Montreal:20090602T160000\r\n\
TRANSP:TRANSPARENT\r\n\
SUMMARY:Review Internet-Draft\r\n\
ORGANIZER;CN=\"Cyrus Daboo\":mailto:cyrus@example.com\r\n\
ATTENDEE;CN=\"Cyrus Daboo\";CUTYPE=INDIVIDUAL;PARTSTAT=ACCEPTED:\r\n \
mailto:cyrus@example.com\r\n\
ATTENDEE;CN=\"Bernard Desruisseaux\";CUTYPE=INDIVIDUAL;PARTSTAT=\r\n \
{partstat};ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:bernard@example.net\r\n\
END:VEVENT\r\n"
    )
}

/// A `VCALENDAR` around `components`.
pub(super) fn calendar(components: &str) -> String {
    alloc::format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example Corp.//CalDAV Client//EN\r\n\
         {components}END:VCALENDAR\r\n"
    )
}

/// B.5: the busy time request that Cyrus posts.
pub(super) const B5_REQUEST: &str = "BEGIN:VCALENDAR\r\n\
VERSION:2.0\r\n\
PRODID:-//Example Corp.//CalDAV Client//EN\r\n\
METHOD:REQUEST\r\n\
BEGIN:VFREEBUSY\r\n\
UID:4FD3AD926350\r\n\
DTSTAMP:20090602T190420Z\r\n\
DTSTART:20090602T000000Z\r\n\
DTEND:20090604T000000Z\r\n\
ORGANIZER;CN=\"Cyrus Daboo\":mailto:cyrus@example.com\r\n\
ATTENDEE;CN=\"Wilfredo Sanchez Vega\":mailto:wilfredo@example.com\r\n\
ATTENDEE;CN=\"Bernard Desruisseaux\":mailto:bernard@example.net\r\n\
ATTENDEE;CN=\"Mike Douglass\":mailto:mike@example.org\r\n\
END:VFREEBUSY\r\n\
END:VCALENDAR\r\n";

/// A calendar object with one event from `start` to `end` (UTC), and
/// `extra` lines.
pub(super) fn busy_event(uid: &str, start: &str, end: &str, extra: &str) -> String {
    calendar(&alloc::format!(
        "BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20090601T000000Z\r\n\
         DTSTART:{start}\r\nDTEND:{end}\r\n{extra}END:VEVENT\r\n"
    ))
}

/// B.5: the `CALDAV:schedule-response` of the example, its calendar data
/// shortened.
pub(super) const B5_RESPONSE: &str = "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n\
<C:schedule-response xmlns:D=\"DAV:\"\n\
       xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\n\
<C:response>\n\
<C:recipient>\n\
<D:href>mailto:wilfredo@example.com</D:href>\n\
</C:recipient>\n\
<C:request-status>2.0;Success</C:request-status>\n\
<C:calendar-data>BEGIN:VCALENDAR\n\
VERSION:2.0\n\
PRODID:-//Example Corp.//CalDAV Server//EN\n\
METHOD:REPLY\n\
BEGIN:VFREEBUSY\n\
UID:4FD3AD926350\n\
DTSTAMP:20090602T200733Z\n\
DTSTART:20090602T000000Z\n\
DTEND:20090604T000000Z\n\
ORGANIZER;CN=\"Cyrus Daboo\":mailto:cyrus@example.com\n\
ATTENDEE;CN=\"Wilfredo Sanchez Vega\":mailto:wilfredo@example.com\n\
FREEBUSY;FBTYPE=BUSY:20090602T110000Z/20090602T120000Z\n\
FREEBUSY;FBTYPE=BUSY:20090603T170000Z/20090603T180000Z\n\
END:VFREEBUSY\n\
END:VCALENDAR\n\
</C:calendar-data>\n\
</C:response>\n\
<C:response>\n\
<C:recipient>\n\
<D:href>mailto:mike@example.org</D:href>\n\
</C:recipient>\n\
<C:request-status>3.7;Invalid calendar user</C:request-status>\n\
</C:response>\n\
</C:schedule-response>\n";
