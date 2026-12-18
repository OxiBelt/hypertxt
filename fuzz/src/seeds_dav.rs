//! Seeds of the CalDAV, CardDAV and WebDAV synchronization targets, from
//! the examples of RFC 4791, RFC 5545, RFC 6350, RFC 6352, RFC 6578 and
//! RFC 6638 (shortened).

use crate::input::{put_field, put_short_field};

/// A daily event at 09:00 in New York with an exception, an override
/// moved by an hour and a `THISANDFUTURE` override (RFC 5545 §3.6.5,
/// §3.8.5.3).
const NEW_YORK_EVENTS: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
PRODID:-//Example Corp.//CalDAV Client//EN\r\n\
BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n\
BEGIN:DAYLIGHT\r\nDTSTART:20070311T020000\r\n\
RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n\
TZOFFSETFROM:-0500\r\nTZOFFSETTO:-0400\r\nTZNAME:EDT\r\nEND:DAYLIGHT\r\n\
BEGIN:STANDARD\r\nDTSTART:20071104T020000\r\n\
RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n\
TZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nTZNAME:EST\r\nEND:STANDARD\r\n\
END:VTIMEZONE\r\n\
BEGIN:VEVENT\r\nUID:abcd2\r\nDTSTAMP:20060206T001121Z\r\n\
DTSTART;TZID=America/New_York:20060102T090000\r\nDURATION:PT1H\r\n\
RRULE:FREQ=DAILY;COUNT=10\r\nEXDATE;TZID=America/New_York:20060104T090000\r\n\
RDATE;VALUE=PERIOD:20060110T140000Z/PT2H\r\n\
SUMMARY:Event #2\r\nSTATUS:TENTATIVE\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:abcd2\r\nDTSTAMP:20060206T001121Z\r\n\
DTSTART;TZID=America/New_York:20060106T140000\r\n\
DURATION:PT1H\r\nRECURRENCE-ID;TZID=America/New_York:20060106T090000\r\n\
SUMMARY:Event #2 bis\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:abcd2\r\nDTSTAMP:20060206T001121Z\r\n\
DTSTART;TZID=America/New_York:20060108T100000\r\nDURATION:PT30M\r\n\
RECURRENCE-ID;RANGE=THISANDFUTURE;TZID=America/New_York:20060108T090000\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

/// Rules of RFC 5545 §3.8.5.3, a to-do, a journal and stored busy time.
const RULES: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//x//y//EN\r\n\
BEGIN:VEVENT\r\nUID:r1\r\nDTSTART:19970902T090000\r\n\
RRULE:FREQ=MONTHLY;BYDAY=-1MO,FR;BYSETPOS=-1,1\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:r2\r\nDTSTART;VALUE=DATE:19970101\r\n\
RRULE:FREQ=YEARLY;INTERVAL=2;BYWEEKNO=1,20;BYDAY=MO;UNTIL=20050101\r\n\
END:VEVENT\r\n\
BEGIN:VTODO\r\nUID:t1\r\nDUE:20060107T100000Z\r\n\
BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER;RELATED=END:-PT10M\r\nEND:VALARM\r\n\
END:VTODO\r\n\
BEGIN:VJOURNAL\r\nUID:j1\r\nDTSTART;VALUE=DATE:20060104\r\n\
SUMMARY:Notes\\, with \\;escapes\r\nEND:VJOURNAL\r\n\
BEGIN:VFREEBUSY\r\nUID:f1\r\nDTSTART:20060104T140000Z\r\n\
DTEND:20060105T220000Z\r\n\
FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20060104T150000Z/PT1H30M\r\n\
FREEBUSY:20060104T190000Z/20060104T200000Z,20060105T170000Z/PT1H\r\n\
END:VFREEBUSY\r\n\
END:VCALENDAR\r\n";

/// Seeds for `webdav_sync`: the bodies of RFC 6578 §3.8 to §3.11, and
/// log programs.
pub fn webdav_sync() -> Vec<Vec<u8>> {
    let documents: [&[u8]; 4] = [
        b"<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n<D:sync-collection xmlns:D=\"DAV:\">\
          <D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop>\
          </D:sync-collection>",
        b"<D:sync-collection xmlns:D=\"DAV:\"><D:sync-token>\
          http://example.com/ns/sync/1234</D:sync-token><D:sync-level>infinite\
          </D:sync-level><D:limit><D:nresults>100</D:nresults></D:limit>\
          <D:prop><D:getetag/><X:x xmlns:X=\"urn:x\"/></D:prop></D:sync-collection>",
        b"<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>/home/cyrusdaboo/\
          test.doc</D:href><D:propstat><D:prop><D:getetag>\"00001-abcd1\"</D:getetag>\
          </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>\
          <D:response><D:href>/home/cyrusdaboo/vcard.vcf</D:href>\
          <D:status>HTTP/1.1 404 Not Found</D:status></D:response>\
          <D:sync-token>http://example.com/ns/sync/1238</D:sync-token>\
          </D:multistatus>",
        b"<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>/home/cyrusdaboo/\
          </D:href><D:status>HTTP/1.1 507 Insufficient Storage</D:status>\
          <D:error><D:number-of-matches-within-limits/></D:error></D:response>\
          <D:sync-token>http://example.com/ns/sync/1233</D:sync-token>\
          </D:multistatus>",
    ];
    let mut seeds = Vec::new();
    for document in documents {
        for limits in [[0u8, 0], [0xff, 0xff]] {
            let mut seed = vec![0];
            seed.extend_from_slice(&limits);
            seed.extend_from_slice(document);
            seeds.push(seed);
        }
    }
    // Programs: an operation, a path shape (depth, trailing slash) and
    // its segments, then the operation's own bytes.
    for size in [0x80, 3] {
        let mut seed = vec![1, size];
        let ops: [&[u8]; 14] = [
            &[3, 1, 0, 0x03],          // token of /a
            &[3, 0, 0x01],             // token of /
            &[0, 2, 0, 1, 0x02],       // change /a/b
            &[0, 2, 0, 2, 0x03],       // change /a/ab
            &[0, 1, 2, 0x01],          // change /ab
            &[4, 1, 0, 0, 0x07, 0x03], // since the token of /a
            &[4, 0, 1, 0x06, 0x01],    // since the token of /
            &[1, 2, 0, 1, 0x00],       // remove /a/b
            &[2, 5, 0, 0x01],          // remove the collection /a/
            &[0, 2, 0, 2, 0x03],       // map /a/ab again
            &[4, 0, 1, 0x0b, 0x02],    // since the token of / (paged)
            &[4, 1, 0, 0, 0x03, 0x01], // since the token of /a: refused
            &[5, 1, 1, 0x02, 0x03],    // forged tokens
            &[3, 3, 0, 1, 2, 0x03],    // token of /a/b/ab
        ];
        for op in ops {
            seed.extend_from_slice(op);
        }
        seeds.push(seed);
    }
    seeds
}

/// Seeds for `icalendar`.
pub fn icalendar() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for (text, window) in [
        (NEW_YORK_EVENTS, [0, 0, 0x08]),
        (NEW_YORK_EVENTS, [0, 2, 0x40]),
        (RULES, [0, 30, 0xff]),
        (RULES, [0x01, 0x00, 0x20]),
    ] {
        for (limits, budget) in [(0u8, 0xffu8), (0xe7, 0x10)] {
            let mut seed = vec![limits, budget];
            seed.extend_from_slice(&window);
            seed.extend_from_slice(text.as_bytes());
            seeds.push(seed);
        }
    }
    seeds
}

/// Seeds for `caldav`: the requests of RFC 4791 §7 with calendar data.
pub fn caldav() -> Vec<Vec<u8>> {
    let documents: [&str; 6] = [
        "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n<C:calendar-query xmlns:D=\"DAV:\" \
         xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/><C:calendar-data>\
         <C:comp name=\"VCALENDAR\"><C:prop name=\"VERSION\"/><C:comp name=\"VEVENT\">\
         <C:prop name=\"SUMMARY\"/><C:prop name=\"DTSTART\" novalue=\"yes\"/></C:comp>\
         <C:comp name=\"VTIMEZONE\"/></C:comp><C:expand start=\"20060103T000000Z\" \
         end=\"20060110T000000Z\"/></C:calendar-data></D:prop><C:filter>\
         <C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\">\
         <C:time-range start=\"20060104T000000Z\" end=\"20060105T000000Z\"/>\
         </C:comp-filter></C:comp-filter></C:filter></C:calendar-query>",
        "<C:calendar-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
         <D:prop xmlns:D=\"DAV:\"><C:calendar-data><C:limit-recurrence-set \
         start=\"20060103T000000Z\" end=\"20060105T000000Z\"/></C:calendar-data></D:prop>\
         <C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VTODO\">\
         <C:prop-filter name=\"COMPLETED\"><C:is-not-defined/></C:prop-filter>\
         <C:prop-filter name=\"STATUS\"><C:text-match negate-condition=\"yes\">CANCELLED\
         </C:text-match></C:prop-filter><C:comp-filter name=\"VALARM\">\
         <C:time-range start=\"20060106T100000Z\" end=\"20060107T100000Z\"/>\
         </C:comp-filter></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>",
        "<C:calendar-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
         <C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\">\
         <C:prop-filter name=\"SUMMARY\"><C:text-match collation=\"i;ascii-casemap\"\
         >event</C:text-match><C:param-filter name=\"LANGUAGE\"><C:is-not-defined/>\
         </C:param-filter></C:prop-filter><C:time-range start=\"20060101T000000Z\"/>\
         </C:comp-filter></C:comp-filter></C:filter><C:timezone>BEGIN:VCALENDAR\n\
         BEGIN:VTIMEZONE\nTZID:X\nBEGIN:STANDARD\nDTSTART:19700101T000000\n\
         TZOFFSETFROM:+0100\nTZOFFSETTO:+0100\nEND:STANDARD\nEND:VTIMEZONE\n\
         END:VCALENDAR</C:timezone></C:calendar-query>",
        "<C:calendar-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
         <D:prop><D:getetag/><C:calendar-data/></D:prop><D:href>/bernard/work/abcd1.ics\
         </D:href><D:href>/bernard/work/mtg1.ics</D:href></C:calendar-multiget>",
        "<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
         <C:time-range start=\"20060104T140000Z\" end=\"20060111T220000Z\"/>\
         </C:free-busy-query>",
        "<C:mkcalendar xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
         <D:set><D:prop><D:displayname>Lisa's Events</D:displayname>\
         <C:calendar-description xml:lang=\"en\">Calendar restricted to events.\
         </C:calendar-description><C:supported-calendar-component-set>\
         <C:comp name=\"VEVENT\"/></C:supported-calendar-component-set></D:prop>\
         </D:set></C:mkcalendar>",
    ];
    let mut seeds = Vec::new();
    for (i, document) in documents.iter().enumerate() {
        let calendar = if i % 2 == 0 { NEW_YORK_EVENTS } else { RULES };
        let mut seed = vec![0, 0, 0x5f, 0x36, 0x3f];
        put_field(&mut seed, document.as_bytes());
        seed.extend_from_slice(calendar.as_bytes());
        seeds.push(seed);
    }
    seeds
}

/// RFC 6350 §8 and RFC 2426 §7 vCards, shortened.
const VCARDS: &str = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Simon Perreault\r\n\
N:Perreault;Simon;;;ing. jr,M.Sc.\r\nNICKNAME:me,simon\r\n\
EMAIL;TYPE=work:simon.perreault@viagenie.ca\r\n\
item1.TEL;VALUE=uri;TYPE=\"work,voice\";PREF=1:tel:+1-418-656-9254;ext=102\r\n\
item1.X-ABLABEL:Office\r\nX-P;Q=a^'b^nc:v\r\nUID:urn:uuid:1\r\nEND:VCARD\r\n\
BEGIN:vCard\r\nVERSION:3.0\r\nFN:Cyrus Daboo\r\nN:Daboo;Cyrus;;;\r\n\
EMAIL;TYPE=INTERNET;TYPE=WORK:cyrus@example.com\r\nNICKNAME:oliver\r\n\
NOTE:A\\, B\\nC\r\nUID:v104\r\nEND:vCard\r\n";

/// Seeds for `carddav`: the requests of RFC 6352 §8.6 and §8.7.
pub fn carddav() -> Vec<Vec<u8>> {
    let documents: [&str; 3] = [
        "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n<C:addressbook-query \
         xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\"><D:prop><D:getetag/>\
         <C:address-data><C:prop name=\"VERSION\"/><C:prop name=\"UID\"/>\
         <C:prop name=\"NICKNAME\"/><C:prop name=\"item1.TEL\" novalue=\"yes\"/>\
         <C:prop name=\"FN\"/></C:address-data></D:prop><C:filter test=\"anyof\">\
         <C:prop-filter name=\"FN\"><C:text-match collation=\"i;unicode-casemap\" \
         match-type=\"contains\">daboo</C:text-match></C:prop-filter>\
         <C:prop-filter name=\"NICKNAME\"><C:text-match match-type=\"equals\"\
         >me</C:text-match></C:prop-filter></C:filter>\
         <C:limit><C:nresults>2</C:nresults></C:limit></C:addressbook-query>",
        "<C:addressbook-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\">\
         <D:prop><C:address-data content-type=\"text/vcard\" version=\"4.0\"/></D:prop>\
         <C:filter test=\"allof\"><C:prop-filter name=\"EMAIL\" test=\"allof\">\
         <C:param-filter name=\"TYPE\"><C:text-match match-type=\"starts-with\"\
         >work</C:text-match></C:param-filter><C:text-match negate-condition=\"yes\" \
         match-type=\"ends-with\">.org</C:text-match></C:prop-filter>\
         <C:prop-filter name=\"X-ABC\"><C:is-not-defined/></C:prop-filter>\
         </C:filter></C:addressbook-query>",
        "<C:addressbook-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\">\
         <D:prop><D:getetag/><C:address-data><C:allprop/></C:address-data></D:prop>\
         <D:href>/home/bernard/addressbook/vcf102.vcf</D:href></C:addressbook-multiget>",
    ];
    let mut seeds = Vec::new();
    for document in documents {
        for limits in [0u8, 0xff] {
            let mut seed = vec![0, 0, limits];
            put_field(&mut seed, document.as_bytes());
            seed.extend_from_slice(VCARDS.as_bytes());
            seeds.push(seed);
        }
    }
    seeds
}

/// RFC 6638 Appendix B.1: the event Cyrus creates.
const B1: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
PRODID:-//Example Corp.//CalDAV Client//EN\r\n\
BEGIN:VEVENT\r\nUID:9263504FD3AD\r\nSEQUENCE:0\r\nDTSTAMP:20090602T185254Z\r\n\
DTSTART:20090602T160000Z\r\nDTEND:20090602T170000Z\r\nTRANSP:OPAQUE\r\n\
SUMMARY:Lunch\r\nORGANIZER;CN=\"Cyrus Daboo\":mailto:cyrus@example.com\r\n\
ATTENDEE;CN=\"Cyrus Daboo\";PARTSTAT=ACCEPTED:mailto:cyrus@example.com\r\n\
ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:wilfredo@example.com\r\n\
ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:bernard@example.net\r\n\
ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:mike@example.org\r\n\
END:VEVENT\r\nEND:VCALENDAR\r\n";

/// RFC 6638 Appendix B.7: the daily event in Montreal, with an override
/// that Bernard declines (`{0}` is his `PARTSTAT` in the override,
/// `{1}` extra lines of the master).
fn b7(partstat: &str, extra: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example Corp.//CalDAV Client//EN\r\n\
BEGIN:VTIMEZONE\r\nTZID:America/Montreal\r\n\
BEGIN:STANDARD\r\nDTSTART:20071104T020000\r\nRRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n\
TZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n\
BEGIN:DAYLIGHT\r\nDTSTART:20070311T020000\r\nRRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n\
TZOFFSETFROM:-0500\r\nTZOFFSETTO:-0400\r\nEND:DAYLIGHT\r\nEND:VTIMEZONE\r\n\
BEGIN:VEVENT\r\nUID:9263504FD3AD\r\nSEQUENCE:0\r\nDTSTAMP:20090602T185254Z\r\n\
DTSTART;TZID=America/Montreal:20090601T150000\r\n\
DTEND;TZID=America/Montreal:20090601T160000\r\nRRULE:FREQ=DAILY;INTERVAL=1;COUNT=5\r\n\
{extra}SUMMARY:Review Internet-Draft\r\n\
ORGANIZER;CN=\"Cyrus Daboo\":mailto:cyrus@example.com\r\n\
ATTENDEE;PARTSTAT=ACCEPTED:mailto:cyrus@example.com\r\n\
ATTENDEE;PARTSTAT=ACCEPTED;RSVP=TRUE:mailto:bernard@example.net\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:9263504FD3AD\r\nSEQUENCE:0\r\nDTSTAMP:20090603T183823Z\r\n\
RECURRENCE-ID;TZID=America/Montreal:20090602T150000\r\n\
DTSTART;TZID=America/Montreal:20090602T150000\r\n\
DTEND;TZID=America/Montreal:20090602T160000\r\nSUMMARY:Review Internet-Draft\r\n\
ORGANIZER;CN=\"Cyrus Daboo\":mailto:cyrus@example.com\r\n\
ATTENDEE;PARTSTAT=ACCEPTED:mailto:cyrus@example.com\r\n\
ATTENDEE;PARTSTAT={partstat};RSVP=TRUE:mailto:bernard@example.net\r\nEND:VEVENT\r\n\
END:VCALENDAR\r\n"
    )
}

/// RFC 6638 Appendix B.5: the busy time request that Cyrus posts.
const B5: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
PRODID:-//Example Corp.//CalDAV Client//EN\r\nMETHOD:REQUEST\r\n\
BEGIN:VFREEBUSY\r\nUID:4FD3AD926350\r\nDTSTAMP:20090602T190420Z\r\n\
DTSTART:20090602T000000Z\r\nDTEND:20090604T000000Z\r\n\
ORGANIZER;CN=\"Cyrus Daboo\":mailto:cyrus@example.com\r\n\
ATTENDEE:mailto:wilfredo@example.com\r\nATTENDEE:mailto:bernard@example.net\r\n\
ATTENDEE:mailto:Bernard@Example.net\r\nATTENDEE:mailto:mike@example.org\r\n\
END:VFREEBUSY\r\nEND:VCALENDAR\r\n";

/// Seeds for `caldav_scheduling`: flags (bit 0: a stored object; bit 1:
/// `Schedule-Reply: T`; bit 2: small limits), owner bits, budget,
/// delivery bits, two field values, the stored object and the new one.
pub fn caldav_scheduling() -> Vec<Vec<u8>> {
    let changed = B1.replace("SUMMARY:Lunch", "SUMMARY:Dinner");
    let cancelled = b7(
        "ACCEPTED",
        "EXDATE;TZID=America/Montreal:20090603T150000\r\n",
    );
    let cases: Vec<(u8, u8, String, String)> = vec![
        (0x02, 0x01, String::new(), String::from(B1)),
        (0x03, 0x01, String::from(B1), changed),
        (
            0x03,
            0x04,
            String::from(B1),
            B1.replace("NEEDS-ACTION;RSVP", "ACCEPTED;RSVP"),
        ),
        (0x03, 0x01, b7("ACCEPTED", ""), cancelled),
        (0x07, 0x04, b7("ACCEPTED", ""), b7("DECLINED", "")),
        (0x01, 0x02, String::from(B1), String::from(B5)),
    ];
    let fields: [(&[u8], &[u8]); 3] = [
        (b"\"12ab34-cd56ef\"", b"\"12ab34-cd56ef\", \"x\""),
        (b"T", b" ,\"a\",,\"b\" "),
        (b"\"\x80\"", b"f"),
    ];
    let mut seeds = Vec::new();
    for (i, (flags, owner, old, new)) in cases.iter().enumerate() {
        let (tag, tags) = fields[i % fields.len()];
        let mut seed = vec![*flags, *owner, 0x0f, 0x14];
        put_short_field(&mut seed, tag);
        put_short_field(&mut seed, tags);
        put_field(&mut seed, old.as_bytes());
        seed.extend_from_slice(new.as_bytes());
        seeds.push(seed);
    }
    seeds
}
