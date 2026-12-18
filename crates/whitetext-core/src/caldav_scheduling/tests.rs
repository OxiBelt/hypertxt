use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use super::condition::*;
use super::fixtures::*;
use super::property::*;
use super::*;
use crate::StatusCode;
use crate::caldav::{EvalBudget, FreeBusy, name};
use crate::icalendar::{self, Component, LocalDateTime, Property, Timezones};
use crate::webdav::xml::{self, Element, Limits as XmlLimits};
use crate::webdav::{ComplianceClass, parse_dav};

mod bounds;
mod convergence;
mod flows;
mod random_flows;
mod random_ops;
mod revisions;
mod stored;
mod zones;

pub(super) fn parse(text: &str) -> Component {
    Component::parse(text.as_bytes(), &icalendar::Limits::DEFAULT).unwrap()
}

pub(super) fn utc(text: &str) -> LocalDateTime {
    crate::caldav::xml::parse_utc(text).unwrap()
}

fn element(text: &str) -> Element {
    xml::parse(text.as_bytes(), &XmlLimits::DEFAULT).unwrap()
}

#[test]
fn names() {
    assert_eq!(
        SCHEDULE_INBOX.to_string(),
        "{urn:ietf:params:xml:ns:caldav}schedule-inbox"
    );
    let resource_type = element(
        "<D:resourcetype xmlns:D='DAV:'><D:collection/>\
         <C:schedule-outbox xmlns:C='urn:ietf:params:xml:ns:caldav'/></D:resourcetype>",
    );
    assert!(resource_type.child(&SCHEDULE_OUTBOX).is_some());
    assert_eq!(
        parse_dav(b"1, 3, access-control, calendar-access, calendar-auto-schedule").unwrap()[4],
        ComplianceClass::Token(DAV_COMPLIANCE_CLASS.into())
    );
    for privilege in [
        SCHEDULE_DELIVER,
        SCHEDULE_DELIVER_INVITE,
        SCHEDULE_DELIVER_REPLY,
        SCHEDULE_QUERY_FREEBUSY,
        SCHEDULE_SEND,
        SCHEDULE_SEND_INVITE,
        SCHEDULE_SEND_REPLY,
        SCHEDULE_SEND_FREEBUSY,
    ] {
        assert!(privilege.local.starts_with("schedule-"));
    }
    let error = crate::webdav::Condition::to_error(&[unique_scheduling_object_resource(
        "/home/bernard/calendars/personal/abc123.ics",
    )]);
    let read = crate::webdav::Condition::from_error(&error);
    assert_eq!(read[0].name, UNIQUE_SCHEDULING_OBJECT_RESOURCE);
    assert_eq!(
        read[0].hrefs,
        ["/home/bernard/calendars/personal/abc123.ics"]
    );
    assert_eq!(
        SchedulingError::Precondition(VALID_SCHEDULING_MESSAGE).status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        SchedulingError::Precondition(VALID_ORGANIZER).status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        SchedulingError::Exhausted.status(),
        StatusCode::INSUFFICIENT_STORAGE
    );
}

#[test]
fn properties() {
    // RFC 6638 §2.4.1, §2.4.2, §9.1, §9.2 and §9.3 examples.
    let set = element(
        "<C:calendar-user-address-set xmlns:D='DAV:' \
         xmlns:C='urn:ietf:params:xml:ns:caldav'>\
         <D:href>mailto:bernard@example.com</D:href>\
         <D:href> mailto:bernard.desruisseaux@example.com </D:href>\
         </C:calendar-user-address-set>",
    );
    let addresses = calendar_user_address_set(&set).unwrap();
    assert_eq!(
        addresses,
        [
            "mailto:bernard@example.com",
            "mailto:bernard.desruisseaux@example.com"
        ]
    );
    assert_eq!(
        calendar_user_address_set_element(&addresses),
        element(
            "<C:calendar-user-address-set xmlns:D='DAV:' \
             xmlns:C='urn:ietf:params:xml:ns:caldav'>\
             <D:href>mailto:bernard@example.com</D:href>\
             <D:href>mailto:bernard.desruisseaux@example.com</D:href>\
             </C:calendar-user-address-set>"
        )
    );
    assert!(calendar_user_address_set(&element("<D:href xmlns:D='DAV:'/>")).is_err());

    let kind = element(
        "<C:calendar-user-type xmlns:C='urn:ietf:params:xml:ns:caldav'\
         >INDIVIDUAL</C:calendar-user-type>",
    );
    assert_eq!(
        CalendarUserType::from_element(&kind),
        Ok(CalendarUserType::Individual)
    );
    for (text, value) in [
        ("room", Some(CalendarUserType::Room)),
        (" Group\n", Some(CalendarUserType::Group)),
        ("RESOURCE", Some(CalendarUserType::Resource)),
        ("UNKNOWN", Some(CalendarUserType::Unknown)),
        (
            "x-bot",
            Some(CalendarUserType::Other(String::from("X-BOT"))),
        ),
        ("", None),
        ("a b", None),
    ] {
        assert_eq!(CalendarUserType::parse(text), value, "{text:?}");
    }
    let room = CalendarUserType::Room.to_element();
    assert_eq!(
        CalendarUserType::from_element(&room),
        Ok(CalendarUserType::Room)
    );

    let transp = element(
        "<C:schedule-calendar-transp xmlns:C='urn:ietf:params:xml:ns:caldav'>\
         <C:opaque/></C:schedule-calendar-transp>",
    );
    assert_eq!(
        ScheduleCalendarTransp::from_element(&transp),
        Ok(ScheduleCalendarTransp::Opaque)
    );
    let transparent = ScheduleCalendarTransp::Transparent.to_element();
    assert_eq!(
        ScheduleCalendarTransp::from_element(&transparent),
        Ok(ScheduleCalendarTransp::Transparent)
    );
    let both = transparent.clone().with_child(Element::new(name("opaque")));
    assert!(ScheduleCalendarTransp::from_element(&both).is_err());
    let neither = Element::new(SCHEDULE_CALENDAR_TRANSP);
    assert!(ScheduleCalendarTransp::from_element(&neither).is_err());
    assert_eq!(
        ScheduleCalendarTransp::default(),
        ScheduleCalendarTransp::Opaque
    );

    let default = element(
        "<C:schedule-default-calendar-URL xmlns:D='DAV:' \
         xmlns:C='urn:ietf:params:xml:ns:caldav'>\
         <D:href>/home/cyrus/calendars/work/</D:href>\
         </C:schedule-default-calendar-URL>",
    );
    assert_eq!(
        schedule_default_calendar_url(&default),
        Ok(Some(String::from("/home/cyrus/calendars/work/")))
    );
    assert_eq!(
        schedule_default_calendar_url_element(Some("/home/cyrus/calendars/work/")),
        default
    );
    let none = schedule_default_calendar_url_element(None);
    assert_eq!(schedule_default_calendar_url(&none), Ok(None));

    let tag = element(
        "<C:schedule-tag xmlns:C='urn:ietf:params:xml:ns:caldav'\
         >\"12345-67890\"</C:schedule-tag>",
    );
    let read = schedule_tag(&tag).unwrap();
    assert_eq!(read.as_str(), "12345-67890");
    assert_eq!(schedule_tag_element(&read), tag);
    assert!(schedule_tag(&Element::new(SCHEDULE_TAG).with_text("12345")).is_err());

    let inbox = href_property_element(SCHEDULE_INBOX_URL, "/home/cyrus/calendars/inbox/");
    assert_eq!(
        href_property(&inbox).unwrap(),
        "/home/cyrus/calendars/inbox/"
    );
    assert!(href_property(&Element::new(SCHEDULE_OUTBOX_URL)).is_err());
}

#[test]
fn header_fields() {
    // RFC 6638 §8.1 to §8.3.
    assert_eq!(parse_schedule_reply(b"F"), Ok(false));
    assert_eq!(parse_schedule_reply(b" t "), Ok(true));
    assert!(parse_schedule_reply(b"yes").is_err());
    assert_eq!(schedule_reply_value(false), "F");

    let tag = ScheduleTag::parse(b"\"12ab34-cd56ef\"").unwrap();
    assert_eq!(tag.to_string(), "\"12ab34-cd56ef\"");
    assert_eq!(
        ScheduleTag::parse(tag.to_string().as_bytes()),
        Ok(tag.clone())
    );
    for bad in [&b"12ab34"[..], b"W/\"x\"", b"\"a\"b\"", b"\"", b"\"\x01\""] {
        assert!(ScheduleTag::parse(bad).is_err(), "{bad:?}");
    }
    assert!(ScheduleTag::new("a\"b").is_err());

    let list = parse_if_schedule_tag_match(b"\"a\" , \"b,c\",,").unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[1].as_str(), "b,c");
    assert_eq!(if_schedule_tag_match_value(&list), "\"a\", \"b,c\"");
    for bad in [&b""[..], b",", b"\"a\" \"b\"", b"a", b"\"a"] {
        assert!(parse_if_schedule_tag_match(bad).is_err(), "{bad:?}");
    }

    let current = ScheduleTag::new("e78f23ed").unwrap();
    assert_eq!(
        check_if_schedule_tag_match(None, Some(&current)),
        Ok(TagMatch::Absent)
    );
    assert_eq!(
        check_if_schedule_tag_match(Some(b"\"e78f23ed\""), Some(&current)),
        Ok(TagMatch::Matched)
    );
    assert_eq!(
        check_if_schedule_tag_match(Some(b"\"other\""), Some(&current)),
        Err(StatusCode::PRECONDITION_FAILED)
    );
    assert_eq!(
        check_if_schedule_tag_match(Some(b"\"e78f23ed\""), None),
        Err(StatusCode::PRECONDITION_FAILED)
    );
    assert_eq!(
        check_if_schedule_tag_match(Some(b"e78f23ed"), Some(&current)),
        Err(StatusCode::BAD_REQUEST)
    );
    assert_eq!(
        crate::HeaderName::from_bytes(b"If-Schedule-Tag-Match").unwrap(),
        crate::HeaderName::IF_SCHEDULE_TAG_MATCH
    );
}

#[test]
fn parameters() {
    // RFC 6638 §7 examples.
    let calendar = parse(&calendar(
        "BEGIN:VEVENT\r\nUID:1\r\n\
         ORGANIZER;SCHEDULE-AGENT=SERVER;SCHEDULE-FORCE-SEND=REPLY:mailto:cyrus@example.com\r\n\
         ATTENDEE;SCHEDULE-AGENT=NONE;SCHEDULE-STATUS=\"2.0,2.4\":mailto:cyrus@example.com\r\n\
         ATTENDEE;SCHEDULE-STATUS=2.0;SCHEDULE-FORCE-SEND=x-later:mailto:bernard@example.com\r\n\
         ATTENDEE;SCHEDULE-AGENT=x-other:mailto:mike@example.org\r\n\
         END:VEVENT\r\n",
    ));
    let event = &calendar.components[0];
    let organizer = event.property("ORGANIZER").unwrap();
    let attendees: Vec<&Property> = event.properties_named("ATTENDEE").collect();
    assert_eq!(ScheduleAgent::of(organizer), ScheduleAgent::Server);
    assert_eq!(ScheduleAgent::of(attendees[0]), ScheduleAgent::None);
    assert!(ScheduleAgent::of(attendees[1]).is_server());
    let other = ScheduleAgent::of(attendees[2]);
    assert_eq!(other, ScheduleAgent::Other(String::from("X-OTHER")));
    assert!(!other.is_server());
    assert_eq!(
        ScheduleForceSend::of(organizer),
        Some(ScheduleForceSend::Reply)
    );
    assert_eq!(
        ScheduleForceSend::of(attendees[1]).unwrap().as_str(),
        "X-LATER"
    );
    assert_eq!(
        ItipStatus::of(attendees[0]),
        Some(vec![ItipStatus::SUCCESS, ItipStatus::new(2, 4)])
    );
    assert_eq!(ItipStatus::of(attendees[2]), None);

    let mut written = attendees[1].clone();
    set_schedule_status(&mut written, &[ItipStatus::SUCCESS, ItipStatus::new(2, 4)]);
    let text = Component::new("VEVENT")
        .with_property(written.clone())
        .to_text()
        .unwrap();
    assert!(text.contains("SCHEDULE-STATUS=\"2.0,2.4\""), "{text}");
    strip_schedule_parameters(&mut written);
    assert!(written.parameters.is_empty());

    for (text, code) in [
        ("1.2", Some(ItipStatus::DELIVERED)),
        (" 3.7 ", Some(ItipStatus::INVALID_USER)),
        (
            "3.1.1",
            Some(ItipStatus {
                class: 3,
                code: 1,
                detail: Some(1),
            }),
        ),
        ("2.10", Some(ItipStatus::new(2, 10))),
        ("2", None),
        ("22.0", None),
        ("2.100", None),
        ("2.0.0.0", None),
        ("2.x", None),
    ] {
        assert_eq!(ItipStatus::parse(text), code, "{text}");
    }
    assert_eq!(ItipStatus::SUCCESS.request_status(), "2.0;Success");
    assert_eq!(
        ItipStatus::PARAMETER_IGNORED.request_status(),
        "2.3;Success\\; invalid property parameter ignored"
    );
    assert_eq!(ItipStatus::new(4, 9).description(), "Scheduling error");
    assert_eq!(
        ItipStatus::of_request_status("3.7;Invalid calendar user;x"),
        Some(ItipStatus::INVALID_USER)
    );
    assert_eq!(ItipMethod::parse("reply"), Some(ItipMethod::Reply));
    assert_eq!(ItipMethod::parse("FOO"), None);
    assert_eq!(ItipMethod::DeclineCounter.to_string(), "DECLINECOUNTER");
    assert!(Delivery::Pending.is_sent() && !Delivery::Unknown.is_sent());
    assert_eq!(Delivery::Unknown.status(), ItipStatus::INVALID_USER);
}

#[test]
fn addresses() {
    assert!(same_address(
        "MAILTO:Cyrus@Example.COM ",
        "mailto:cyrus@example.com"
    ));
    assert!(same_address(
        "HTTP://cal.example.com/principals/cyrus/",
        "http://cal.example.com/principals/cyrus/"
    ));
    assert!(!same_address(
        "http://cal.example.com/principals/Cyrus/",
        "http://cal.example.com/principals/cyrus/"
    ));
    assert_eq!(address_key("cyrus"), "cyrus");
    let owner = Addresses::new(["mailto:cyrus@example.com", "urn:uuid:1"]);
    assert!(owner.contains("mailto:CYRUS@example.com"));
    assert!(!owner.contains("mailto:wilfredo@example.com"));
    assert_eq!(owner.as_slice().len(), 2);
    assert!(Addresses::default().is_empty());
}

#[test]
fn classifies_objects() {
    let cyrus = Addresses::new(["mailto:cyrus@example.com"]);
    let wilfredo = Addresses::new(["mailto:wilfredo@example.com"]);
    let other = Addresses::new(["mailto:someone@example.com"]);
    let b1 = parse(B1_CREATE);
    let limits = Limits::DEFAULT;
    let found = classify(&b1, &cyrus, &limits, &mut EvalBudget::default())
        .unwrap()
        .unwrap();
    assert_eq!(found.role, Role::Organizer);
    assert_eq!(found.uid, "9263504FD3AD");
    assert_eq!(found.organizer, "mailto:cyrus@example.com");
    assert_eq!(found.organizer_agent, ScheduleAgent::Server);
    let found = classify(&b1, &wilfredo, &limits, &mut EvalBudget::default())
        .unwrap()
        .unwrap();
    assert_eq!(
        found.role,
        Role::Attendee(String::from("mailto:wilfredo@example.com"))
    );
    assert_eq!(
        classify(&b1, &other, &limits, &mut EvalBudget::default()),
        Ok(None)
    );
    let plain = parse(&busy_event("x", "20090602T110000Z", "20090602T120000Z", ""));
    assert_eq!(
        classify(&plain, &cyrus, &limits, &mut EvalBudget::default()),
        Ok(None)
    );

    // §3.2.4.2.
    let master = b7_master("");
    let moved = b7_override("DECLINED").replace(
        "cyrus@example.com\r\nATTENDEE",
        "boss@example.com\r\nATTENDEE",
    );
    let moved = moved.replacen("mailto:cyrus@example.com", "mailto:boss@example.com", 1);
    let two = parse(&calendar(&alloc::format!("{MONTREAL}{master}{moved}")));
    assert_eq!(
        classify(&two, &cyrus, &limits, &mut EvalBudget::default()),
        Err(SchedulingError::Precondition(
            SAME_ORGANIZER_IN_ALL_COMPONENTS
        ))
    );
    let agent = b7_override("DECLINED").replace("ORGANIZER;", "ORGANIZER;SCHEDULE-AGENT=CLIENT;");
    let two = parse(&calendar(&alloc::format!("{MONTREAL}{master}{agent}")));
    assert_eq!(
        classify(&two, &cyrus, &limits, &mut EvalBudget::default()),
        Err(SchedulingError::Precondition(
            SAME_ORGANIZER_IN_ALL_COMPONENTS
        ))
    );
    let missing = b7_override("DECLINED").replace("ORGANIZER;", "X-ORGANIZER;");
    let two = parse(&calendar(&alloc::format!("{MONTREAL}{master}{missing}")));
    assert!(classify(&two, &cyrus, &limits, &mut EvalBudget::default()).is_err());
    let same = parse(&calendar(&alloc::format!("{master}{master}")));
    assert_eq!(
        classify(&same, &cyrus, &limits, &mut EvalBudget::default()),
        Err(SchedulingError::Precondition(
            crate::caldav::condition::VALID_CALENDAR_OBJECT_RESOURCE
        ))
    );
    let small = Limits::DEFAULT.with_max_attendees(3);
    assert_eq!(
        classify(&b1, &cyrus, &small, &mut EvalBudget::default()),
        Err(SchedulingError::Precondition(
            crate::caldav::condition::MAX_ATTENDEES_PER_INSTANCE
        ))
    );
    let both = parse(&calendar(&alloc::format!(
        "{master}{}",
        b7_override("DECLINED")
    )));
    assert_eq!(
        classify(
            &both,
            &cyrus,
            &Limits::DEFAULT.with_max_components(1),
            &mut EvalBudget::default()
        ),
        Err(SchedulingError::Precondition(
            crate::caldav::condition::MAX_INSTANCES
        ))
    );
}

fn b5_busy(request: &FreeBusyRequest, owner: &str) -> FreeBusy {
    let events: Vec<(&str, &str, &str)> = match owner {
        "wilfredo" => vec![
            ("w1", "20090602T110000Z", "20090602T120000Z"),
            ("w2", "20090603T170000Z", "20090603T180000Z"),
        ],
        _ => vec![
            ("b1", "20090602T150000Z", "20090602T160000Z"),
            ("b2", "20090603T090000Z", "20090603T100000Z"),
            ("b3", "20090603T180000Z", "20090603T190000Z"),
        ],
    };
    let mut objects: Vec<(Component, ScheduleCalendarTransp)> = events
        .iter()
        .map(|(uid, start, end)| {
            (
                parse(&busy_event(uid, start, end, "")),
                ScheduleCalendarTransp::Opaque,
            )
        })
        .collect();
    // A transparent calendar and a transparent event add nothing.
    objects.push((
        parse(&busy_event(
            "t1",
            "20090602T010000Z",
            "20090602T020000Z",
            "",
        )),
        ScheduleCalendarTransp::Transparent,
    ));
    objects.push((
        parse(&busy_event(
            "t2",
            "20090602T030000Z",
            "20090602T040000Z",
            "TRANSP:TRANSPARENT\r\n",
        )),
        ScheduleCalendarTransp::Opaque,
    ));
    let zones = Timezones::new();
    let mut budget = EvalBudget::DEFAULT;
    request
        .busy_time(objects.iter().map(|(c, t)| (c, &zones, *t)), &mut budget)
        .unwrap()
}

#[test]
fn busy_time_request() {
    // RFC 6638 Appendix B.5.
    let request = FreeBusyRequest::parse(
        B5_REQUEST.as_bytes(),
        &icalendar::Limits::DEFAULT,
        &Limits::DEFAULT,
    )
    .unwrap();
    assert_eq!(request.uid, "4FD3AD926350");
    assert_eq!(request.attendees.len(), 3);
    assert_eq!(request.dtstamp, utc("20090602T190420Z"));
    assert_eq!(
        request.check_organizer(&Addresses::new(["mailto:cyrus@example.com"])),
        Ok(())
    );
    assert_eq!(
        request.check_organizer(&Addresses::new(["mailto:wilfredo@example.com"])),
        Err(SchedulingError::Precondition(VALID_ORGANIZER))
    );
    let prodid = "-//Example Corp.//CalDAV Server//EN";
    let stamp = utc("20090602T200733Z");
    let wilfredo = b5_busy(&request, "wilfredo");
    let bernard = b5_busy(&request, "bernard");
    let body = ScheduleResponse {
        responses: vec![
            request.response(&request.attendees[0], Ok(&wilfredo), prodid, stamp),
            request.response(&request.attendees[1], Ok(&bernard), prodid, stamp),
            request.response(
                &request.attendees[2],
                Err(ItipStatus::INVALID_USER),
                prodid,
                stamp,
            ),
        ],
    };
    let xml = body.to_element().to_document().unwrap();
    let read = ScheduleResponse::parse(xml.as_bytes(), &XmlLimits::DEFAULT).unwrap();
    assert_eq!(read, body);
    assert_eq!(
        read.responses[2].request_status,
        "3.7;Invalid calendar user"
    );
    assert_eq!(read.responses[2].status(), Some(ItipStatus::INVALID_USER));
    assert!(read.responses[2].calendar_data.is_none());
    let reply = read.responses[0]
        .calendar_data
        .as_ref()
        .unwrap()
        .component(&icalendar::Limits::DEFAULT)
        .unwrap();
    assert_eq!(reply.property("METHOD").unwrap().value, "REPLY");
    let freebusy = &reply.components[0];
    let values: Vec<&str> = freebusy
        .properties
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(
        values,
        [
            "UID",
            "DTSTAMP",
            "DTSTART",
            "DTEND",
            "ORGANIZER",
            "ATTENDEE",
            "FREEBUSY",
            "FREEBUSY"
        ]
    );
    let busy: Vec<&str> = freebusy
        .properties_named("FREEBUSY")
        .map(|p| p.value.as_str())
        .collect();
    assert_eq!(busy, ["20090602T110000Z/PT1H", "20090603T170000Z/PT1H"]);
    assert_eq!(
        freebusy.property("ATTENDEE").unwrap().value,
        "mailto:wilfredo@example.com"
    );
    assert_eq!(bernard.periods().len(), 3);

    // The response of the example reads.
    let example = ScheduleResponse::parse(B5_RESPONSE.as_bytes(), &XmlLimits::DEFAULT).unwrap();
    assert_eq!(example.responses.len(), 2);
    assert_eq!(
        example.responses[0].recipient,
        "mailto:wilfredo@example.com"
    );
    assert_eq!(example.responses[0].status(), Some(ItipStatus::SUCCESS));
    let data = example.responses[0].calendar_data.as_ref().unwrap();
    let text = data.component(&icalendar::Limits::DEFAULT).unwrap();
    assert_eq!(text.components[0].properties_named("FREEBUSY").count(), 2);
    assert!(ScheduleResponse::parse(b"<x/>", &XmlLimits::DEFAULT).is_err());
    let no_recipient = "<C:schedule-response xmlns:C='urn:ietf:params:xml:ns:caldav'>\
        <C:response><C:request-status>2.0</C:request-status></C:response>\
        </C:schedule-response>";
    assert!(ScheduleResponse::parse(no_recipient.as_bytes(), &XmlLimits::DEFAULT).is_err());
}

#[test]
fn invalid_busy_time_requests() {
    let check =
        |text: &str| FreeBusyRequest::from_calendar(&parse(text), &Limits::DEFAULT).map(|_| ());
    let invalid = Err(SchedulingError::Precondition(VALID_SCHEDULING_MESSAGE));
    assert_eq!(check(B5_REQUEST), Ok(()));
    for (from, to) in [
        ("METHOD:REQUEST", "METHOD:PUBLISH"),
        ("DTEND:20090604T000000Z\r\n", ""),
        ("DTSTART:20090602T000000Z", "DTSTART:20090602T000000"),
        ("DTEND:20090604T000000Z", "DTEND:20090601T000000Z"),
        ("UID:4FD3AD926350\r\n", ""),
        ("ORGANIZER;", "X-ORGANIZER;"),
        ("ATTENDEE;", "X-ATTENDEE;"),
        (
            "END:VFREEBUSY\r\n",
            "FREEBUSY:20090602T000000Z/PT1H\r\nEND:VFREEBUSY\r\n",
        ),
        (
            "END:VFREEBUSY\r\n",
            "END:VFREEBUSY\r\nBEGIN:VEVENT\r\nUID:x\r\nEND:VEVENT\r\n",
        ),
        (
            "BEGIN:VFREEBUSY",
            "BEGIN:VTODO\r\nEND:VTODO\r\nBEGIN:VFREEBUSY",
        ),
    ] {
        assert!(B5_REQUEST.contains(from), "{from}");
        let text = B5_REQUEST.replace(from, to);
        assert_eq!(check(&text), invalid, "{from} -> {to}");
    }
    assert_eq!(
        FreeBusyRequest::parse(
            b"BEGIN:VCALENDAR",
            &icalendar::Limits::DEFAULT,
            &Limits::DEFAULT
        ),
        Err(SchedulingError::Precondition(
            crate::caldav::condition::VALID_CALENDAR_DATA
        ))
    );
    // Too many attendees.
    let mut many = String::new();
    for i in 0..10_000 {
        many.push_str(&alloc::format!("ATTENDEE:mailto:a{i}@example.com\r\n"));
    }
    let text = B5_REQUEST.replace("END:VFREEBUSY", &alloc::format!("{many}END:VFREEBUSY"));
    assert_eq!(
        check(&text),
        Err(SchedulingError::Precondition(
            crate::caldav::condition::MAX_ATTENDEES_PER_INSTANCE
        ))
    );
}
