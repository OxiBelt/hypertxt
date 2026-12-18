use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::condition::{self, NO_UID_CONFLICT, VALID_FILTER};
use super::fixtures::*;
use super::property::{self, CALENDAR_DATA};
use super::*;
use crate::StatusCode;
use crate::icalendar::{self, LocalDateTime};
use crate::webdav::xml::{Element, Limits, Name, XML_NAMESPACE};
use crate::webdav::{BodyError, Condition, PropFind, PropStat};

fn utc(text: &str) -> LocalDateTime {
    xml::parse_utc(text).unwrap()
}

fn query(body: &str) -> Result<CalendarQuery, QueryError> {
    CalendarQuery::parse(body.as_bytes(), &Limits::DEFAULT)
}

/// Writes `query` and reads it back.
fn round_trip(query: &CalendarQuery) {
    let xml = query.to_element().to_document().unwrap();
    assert_eq!(
        CalendarQuery::parse(xml.as_bytes(), &Limits::DEFAULT).as_ref(),
        Ok(query)
    );
}

/// The `VEVENT` (or other) filter inside the `VCALENDAR` one.
fn inner(filter: &Filter) -> &CompFilter {
    match &filter.component.condition {
        CompCondition::Defined { comp_filters, .. } => &comp_filters[0],
        CompCondition::IsNotDefined => panic!("{filter:?}"),
    }
}

fn props(comp: &CompFilter) -> &[PropFilter] {
    match &comp.condition {
        CompCondition::Defined { prop_filters, .. } => prop_filters,
        CompCondition::IsNotDefined => panic!("{comp:?}"),
    }
}

#[test]
fn names() {
    assert_eq!(
        alloc::format!("{CALENDAR}"),
        "{urn:ietf:params:xml:ns:caldav}calendar"
    );
    assert!(is_caldav(&CALENDAR_QUERY, "calendar-query"));
    assert!(!is_caldav(&Name::dav("calendar-query"), "calendar-query"));
    assert_eq!(condition::MAX_RESOURCE_SIZE, property::MAX_RESOURCE_SIZE);
    assert_eq!(
        condition::no_uid_conflict("/cal/a.ics"),
        Condition::with_hrefs(NO_UID_CONFLICT, vec![String::from("/cal/a.ics")])
    );
}

#[test]
fn mkcalendar_example() {
    // RFC 4791 §5.3.1.2.
    let request = MkCalendar::parse(MKCALENDAR.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(request.properties.len(), 4);
    assert_eq!(request.properties[0].name, Name::dav("displayname"));
    let description = request.property(&property::CALENDAR_DESCRIPTION).unwrap();
    assert_eq!(description.text(), "Calendar restricted to events.");
    assert_eq!(
        description.attribute(&Name::new(XML_NAMESPACE, "lang")),
        Some("en")
    );
    let set = request
        .property(&property::SUPPORTED_CALENDAR_COMPONENT_SET)
        .unwrap();
    let set = SupportedCalendarComponentSet::from_element(set).unwrap();
    assert_eq!(set, SupportedCalendarComponentSet::new(["VEVENT"]));
    assert!(set.supports("vevent") && !set.supports("VTODO"));
    let timezone = request.property(&property::CALENDAR_TIMEZONE).unwrap();
    let zone = parse_timezone(&timezone.text(), &icalendar::Limits::DEFAULT).unwrap();
    assert_eq!(zone.tzid(), "US-Eastern");
    let xml = request.to_element().to_document().unwrap();
    assert_eq!(
        MkCalendar::parse(xml.as_bytes(), &Limits::DEFAULT),
        Ok(request)
    );
}

#[test]
fn mkcalendar_without_body_and_refusals() {
    assert_eq!(
        MkCalendar::parse(b" \r\n", &Limits::DEFAULT),
        Ok(MkCalendar::default())
    );
    let caldav = "xmlns:C='urn:ietf:params:xml:ns:caldav' xmlns:D='DAV:'";
    for bad in [
        alloc::format!("<C:mkcalendar {caldav}/>"),
        alloc::format!("<C:mkcalendar {caldav}><D:set/></C:mkcalendar>"),
        alloc::format!(
            "<C:mkcalendar {caldav}><D:set><D:prop/></D:set><D:set><D:prop/></D:set></C:mkcalendar>"
        ),
        alloc::format!("<D:mkcol {caldav}><D:set><D:prop/></D:set></D:mkcol>"),
    ] {
        assert!(
            matches!(
                MkCalendar::parse(bad.as_bytes(), &Limits::DEFAULT),
                Err(BodyError::Invalid(_))
            ),
            "{bad}"
        );
    }
}

#[test]
fn mkcalendar_response() {
    let response = MkCalendarResponse {
        propstats: vec![PropStat::new(
            vec![Element::new(Name::dav("displayname"))],
            StatusCode::OK,
        )],
    };
    let xml = response.to_element().to_document().unwrap();
    assert_eq!(
        MkCalendarResponse::parse(xml.as_bytes(), &Limits::DEFAULT),
        Ok(response)
    );
    let empty = "<C:mkcalendar-response xmlns:C='urn:ietf:params:xml:ns:caldav'/>";
    assert_eq!(
        MkCalendarResponse::parse(empty.as_bytes(), &Limits::DEFAULT),
        Ok(MkCalendarResponse::default())
    );
}

#[test]
fn query_partial_retrieval_by_time_range() {
    // RFC 4791 §7.8.1.
    let request = query(QUERY_7_8_1).unwrap();
    let Some(PropFind::Prop(names)) = &request.properties else {
        panic!("{request:?}");
    };
    assert_eq!(names, &[Name::dav("getetag"), CALENDAR_DATA]);
    let data = request.calendar_data.as_ref().unwrap();
    assert_eq!(data.data_type, CalendarDataType::default());
    let comp = data.comp.as_ref().unwrap();
    assert_eq!(comp.name, "VCALENDAR");
    assert_eq!(
        comp.props,
        Selection::Only(vec![PropRequest::new("VERSION")])
    );
    let Selection::Only(comps) = &comp.comps else {
        panic!("{comp:?}");
    };
    assert_eq!(comps.len(), 2);
    assert_eq!(comps[0].name, "VEVENT");
    assert!(matches!(&comps[0].props, Selection::Only(p) if p.len() == 10));
    assert_eq!(comps[0].comps, Selection::Only(Vec::new()));
    assert_eq!(comps[1].name, "VTIMEZONE");
    assert_eq!(comps[1].props, Selection::Only(Vec::new()));
    assert_eq!(request.filter.component.name, "VCALENDAR");
    let event = inner(&request.filter);
    assert_eq!(
        event,
        &CompFilter::new("VEVENT").with_time_range(
            TimeRange::new(Some(utc("20060104T000000Z")), Some(utc("20060105T000000Z"))).unwrap()
        )
    );
    assert_eq!(request.timezone, None);
    round_trip(&request);
}

#[test]
fn query_recurrence_limits() {
    // RFC 4791 §7.8.2, §7.8.3 and §7.8.4.
    let interval = |start, end| Interval::new(utc(start), utc(end)).unwrap();
    let limit = query(QUERY_7_8_2).unwrap();
    assert_eq!(
        limit.calendar_data.as_ref().unwrap().recurrence,
        Some(Recurrence::LimitRecurrenceSet(interval(
            "20060103T000000Z",
            "20060105T000000Z"
        )))
    );
    let expand = query(QUERY_7_8_3).unwrap();
    let data = expand.calendar_data.as_ref().unwrap();
    assert_eq!(
        data.recurrence,
        Some(Recurrence::Expand(interval(
            "20060103T000000Z",
            "20060105T000000Z"
        )))
    );
    assert_eq!(data.comp, None);
    let freebusy = query(QUERY_7_8_4).unwrap();
    let data = freebusy.calendar_data.as_ref().unwrap();
    assert_eq!(data.recurrence, None);
    assert_eq!(
        data.limit_freebusy_set,
        Some(interval("20060102T000000Z", "20060103T000000Z"))
    );
    assert_eq!(inner(&freebusy.filter).name, "VFREEBUSY");
    let range = interval("20060102T000000Z", "20060103T000000Z").to_range();
    assert_eq!(range.end - range.start, 86_400);
    for request in [limit, expand, freebusy] {
        round_trip(&request);
    }
}

#[test]
fn query_filters_of_the_examples() {
    // RFC 4791 §7.8.5: an alarm time range in a to-do.
    let alarms = query(QUERY_7_8_5).unwrap();
    assert_eq!(alarms.calendar_data, Some(CalendarDataRequest::default()));
    let todo = inner(&alarms.filter);
    let CompCondition::Defined { comp_filters, .. } = &todo.condition else {
        panic!("{todo:?}");
    };
    assert_eq!(comp_filters[0].name, "VALARM");

    // §7.8.6: a UID with i;octet.
    let uid = query(QUERY_7_8_6).unwrap();
    let text = TextMatch {
        text: String::from("DC6C50A017428C5216A2F1CD@example.com"),
        collation: Collation::Octet,
        negate: false,
    };
    assert_eq!(
        props(inner(&uid.filter)),
        &[PropFilter::new(
            "UID",
            PropCondition::Defined {
                test: Some(PropTest::TextMatch(text)),
                param_filters: Vec::new()
            }
        )]
    );

    // §7.8.7: a parameter filter.
    let partstat = query(QUERY_7_8_7).unwrap();
    let PropCondition::Defined { param_filters, .. } = &props(inner(&partstat.filter))[0].condition
    else {
        panic!("{partstat:?}");
    };
    assert_eq!(
        param_filters,
        &[ParamFilter::new(
            "PARTSTAT",
            ParamCondition::Defined(Some(TextMatch::new("NEEDS-ACTION")))
        )]
    );
    let matches: Vec<_> = partstat
        .filter
        .text_matches()
        .into_iter()
        .map(|m| m.text.as_str())
        .collect();
    assert_eq!(matches, ["mailto:lisa@example.com", "NEEDS-ACTION"]);

    // §7.8.8: events only.
    let events = query(QUERY_7_8_8).unwrap();
    assert_eq!(
        events.filter,
        Filter::new(CompFilter::new("VCALENDAR").with_comp_filter(CompFilter::new("VEVENT")))
    );

    // §7.8.9: is-not-defined and a negated match.
    let pending = query(QUERY_7_8_9).unwrap();
    assert_eq!(
        props(inner(&pending.filter)),
        &[
            PropFilter::new("COMPLETED", PropCondition::IsNotDefined),
            PropFilter::new(
                "STATUS",
                PropCondition::Defined {
                    test: Some(PropTest::TextMatch(TextMatch {
                        negate: true,
                        ..TextMatch::new("CANCELLED")
                    })),
                    param_filters: Vec::new(),
                }
            ),
        ]
    );
    for request in [alarms, uid, partstat, events, pending] {
        round_trip(&request);
    }
}

#[test]
fn query_of_an_unsupported_property() {
    // RFC 4791 §7.8.10: the request parses, and the server reports the
    // filter it does not support.
    let request = query(QUERY_7_8_10).unwrap();
    assert_eq!(props(inner(&request.filter))[0].name, "X-ABC-GUID");
    round_trip(&request);
    let unsupported = SupportedFilter {
        prop_filters: vec![String::from("X-ABC-GUID")],
        ..SupportedFilter::default()
    };
    let xml = unsupported.to_error(&[]).to_document().unwrap();
    assert!(xml.contains("name=\"X-ABC-GUID\""), "{xml}");
    let error = crate::webdav::xml::parse(xml.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(SupportedFilter::from_error(&error), Some(unsupported));
    assert_eq!(
        Condition::from_error(&error),
        [Condition::new(condition::SUPPORTED_FILTER)]
    );
    // The response body of §7.8.10, with its namespaces declared.
    let printed = "<D:error xmlns:D='DAV:' xmlns:C='urn:ietf:params:xml:ns:caldav'>\
        <C:supported-filter><C:prop-filter name='X-ABC-GUID'/></C:supported-filter>\
        </D:error>";
    let error = crate::webdav::xml::parse(printed.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(
        SupportedFilter::from_error(&error).unwrap().prop_filters,
        ["X-ABC-GUID"]
    );
}

#[test]
fn query_time_zone() {
    let calendar = "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VTIMEZONE\nTZID:Fixed\n\
        BEGIN:STANDARD\nDTSTART:19700101T000000\nTZOFFSETFROM:+0100\n\
        TZOFFSETTO:+0100\nEND:STANDARD\nEND:VTIMEZONE\nEND:VCALENDAR\n";
    let body = alloc::format!(
        "<C:calendar-query xmlns:C='urn:ietf:params:xml:ns:caldav'>\
         <C:filter><C:comp-filter name='VCALENDAR'/></C:filter>\
         <C:timezone>\n{calendar}</C:timezone></C:calendar-query>"
    );
    let request = query(&body).unwrap();
    assert_eq!(request.properties, None);
    let zone = request.zone(&icalendar::Limits::DEFAULT).unwrap().unwrap();
    assert_eq!(zone.tzid(), "Fixed");
    round_trip(&request);
    let two = calendar.replace(
        "END:VCALENDAR",
        "BEGIN:VEVENT\nUID:x\nEND:VEVENT\nEND:VCALENDAR",
    );
    for bad in [
        "",
        "BEGIN:VCALENDAR\nEND:VCALENDAR",
        two.as_str(),
        "BEGIN:VEVENT\nEND:VEVENT",
    ] {
        assert_eq!(
            parse_timezone(bad, &icalendar::Limits::DEFAULT),
            Err(InvalidTimezone),
            "{bad}"
        );
    }
}

/// A `CALDAV:calendar-query` with `filter` as the content of its
/// `CALDAV:filter`.
fn with_filter(filter: &str) -> String {
    alloc::format!(
        "<C:calendar-query xmlns:C='urn:ietf:params:xml:ns:caldav' xmlns:D='DAV:'>\
         <D:prop><D:getetag/></D:prop><C:filter>{filter}</C:filter></C:calendar-query>"
    )
}

#[test]
fn invalid_filters() {
    let vcal =
        |inside: &str| alloc::format!("<C:comp-filter name='VCALENDAR'>{inside}</C:comp-filter>");
    let event = |inside: &str| {
        vcal(&alloc::format!(
            "<C:comp-filter name='VEVENT'>{inside}</C:comp-filter>"
        ))
    };
    let deep = (0..Filter::MAX_DEPTH).fold(String::new(), |inside, _| {
        alloc::format!("<C:comp-filter name='X-DEEP'>{inside}</C:comp-filter>")
    });
    for (filter, what) in [
        (String::new(), "comp-filter"),
        (alloc::format!("{}{}", vcal(""), vcal("")), "comp-filter"),
        (
            String::from("<C:comp-filter name='VEVENT'/>"),
            "comp-filter",
        ),
        (String::from("<C:comp-filter/>"), "name"),
        (String::from("<C:comp-filter name='V EVENT'/>"), "name"),
        (vcal("<C:comp-filter name='VCALENDAR'/>"), "comp-filter"),
        (vcal("<C:comp-filter name='VALARM'/>"), "comp-filter"),
        (
            vcal("<C:comp-filter name='VTODO'><C:comp-filter name='VEVENT'/></C:comp-filter>"),
            "comp-filter",
        ),
        (event("<C:time-range start='20060104T000000'/>"), "start"),
        (event("<C:time-range end='2006-01-04'/>"), "end"),
        (event("<C:time-range/>"), "time-range"),
        (
            event("<C:time-range start='20060105T000000Z' end='20060104T000000Z'/>"),
            "time-range",
        ),
        (
            event(
                "<C:time-range start='20060105T000000Z'/><C:time-range start='20060105T000000Z'/>",
            ),
            "time-range",
        ),
        (
            vcal("<C:time-range start='20060105T000000Z'/>"),
            "time-range",
        ),
        (
            event(
                "<C:prop-filter name='SUMMARY'><C:time-range start='20060105T000000Z'/></C:prop-filter>",
            ),
            "time-range",
        ),
        (
            event("<C:is-not-defined/><C:time-range start='20060105T000000Z'/>"),
            "is-not-defined",
        ),
        (
            event(
                "<C:prop-filter name='UID'><C:is-not-defined/><C:text-match>a</C:text-match></C:prop-filter>",
            ),
            "is-not-defined",
        ),
        (
            event(
                "<C:prop-filter name='DTSTART'><C:text-match>a</C:text-match><C:time-range start='20060105T000000Z'/></C:prop-filter>",
            ),
            "text-match",
        ),
        (
            event(
                "<C:prop-filter name='UID'><C:text-match negate-condition='maybe'>a</C:text-match></C:prop-filter>",
            ),
            "negate-condition",
        ),
        (
            event(
                "<C:prop-filter name='ATTENDEE'><C:param-filter name='PARTSTAT'><C:is-not-defined/><C:text-match>a</C:text-match></C:param-filter></C:prop-filter>",
            ),
            "is-not-defined",
        ),
        (event("<C:prop-filter/>"), "name"),
        (vcal(&deep), "depth"),
    ] {
        let error = query(&with_filter(&filter)).unwrap_err();
        assert_eq!(
            error,
            QueryError::Filter(InvalidFilter::from(what)),
            "{filter}"
        );
        assert_eq!(error.condition(), Some(VALID_FILTER));
    }
    // One level less than the bound, and extension components, are fine.
    let shallow = (1..Filter::MAX_DEPTH).fold(String::new(), |inside, _| {
        alloc::format!("<C:comp-filter name='X-DEEP'>{inside}</C:comp-filter>")
    });
    assert!(query(&with_filter(&vcal(&shallow))).is_ok());
    let available = vcal(
        "<C:comp-filter name='VAVAILABILITY'><C:comp-filter name='AVAILABLE'>\
         <C:time-range start='20060105T000000Z'/></C:comp-filter></C:comp-filter>",
    );
    assert!(query(&with_filter(&available)).is_ok());
}

#[test]
fn malformed_queries() {
    let ok = "<C:comp-filter name='VCALENDAR'/>";
    let ns = "xmlns:C='urn:ietf:params:xml:ns:caldav' xmlns:D='DAV:'";
    for body in [
        alloc::format!("<C:calendar-query {ns}><D:prop/></C:calendar-query>"),
        alloc::format!(
            "<C:calendar-query {ns}><C:filter>{ok}</C:filter><C:filter>{ok}</C:filter></C:calendar-query>"
        ),
        alloc::format!(
            "<C:calendar-query {ns}><D:prop/><D:allprop/><C:filter>{ok}</C:filter></C:calendar-query>"
        ),
        alloc::format!(
            "<C:calendar-query {ns}><C:filter>{ok}</C:filter><C:timezone/><C:timezone/></C:calendar-query>"
        ),
        alloc::format!("<D:calendar-query {ns}><C:filter>{ok}</C:filter></D:calendar-query>"),
    ] {
        assert!(
            matches!(query(&body), Err(QueryError::Body(BodyError::Invalid(_)))),
            "{body}"
        );
    }
    assert!(matches!(
        query("<a"),
        Err(QueryError::Body(BodyError::Xml(_)))
    ));
}

/// A `CALDAV:calendar-query` asking for `data`, a `CALDAV:calendar-data`.
fn with_data(data: &str) -> String {
    alloc::format!(
        "<C:calendar-query xmlns:C='urn:ietf:params:xml:ns:caldav' xmlns:D='DAV:'>\
         <D:prop>{data}</D:prop><C:filter><C:comp-filter name='VCALENDAR'/></C:filter>\
         </C:calendar-query>"
    )
}

#[test]
fn calendar_data_requests() {
    let request = query(&with_data(
        "<C:calendar-data content-type='application/calendar+json' version='1.0'>\
         <C:comp name='vcalendar'><C:allprop/><C:allcomp/></C:comp>\
         <C:limit-freebusy-set start='20060102T000000Z' end='20060103T000000Z'/>\
         <x:unknown xmlns:x='urn:x'/></C:calendar-data>",
    ))
    .unwrap();
    let data = request.calendar_data.as_ref().unwrap();
    assert_eq!(
        data.data_type,
        CalendarDataType::new("application/calendar+json", "1.0")
    );
    assert_eq!(data.comp, Some(CompRequest::all("VCALENDAR")));
    round_trip(&request);
    let novalue = query(&with_data(
        "<C:calendar-data><C:comp name='VCALENDAR'><C:comp name='VEVENT'>\
         <C:prop name='ATTENDEE' novalue='yes'/></C:comp></C:comp></C:calendar-data>",
    ))
    .unwrap();
    let comp = novalue
        .calendar_data
        .as_ref()
        .unwrap()
        .comp
        .as_ref()
        .unwrap();
    let Selection::Only(comps) = &comp.comps else {
        panic!("{comp:?}");
    };
    assert_eq!(
        comps[0].props,
        Selection::Only(vec![PropRequest {
            name: String::from("ATTENDEE"),
            novalue: true
        }])
    );
    round_trip(&novalue);

    for data in [
        "<C:calendar-data><C:expand start='20060103T000000Z' end='20060105T000000Z'/>\
         <C:limit-recurrence-set start='20060103T000000Z' end='20060105T000000Z'/></C:calendar-data>",
        "<C:calendar-data><C:expand start='20060103T000000Z'/></C:calendar-data>",
        "<C:calendar-data><C:expand start='20060103T000000' end='20060105T000000'/></C:calendar-data>",
        "<C:calendar-data><C:expand start='20060105T000000Z' end='20060105T000000Z'/></C:calendar-data>",
        "<C:calendar-data><C:limit-freebusy-set end='20060105T000000Z'/></C:calendar-data>",
        "<C:calendar-data><C:comp name='VCALENDAR'/><C:comp name='VCALENDAR'/></C:calendar-data>",
        "<C:calendar-data><C:comp/></C:calendar-data>",
        "<C:calendar-data><C:comp name='VCALENDAR'><C:allprop/><C:prop name='UID'/></C:comp></C:calendar-data>",
        "<C:calendar-data><C:comp name='VCALENDAR'><C:allcomp/><C:allcomp/></C:comp></C:calendar-data>",
        "<C:calendar-data><C:comp name='VCALENDAR'><C:prop name='UID' novalue='1'/></C:comp></C:calendar-data>",
        "<C:calendar-data/><C:calendar-data/>",
    ] {
        assert!(
            matches!(
                query(&with_data(data)),
                Err(QueryError::Body(BodyError::Invalid(_)))
            ),
            "{data}"
        );
    }
}

#[test]
fn calendar_data_found_among_properties() {
    // A request built in code: the calendar data is written in place of
    // its name, or added.
    let data = CalendarDataRequest {
        recurrence: Some(Recurrence::Expand(
            Interval::new(utc("20060103T000000Z"), utc("20060105T000000Z")).unwrap(),
        )),
        ..CalendarDataRequest::default()
    };
    let request = CalendarMultiget {
        properties: Some(PropFind::Prop(vec![Name::dav("getetag")])),
        calendar_data: Some(data.clone()),
        hrefs: vec![String::from("/a.ics")],
    };
    let element = request.to_element();
    let prop = element.dav_child("prop").unwrap();
    assert_eq!(CalendarDataRequest::from_prop(prop), Ok(Some(data)));
    let read = CalendarMultiget::from_element(&element).unwrap();
    assert_eq!(
        read.properties,
        Some(PropFind::Prop(vec![Name::dav("getetag"), CALENDAR_DATA]))
    );
}

#[test]
fn multiget_example() {
    // RFC 4791 §7.9.1.
    let request = CalendarMultiget::parse(MULTIGET_7_9_1.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(
        request.hrefs,
        ["/bernard/work/abcd1.ics", "/bernard/work/mtg1.ics"]
    );
    assert_eq!(request.calendar_data, Some(CalendarDataRequest::default()));
    let xml = request.to_element().to_document().unwrap();
    assert_eq!(
        CalendarMultiget::parse(xml.as_bytes(), &Limits::DEFAULT),
        Ok(request)
    );
    let ns = "xmlns:C='urn:ietf:params:xml:ns:caldav' xmlns:D='DAV:'";
    for bad in [
        alloc::format!("<C:calendar-multiget {ns}><D:prop/></C:calendar-multiget>"),
        alloc::format!("<C:calendar-multiget {ns}><D:href> </D:href></C:calendar-multiget>"),
    ] {
        assert_eq!(
            CalendarMultiget::parse(bad.as_bytes(), &Limits::DEFAULT),
            Err(BodyError::Invalid("href"))
        );
    }
    let allprop = alloc::format!(
        "<C:calendar-multiget {ns}><D:allprop/><D:href>/a</D:href></C:calendar-multiget>"
    );
    let allprop = CalendarMultiget::parse(allprop.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(
        allprop.properties,
        Some(PropFind::AllProp {
            include: Vec::new()
        })
    );
}

#[test]
fn free_busy_query() {
    // RFC 4791 §7.10.1.
    let request = FreeBusyQuery::parse(FREE_BUSY_7_10_1.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(
        request.time_range,
        TimeRange::new(Some(utc("20060104T140000Z")), Some(utc("20060105T220000Z"))).unwrap()
    );
    let xml = request.to_element().to_document().unwrap();
    assert_eq!(
        FreeBusyQuery::parse(xml.as_bytes(), &Limits::DEFAULT),
        Ok(request)
    );
    let open = TimeRange::new(None, Some(utc("20060105T220000Z"))).unwrap();
    assert_eq!(open.to_range().start, i64::MIN);
    let ns = "xmlns:C='urn:ietf:params:xml:ns:caldav'";
    for bad in [
        alloc::format!("<C:free-busy-query {ns}/>"),
        alloc::format!("<C:free-busy-query {ns}><C:time-range/></C:free-busy-query>"),
        alloc::format!(
            "<C:free-busy-query {ns}><C:time-range start='20060104T140000'/></C:free-busy-query>"
        ),
        alloc::format!(
            "<C:free-busy-query {ns}><C:time-range start='20060104T140000Z'/>\
             <C:time-range start='20060104T140000Z'/></C:free-busy-query>"
        ),
    ] {
        assert!(
            matches!(
                FreeBusyQuery::parse(bad.as_bytes(), &Limits::DEFAULT),
                Err(BodyError::Invalid(_))
            ),
            "{bad}"
        );
    }
}

#[test]
fn media_type_in_another_case_reads_back() {
    // As for CardDAV, where the `carddav` fuzz target found it: the
    // default media type in another case is written, so that it reads
    // back the same.
    let request = query(&with_data(
        "<C:calendar-data content-type='TEXT/Calendar'/>",
    ))
    .unwrap();
    let data = request.calendar_data.as_ref().unwrap();
    assert_eq!(
        data.data_type,
        CalendarDataType::new("TEXT/Calendar", "2.0")
    );
    round_trip(&request);
    let element = CalendarData::new("x").to_element();
    assert_eq!(element.attribute(&Name::local("content-type")), None);
}
