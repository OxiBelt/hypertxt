use alloc::string::String;
use alloc::vec::Vec;

use super::super::evaluate::tests::{object, parse, zones};
use super::super::fixtures::*;
use super::super::*;
use crate::icalendar::{Budget, Component};
use crate::webdav::xml::Limits;

fn request(query: &str) -> CalendarDataRequest {
    CalendarQuery::parse(query.as_bytes(), &Limits::DEFAULT)
        .unwrap()
        .calendar_data
        .unwrap()
}

fn resource(name: &str) -> Component {
    let (_, text) = APPENDIX_B.iter().find(|(n, _)| *n == name).unwrap();
    parse(text)
}

fn shape(request: &CalendarDataRequest, calendar: &Component) -> Result<Component, EvalError> {
    request.shape(calendar, &zones(calendar), &mut EvalBudget::default())
}

/// The `name: value` lines of the properties of `component`.
fn lines(component: &Component) -> Vec<String> {
    component
        .properties
        .iter()
        .map(|p| alloc::format!("{}:{}", p.name, p.value))
        .collect()
}

fn names(component: &Component) -> Vec<&str> {
    component
        .components
        .iter()
        .map(|c| c.name.as_str())
        .collect()
}

fn interval(start: &str, end: &str) -> Interval {
    Interval::new(xml::parse_utc(start).unwrap(), xml::parse_utc(end).unwrap()).unwrap()
}

#[test]
fn partial_retrieval() {
    // RFC 4791 §7.8.1.
    let request = request(QUERY_7_8_1);
    let out = shape(&request, &resource("abcd2.ics")).unwrap();
    assert_eq!(lines(&out), ["VERSION:2.0"]);
    assert_eq!(names(&out), ["VTIMEZONE", "VEVENT", "VEVENT"]);
    // The empty `CALDAV:comp` of VTIMEZONE returns it whole.
    let source = resource("abcd2.ics");
    assert_eq!(out.components[0], source.components[0]);
    assert_eq!(
        lines(&out.components[1]),
        [
            "DTSTART:20060102T120000",
            "DURATION:PT1H",
            "RRULE:FREQ=DAILY;COUNT=5",
            "SUMMARY:Event #2",
            "UID:00959BC664CA650E933C892C@example.com",
        ]
    );
    assert_eq!(
        out.components[2].property("RECURRENCE-ID").unwrap().value,
        "20060104T120000"
    );
    assert!(out.components[2].property("DTSTAMP").is_none());
}

#[test]
fn selection() {
    let calendar = resource("abcd3.ics");
    let mut event = CompRequest::all("VEVENT");
    event.props = Selection::Only(alloc::vec![PropRequest {
        name: "ATTENDEE".into(),
        novalue: true,
    }]);
    let mut top = CompRequest::all("VCALENDAR");
    top.props = Selection::Only(Vec::new());
    top.comps = Selection::Only(alloc::vec![event]);
    let request = CalendarDataRequest {
        comp: Some(top),
        ..CalendarDataRequest::default()
    };
    let out = shape(&request, &calendar).unwrap();
    assert!(out.properties.is_empty());
    assert_eq!(names(&out), ["VEVENT"]);
    assert_eq!(lines(&out.components[0]), ["ATTENDEE:", "ATTENDEE:"]);
    assert_eq!(
        out.to_text().unwrap(),
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\n\
         ATTENDEE;PARTSTAT=ACCEPTED;ROLE=CHAIR:\r\n\
         ATTENDEE;PARTSTAT=NEEDS-ACTION:\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    );
    // allprop and allcomp, and no CALDAV:comp, return everything.
    let all = CalendarDataRequest {
        comp: Some(CompRequest::all("VCALENDAR")),
        ..CalendarDataRequest::default()
    };
    assert_eq!(shape(&all, &calendar).unwrap(), calendar);
    assert_eq!(
        shape(&CalendarDataRequest::default(), &calendar).unwrap(),
        calendar
    );
    // Another top-level name selects nothing.
    let other = CalendarDataRequest {
        comp: Some(CompRequest::all("VTODO")),
        ..CalendarDataRequest::default()
    };
    assert_eq!(
        shape(&other, &calendar).unwrap(),
        Component::new("VCALENDAR")
    );
    // A request built deeper than the most is refused.
    let mut deep = CompRequest::all("VALARM");
    for _ in 0..CalendarDataRequest::MAX_DEPTH {
        let mut outer = CompRequest::all("VALARM");
        outer.comps = Selection::Only(alloc::vec![deep]);
        deep = outer;
    }
    deep.name = "VCALENDAR".into();
    let mut nested = Component::new("VALARM");
    for _ in 0..CalendarDataRequest::MAX_DEPTH {
        nested = Component::new("VALARM").with_component(nested);
    }
    let calendar = Component::new("VCALENDAR").with_component(nested);
    let deep = CalendarDataRequest {
        comp: Some(deep),
        ..CalendarDataRequest::default()
    };
    assert_eq!(shape(&deep, &calendar), Err(EvalError::TooDeep));
}

/// Appendix B's abcd2 with a second override, moved out of the range of
/// §7.8.2 and §7.8.3, as the responses of the RFC show.
fn abcd2_bis_bis() -> Component {
    let mut calendar = resource("abcd2.ics");
    let mut bis_bis = calendar.components[2].clone();
    for property in &mut bis_bis.properties {
        match property.name.as_str() {
            "DTSTART" => property.value = "20060106T140000".into(),
            "RECURRENCE-ID" => property.value = "20060106T120000".into(),
            "SUMMARY" => property.value = "Event #2 bis bis".into(),
            _ => {}
        }
    }
    calendar.components.push(bis_bis);
    calendar
}

#[test]
fn limit_recurrence_set() {
    // RFC 4791 §7.8.2: the first override is returned, the second not.
    let request = request(QUERY_7_8_2);
    let out = shape(&request, &abcd2_bis_bis()).unwrap();
    assert_eq!(out, resource("abcd2.ics"));
    let summaries = |c: &Component| -> Vec<String> {
        c.components_named("VEVENT")
            .map(|e| e.property("SUMMARY").unwrap().value.clone())
            .collect()
    };
    // An override moved out of the range whose original time is in it is
    // kept; so is one moved into the range.
    let limit = |start, end| CalendarDataRequest {
        recurrence: Some(Recurrence::LimitRecurrenceSet(interval(start, end))),
        ..CalendarDataRequest::default()
    };
    let calendar = abcd2_bis_bis();
    let original = shape(&limit("20060106T170000Z", "20060106T171000Z"), &calendar).unwrap();
    assert_eq!(summaries(&original), ["Event #2", "Event #2 bis bis"]);
    let moved = shape(&limit("20060106T190000Z", "20060106T191000Z"), &calendar).unwrap();
    assert_eq!(summaries(&moved), ["Event #2", "Event #2 bis bis"]);
    let neither = shape(&limit("20060105T190000Z", "20060105T191000Z"), &calendar).unwrap();
    assert_eq!(summaries(&neither), ["Event #2"]);
    // A THISANDFUTURE override before the range impacts it.
    let future = object(
        "BEGIN:VEVENT\nUID:f\nDTSTART:20060101T100000Z\nDURATION:PT1H\n\
         RRULE:FREQ=DAILY\nSUMMARY:master\nEND:VEVENT\n\
         BEGIN:VEVENT\nUID:f\nRECURRENCE-ID;RANGE=THISANDFUTURE:20060103T100000Z\n\
         DTSTART:20060103T120000Z\nDURATION:PT1H\nSUMMARY:later\nEND:VEVENT\n\
         BEGIN:VEVENT\nUID:f\nRECURRENCE-ID:20060102T100000Z\n\
         DTSTART:20060102T120000Z\nDURATION:PT1H\nSUMMARY:once\nEND:VEVENT\n",
    );
    let out = shape(&limit("20060110T000000Z", "20060111T000000Z"), &future).unwrap();
    assert_eq!(summaries(&out), ["master", "later"]);
}

#[test]
fn expand() {
    // RFC 4791 §7.8.3, in UTC (the response of the RFC prints the times
    // without their `Z`).
    let request = request(QUERY_7_8_3);
    let out = shape(&request, &abcd2_bis_bis()).unwrap();
    assert_eq!(names(&out), ["VEVENT", "VEVENT"]);
    assert_eq!(
        lines(&out.components[0]),
        [
            "DTSTAMP:20060206T001121Z",
            "DTSTART:20060103T170000Z",
            "RECURRENCE-ID:20060103T170000Z",
            "DURATION:PT1H",
            "SUMMARY:Event #2",
            "UID:00959BC664CA650E933C892C@example.com",
        ]
    );
    assert_eq!(
        lines(&out.components[1]),
        [
            "DTSTAMP:20060206T001121Z",
            "DTSTART:20060104T190000Z",
            "RECURRENCE-ID:20060104T170000Z",
            "DURATION:PT1H",
            "SUMMARY:Event #2 bis",
            "UID:00959BC664CA650E933C892C@example.com",
        ]
    );
    assert!(
        out.components
            .iter()
            .all(|c| c.properties.iter().all(|p| p.parameters.is_empty()))
    );
    // A single event: in UTC, without RECURRENCE-ID.
    let out = shape(&request, &resource("abcd3.ics")).unwrap();
    assert_eq!(names(&out), ["VEVENT"]);
    let event = &out.components[0];
    assert_eq!(event.property("DTSTART").unwrap().value, "20060104T150000Z");
    assert!(event.property("RECURRENCE-ID").is_none());
    assert_eq!(event.properties.len(), 11);
    // Outside the interval: nothing.
    let out = shape(&request, &resource("abcd1.ics")).unwrap();
    assert!(out.components.is_empty());
}

#[test]
fn expand_dates_and_zones() {
    let calendar = object(
        "BEGIN:VEVENT\nUID:d\nDTSTART;VALUE=DATE:20060101\nDTEND;VALUE=DATE:20060102\n\
         RRULE:FREQ=DAILY;COUNT=5\nEXDATE;VALUE=DATE:20060103\nEND:VEVENT\n\
         BEGIN:VTODO\nUID:t\nSUMMARY:undated\nEND:VTODO\n",
    );
    let request = CalendarDataRequest {
        recurrence: Some(Recurrence::Expand(interval(
            "20060102T120000Z",
            "20060104T120000Z",
        ))),
        ..CalendarDataRequest::default()
    };
    let out = shape(&request, &calendar).unwrap();
    assert_eq!(names(&out), ["VEVENT", "VEVENT", "VTODO"]);
    assert_eq!(
        lines(&out.components[0]),
        [
            "UID:d",
            "DTSTART:20060102",
            "RECURRENCE-ID:20060102",
            "DTEND:20060103"
        ]
    );
    assert_eq!(
        out.components[1]
            .property("RECURRENCE-ID")
            .unwrap()
            .parameters[0]
            .values[0],
        "DATE"
    );
    assert_eq!(
        out.components[1].property("DTSTART").unwrap().value,
        "20060104"
    );
    assert_eq!(out.components[2], calendar.components[1]);
}

#[test]
fn limit_freebusy_set() {
    // RFC 4791 §7.8.4 (whose response shows other DTSTART and DTEND than
    // Appendix B).
    let request = request(QUERY_7_8_4);
    let source = resource("abcd8.ics");
    let out = shape(&request, &source).unwrap();
    let freebusy = &out.components[0];
    let busy: Vec<_> = freebusy.properties_named("FREEBUSY").collect();
    assert_eq!(busy.len(), 1);
    assert_eq!(busy[0].value, "20060102T100000Z/20060102T120000Z");
    assert_eq!(busy[0].parameter_value("FBTYPE"), Some("BUSY-TENTATIVE"));
    assert_eq!(
        freebusy.properties.len(),
        source.components[0].properties.len() - 5
    );
    // Values of one property are kept one by one.
    let calendar = object(
        "BEGIN:VFREEBUSY\nUID:f\n\
         FREEBUSY:20060101T100000Z/PT1H,20060102T100000Z/PT1H,bad\nEND:VFREEBUSY\n",
    );
    let request = CalendarDataRequest {
        limit_freebusy_set: Some(interval("20060102T000000Z", "20060103T000000Z")),
        ..CalendarDataRequest::default()
    };
    let out = shape(&request, &calendar).unwrap();
    assert_eq!(
        out.components[0].property("FREEBUSY").unwrap().value,
        "20060102T100000Z/PT1H"
    );
}

#[test]
fn expansion_is_bounded() {
    // An instance copy costs its size: a big template exhausts the budget
    // before it fills memory.
    let mut body =
        String::from("BEGIN:VEVENT\nUID:b\nDTSTART:20060101T000000Z\nRRULE:FREQ=MINUTELY\n");
    for i in 0..2000 {
        body.push_str(&alloc::format!("X-P{i}:x\n"));
    }
    body.push_str("END:VEVENT\n");
    let calendar = object(&body);
    let request = CalendarDataRequest {
        recurrence: Some(Recurrence::Expand(interval(
            "20060101T000000Z",
            "20070101T000000Z",
        ))),
        ..CalendarDataRequest::default()
    };
    let mut budget = EvalBudget::new(Budget {
        max_instances: 1_000_000,
        max_steps: 1_000_000,
    });
    assert_eq!(
        request.shape(&calendar, &zones(&calendar), &mut budget),
        Err(EvalError::Exhausted)
    );
}
