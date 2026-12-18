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

const EASTERN: &str = "BEGIN:VTIMEZONE\nTZID:US/Eastern\nBEGIN:DAYLIGHT\n\
    DTSTART:20000404T020000\nRRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=4\n\
    TZOFFSETFROM:-0500\nTZOFFSETTO:-0400\nEND:DAYLIGHT\nBEGIN:STANDARD\n\
    DTSTART:20001026T020000\nRRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\n\
    TZOFFSETFROM:-0400\nTZOFFSETTO:-0500\nEND:STANDARD\nEND:VTIMEZONE\n";

/// The instances of `body` (components) from `start` to `end`, as
/// `name:value` lines.
fn expanded(body: &str, start: &str, end: &str) -> Vec<Vec<String>> {
    let calendar = object(&alloc::format!("{EASTERN}{body}"));
    let request = CalendarDataRequest {
        recurrence: Some(Recurrence::Expand(interval(start, end))),
        ..CalendarDataRequest::default()
    };
    shape(&request, &calendar)
        .unwrap()
        .components
        .iter()
        .map(lines)
        .collect()
}

#[test]
fn expand_keeps_recurrence_ids() {
    // An override alone keeps its RECURRENCE-ID, in UTC (§9.6.5).
    let out = expanded(
        "BEGIN:VEVENT\nUID:o\nRECURRENCE-ID;TZID=US/Eastern:20060104T090000\n\
         DTSTART:20060104T150000Z\nDURATION:PT1H\nSUMMARY:moved\nEND:VEVENT\n",
        "20060101T000000Z",
        "20060201T000000Z",
    );
    assert_eq!(
        out,
        [[
            "UID:o",
            "DTSTART:20060104T150000Z",
            "RECURRENCE-ID:20060104T140000Z",
            "DURATION:PT1H",
            "SUMMARY:moved",
        ]]
    );
}

#[test]
fn expand_writes_the_end_of_each_instance() {
    // A period of RDATE ends at its own end: DTEND takes the place of
    // DURATION, which gives the end of the other instances.
    let out = expanded(
        "BEGIN:VEVENT\nUID:r\nDTSTART:20060102T100000Z\nDURATION:PT1H\n\
         RDATE;VALUE=PERIOD:20060105T100000Z/20060105T130000Z\nEND:VEVENT\n",
        "20060101T000000Z",
        "20060201T000000Z",
    );
    assert_eq!(
        out,
        [
            [
                "UID:r",
                "DTSTART:20060102T100000Z",
                "RECURRENCE-ID:20060102T100000Z",
                "DURATION:PT1H",
            ],
            [
                "UID:r",
                "DTSTART:20060105T100000Z",
                "RECURRENCE-ID:20060105T100000Z",
                "DTEND:20060105T130000Z",
            ],
        ]
    );
    // Without DTEND and DURATION, a period gets a DTEND (DUE for a
    // VTODO).
    let out = expanded(
        "BEGIN:VTODO\nUID:t\nDTSTART:20060102T100000Z\n\
         RDATE;VALUE=PERIOD:20060105T100000Z/PT3H\nEND:VTODO\n",
        "20060101T000000Z",
        "20060201T000000Z",
    );
    assert_eq!(
        out[0],
        [
            "UID:t",
            "DTSTART:20060102T100000Z",
            "RECURRENCE-ID:20060102T100000Z"
        ]
    );
    assert_eq!(
        out[1],
        [
            "UID:t",
            "DTSTART:20060105T100000Z",
            "RECURRENCE-ID:20060105T100000Z",
            "DUE:20060105T130000Z",
        ]
    );
    // A day across the change to daylight time lasts 23 hours: in UTC,
    // its end is written, the next day keeps DURATION.
    let out = expanded(
        "BEGIN:VEVENT\nUID:d\nDTSTART;TZID=US/Eastern:20060401T120000\nDURATION:P1D\n\
         RRULE:FREQ=DAILY;COUNT=2\nEND:VEVENT\n",
        "20060101T000000Z",
        "20060501T000000Z",
    );
    assert_eq!(
        out[0][1..],
        [
            "DTSTART:20060401T170000Z",
            "RECURRENCE-ID:20060401T170000Z",
            "DTEND:20060402T160000Z"
        ]
    );
    assert_eq!(out[1][3], "DURATION:P1D");
}

#[test]
fn expand_converts_other_components() {
    // Other components lose their TZIDs with the VTIMEZONEs.
    let out = expanded(
        "BEGIN:VAVAILABILITY\nUID:a\nDTSTART;TZID=US/Eastern:20060104T090000\n\
         BEGIN:AVAILABLE\nUID:b\nDTSTART;TZID=US/Eastern:20060104T100000\nEND:AVAILABLE\n\
         END:VAVAILABILITY\n",
        "20060101T000000Z",
        "20060201T000000Z",
    );
    assert_eq!(out, [["UID:a", "DTSTART:20060104T140000Z"]]);
}

#[test]
fn expanded_output_is_bounded_by_the_budget() {
    // Each copy costs its bytes of output: a big property copied per
    // instance exhausts the output bytes before it fills memory.
    let big = |count: usize| {
        object(&alloc::format!(
            "BEGIN:VEVENT\nUID:b\nDTSTART:20060101T000000Z\nRRULE:FREQ=HOURLY;COUNT={count}\n\
             DESCRIPTION:{}\nEND:VEVENT\n",
            "x".repeat(20_000)
        ))
    };
    let request = CalendarDataRequest {
        recurrence: Some(Recurrence::Expand(interval(
            "20060101T000000Z",
            "20070101T000000Z",
        ))),
        ..CalendarDataRequest::default()
    };
    let limited = EvalBudget::DEFAULT.with_output(100_000);
    let calendar = big(10);
    assert_eq!(
        request.shape(&calendar, &zones(&calendar), &mut limited.clone()),
        Err(EvalError::Exhausted)
    );
    assert_eq!(shape(&request, &big(1000)), Err(EvalError::Exhausted));
    let calendar = big(4);
    let mut budget = limited;
    let out = request
        .shape(&calendar, &zones(&calendar), &mut budget)
        .unwrap();
    let written: usize = out
        .components
        .iter()
        .flat_map(|c| &c.properties)
        .map(|p| p.value.len())
        .sum();
    assert_eq!(out.components.len(), 4);
    assert!(written <= 100_000 - budget.remaining_output());
    // The steps do not grow with the bytes written: the description is
    // read once, for the template of the instances.
    let steps = EvalBudget::DEFAULT.remaining().max_steps - budget.remaining().max_steps;
    assert!(steps < 25_000, "{steps}");
}

#[test]
fn a_year_of_a_long_description_expands() {
    // A daily event with a 4 KB description: the output bytes, not the
    // steps, bound it.
    let calendar = object(&alloc::format!(
        "BEGIN:VEVENT\nUID:d\nDTSTART:20060102T090000Z\nDURATION:PT15M\n\
         RRULE:FREQ=DAILY\nDESCRIPTION:{}\nEND:VEVENT\n",
        "y".repeat(4000)
    ));
    let request = CalendarDataRequest {
        recurrence: Some(Recurrence::Expand(interval(
            "20060101T000000Z",
            "20070101T000000Z",
        ))),
        ..CalendarDataRequest::default()
    };
    let mut budget = EvalBudget::default();
    let out = request
        .shape(&calendar, &zones(&calendar), &mut budget)
        .unwrap();
    assert_eq!(out.components.len(), 364);
    assert!(budget.remaining_output() < EvalBudget::DEFAULT_OUTPUT - 364 * 4000);
    assert!(EvalBudget::DEFAULT.remaining().max_steps - budget.remaining().max_steps < 200_000);
}

#[test]
fn selection_looks_names_up() {
    // Names are compared without regard to case; among repeated names the
    // first requested wins.
    let calendar =
        object("BEGIN:VEVENT\nUID:s\nDTSTART:20060101T000000Z\nSUMMARY:x\nX-A:1\nEND:VEVENT\n");
    let prop = |name: &str, novalue: bool| PropRequest {
        name: name.into(),
        novalue,
    };
    let mut event = CompRequest::all("vevent");
    event.props = Selection::Only(alloc::vec![
        prop("x-a", false),
        prop("summary", true),
        prop("SUMMARY", false),
        prop("uid", false),
    ]);
    let mut top = CompRequest::all("VCALENDAR");
    top.comps = Selection::Only(alloc::vec![CompRequest::all("VTODO"), event]);
    let request = CalendarDataRequest {
        comp: Some(top.clone()),
        ..CalendarDataRequest::default()
    };
    let out = shape(&request, &calendar).unwrap();
    assert_eq!(lines(&out.components[0]), ["UID:s", "SUMMARY:", "X-A:1"]);
    // Many properties and many names requested: a search per property.
    let props: String = (0..2000).map(|i| alloc::format!("X-A{i}:x\n")).collect();
    let calendar = object(&alloc::format!("BEGIN:VEVENT\nUID:s\n{props}END:VEVENT\n"));
    let mut event = CompRequest::all("VEVENT");
    event.props = Selection::Only(
        (0..2000)
            .map(|i| prop(&alloc::format!("X-B{i}"), false))
            .collect(),
    );
    top.comps = Selection::Only(alloc::vec![event]);
    let request = CalendarDataRequest {
        comp: Some(top),
        ..CalendarDataRequest::default()
    };
    let mut budget = EvalBudget::default();
    let out = request
        .shape(&calendar, &zones(&calendar), &mut budget)
        .unwrap();
    assert!(out.components[0].properties.is_empty());
    assert!(budget.remaining().max_steps > 500_000);
}

#[test]
fn timed_instances_of_all_day_events_keep_their_times() {
    // RDATE periods and date-times of a master that starts on a date:
    // their start and end are written as UTC date-times.
    let calendar = object(
        "BEGIN:VEVENT\nUID:a\nDTSTART;VALUE=DATE:20060102\nDTEND;VALUE=DATE:20060103\n\
         RDATE;VALUE=PERIOD:20060105T100000Z/PT3H\nRDATE:20060107T100000Z\nEND:VEVENT\n",
    );
    let request = CalendarDataRequest {
        recurrence: Some(Recurrence::Expand(interval(
            "20060101T000000Z",
            "20060201T000000Z",
        ))),
        ..CalendarDataRequest::default()
    };
    let out = shape(&request, &calendar).unwrap();
    let lines: Vec<Vec<String>> = out
        .components
        .iter()
        .map(|c| {
            c.properties
                .iter()
                .map(|p| {
                    let parameters: String = p
                        .parameters
                        .iter()
                        .map(|q| alloc::format!(";{}={}", q.name, q.value()))
                        .collect();
                    alloc::format!("{}{parameters}:{}", p.name, p.value)
                })
                .collect()
        })
        .collect();
    assert_eq!(
        lines,
        [
            [
                "UID:a",
                "DTSTART;VALUE=DATE:20060102",
                "RECURRENCE-ID;VALUE=DATE:20060102",
                "DTEND;VALUE=DATE:20060103"
            ],
            [
                "UID:a",
                "DTSTART:20060105T100000Z",
                "RECURRENCE-ID:20060105T100000Z",
                "DTEND:20060105T130000Z"
            ],
            [
                "UID:a",
                "DTSTART:20060107T100000Z",
                "RECURRENCE-ID:20060107T100000Z",
                "DTEND:20060108T100000Z"
            ],
        ]
    );
}
