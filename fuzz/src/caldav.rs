//! `caldav`: the request bodies of CalDAV (RFC 4791) and the evaluation
//! of filters, calendar data requests and busy time on calendar data.
//!
//! Two XML limits bytes, a budget byte and two window bytes come first,
//! then an XML document (with a 16-bit length) and an iCalendar object.
//! The document is read as a `calendar-query`, `calendar-multiget`,
//! `free-busy-query`, `mkcalendar` and `mkcalendar-response`: what reads
//! writes back, as an element and as a document, to an equal value. The
//! object is checked as a server stores it and its zones are read within
//! the [`EvalBudget`]. A query's filter, once its collations are known,
//! matches or not (or runs out of budget) the same way twice, and its
//! calendar data request shapes the object into one that is written and
//! read back unchanged. The busy time of the object in the range of the
//! `free-busy-query`, or of the window, is coalesced, sorted and within
//! the range, and its `VFREEBUSY` is written and read back.

use whitetext_core::caldav::{
    CalendarMultiget, CalendarQuery, EvalBudget, EvalError, FreeBusy, FreeBusyQuery, MkCalendar,
    MkCalendarResponse, SupportedCollationSet, TimeRange, validate_object,
};
use whitetext_core::icalendar::{self, Component, LocalDateTime, Timezones};
use whitetext_core::webdav::xml::{self, Element, Limits};

use crate::input::Input;

/// The `caldav` fuzz target.
pub fn caldav(data: &[u8]) {
    let mut input = Input::new(data);
    let limits = crate::webdav_xml::limits(input.byte(), input.byte());
    let budget = eval_budget(input.byte());
    let window = (input.byte(), input.byte());
    let document = input.field();
    let calendar = Component::parse(input.rest(), &icalendar::Limits::DEFAULT).ok();
    let tree = xml::parse(document, &limits).ok();
    let query = tree.as_ref().and_then(bodies);
    let Some(calendar) = calendar else { return };
    let _ = validate_object(&calendar, None);
    let mut spent = budget;
    let zones = match Timezones::from_calendar_metered(&calendar, &mut spent) {
        Ok(Ok(zones)) => zones,
        Ok(Err(_)) => Timezones::new(),
        Err(EvalError::Exhausted) => return,
        Err(error) => panic!("reading zones: {error:?}"),
    };
    let (query, free_busy) = match query {
        Some(Read::Query(query)) => (Some(*query), None),
        Some(Read::FreeBusy(range)) => (None, Some(range)),
        None => (None, None),
    };
    let zones = match query.as_ref().map(|q| q.zone(&icalendar::Limits::DEFAULT)) {
        Some(Ok(Some(zone))) => zones.with_floating(Some(zone)),
        _ => zones,
    };
    if let Some(query) = &query {
        evaluate(query, &calendar, &zones, spent);
    }
    let range = free_busy.or_else(|| window_range(window));
    if let Some(range) = range {
        busy_time(range, &calendar, &zones, spent);
    }
}

/// A budget of at most 1000 instances, 50 000 to 400 000 steps and
/// 64 KiB to 1 MiB of output.
fn eval_budget(selector: u8) -> EvalBudget {
    let budget = icalendar::Budget {
        max_instances: (usize::from(selector & 0x0f) + 1) * 64,
        max_steps: 50_000 << (selector >> 4 & 3),
    };
    EvalBudget::new(budget).with_output(64 << 10 << (selector >> 6))
}

/// What the document was read as, for the evaluation.
enum Read {
    Query(Box<CalendarQuery>),
    FreeBusy(TimeRange),
}

/// Reads `tree` as every request body and checks the round trips.
fn bodies(tree: &Element) -> Option<Read> {
    let mut read = None;
    if let Ok(query) = CalendarQuery::from_element(tree) {
        let element = query.to_element();
        assert_eq!(CalendarQuery::from_element(&element).as_ref(), Ok(&query));
        let again = reread(&element, |d| CalendarQuery::parse(d, &Limits::DEFAULT));
        assert_eq!(again, query);
        read = Some(Read::Query(Box::new(query)));
    }
    if let Ok(multiget) = CalendarMultiget::from_element(tree) {
        assert!(!multiget.hrefs.is_empty());
        let element = multiget.to_element();
        assert_eq!(
            CalendarMultiget::from_element(&element).as_ref(),
            Ok(&multiget)
        );
        let again = reread(&element, |d| CalendarMultiget::parse(d, &Limits::DEFAULT));
        assert_eq!(again, multiget);
    }
    if let Ok(query) = FreeBusyQuery::from_element(tree) {
        let range = query.time_range.to_range();
        assert!(range.start < range.end);
        let element = query.to_element();
        assert_eq!(FreeBusyQuery::from_element(&element), Ok(query));
        let again = reread(&element, |d| FreeBusyQuery::parse(d, &Limits::DEFAULT));
        assert_eq!(again, query);
        read = Some(Read::FreeBusy(query.time_range));
    }
    if let Ok(request) = MkCalendar::from_element(tree) {
        let element = request.to_element();
        assert_eq!(MkCalendar::from_element(&element).as_ref(), Ok(&request));
        let again = reread(&element, |d| MkCalendar::parse(d, &Limits::DEFAULT));
        assert_eq!(again, request);
    }
    if let Ok(response) = MkCalendarResponse::from_element(tree) {
        let element = response.to_element();
        assert_eq!(
            MkCalendarResponse::from_element(&element).as_ref(),
            Ok(&response)
        );
    }
    read
}

/// Writes `element` as a document and reads it with `read`.
fn reread<T, E: core::fmt::Debug>(element: &Element, read: impl Fn(&[u8]) -> Result<T, E>) -> T {
    let document = element.to_document().expect("a body can be written");
    match read(document.as_bytes()) {
        Ok(value) => value,
        Err(error) => panic!("{error:?} reading back {document}"),
    }
}

/// Whether an evaluation failed only for its budget.
fn exhausted<T>(result: &Result<T, EvalError>) -> bool {
    match result {
        Ok(_) => false,
        Err(EvalError::Exhausted) => true,
        Err(error) => panic!("unexpected {error:?}"),
    }
}

/// Evaluates the filter and the calendar data request of `query`.
fn evaluate(query: &CalendarQuery, calendar: &Component, zones: &Timezones, budget: EvalBudget) {
    if query
        .filter
        .unsupported_collation(&SupportedCollationSet::default())
        .is_some()
    {
        return;
    }
    let mut first = budget;
    let matched = query.filter.matches(calendar, zones, &mut first);
    exhausted(&matched);
    let mut second = budget;
    assert_eq!(query.filter.matches(calendar, zones, &mut second), matched);
    assert_eq!(first, second);
    assert!(first.remaining().max_steps <= budget.remaining().max_steps);
    if let Some(request) = &query.calendar_data {
        let mut spent = budget;
        let shaped = request.shape(calendar, zones, &mut spent);
        if !exhausted(&shaped) {
            let shaped = shaped.expect("not exhausted");
            let text = shaped.to_text().expect("a shaped object is written");
            // Expanded instances copy their template's lines: the
            // output budget bounds them, not the parser's line limit.
            let mut limits = icalendar::Limits::DEFAULT;
            limits.max_lines = usize::MAX;
            let again =
                Component::parse(text.as_bytes(), &limits).expect("a shaped object reads back");
            assert_eq!(again, shaped, "{text}");
        }
    }
}

/// A range of up to 64 days from a day of 2000 to 2027.
fn window_range(window: (u8, u8)) -> Option<TimeRange> {
    let start = 946_684_800 + i64::from(window.0) * 40 * 86_400;
    let end = start + (i64::from(window.1 & 0x3f) + 1) * 86_400;
    TimeRange::new(
        LocalDateTime::from_seconds(start),
        LocalDateTime::from_seconds(end),
    )
}

/// Computes the busy time of `calendar` in `range`.
fn busy_time(range: TimeRange, calendar: &Component, zones: &Timezones, budget: EvalBudget) {
    let mut busy = FreeBusy::new(range).with_max_periods(64);
    let mut spent = budget;
    let _ = exhausted(&busy.add(calendar, zones, &mut spent));
    let periods = busy.periods();
    let bounds = range.to_range();
    for period in &periods {
        assert!(period.start < period.end, "{period:?}");
        assert!(period.start >= bounds.start && period.end <= bounds.end);
    }
    for (i, a) in periods.iter().enumerate() {
        assert!(i == 0 || periods[i - 1].start <= a.start);
        for b in &periods[i + 1..] {
            if a.kind == b.kind {
                assert!(a.end < b.start || b.end < a.start, "{a:?} {b:?}");
            }
        }
    }
    let stamp = LocalDateTime::from_seconds(0).expect("the epoch");
    let reply = busy.to_calendar("-//whitetext//fuzz//EN", stamp);
    let text = reply.to_text().expect("a VFREEBUSY is written");
    let again = Component::parse(text.as_bytes(), &icalendar::Limits::DEFAULT)
        .expect("a VFREEBUSY reads back");
    assert_eq!(again, reply);
    let freebusy = again.components_named("VFREEBUSY").next().expect("one");
    assert_eq!(freebusy.properties_named("FREEBUSY").count(), periods.len());
}
