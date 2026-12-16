//! `core_memento`: Memento (RFC 7089) in `whitetext_core::memento`.
//!
//! The input is a program: a TimeMap body, an `Accept-Datetime` value,
//! then `Link` field lines of a response. A datetime parses exactly when
//! it is written back unchanged; a TimeMap that parses writes text that
//! parses equal, and the Memento it selects is one of the closest; a
//! TimeGate answers `302` to the selected Memento, `400` to an invalid
//! datetime or `404` without Mementos, always varying on
//! `Accept-Datetime`; a Memento's fields carry its datetime; the links
//! read from a response carry valid datetimes.

use whitetext_core::memento::{
    self, Links, TimeMap, accept_datetime, memento_datetime, parse_datetime, timegate_redirect,
};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue, StatusCode};

use crate::input::Input;

/// The `core_memento` fuzz target.
pub fn core_memento(data: &[u8]) {
    let mut input = Input::new(data);
    let body = input.field();
    let datetime = input.short_field();
    let link = input.rest();

    if let Ok(parsed) = parse_datetime(datetime) {
        assert_eq!(parsed.to_header_value().as_bytes(), datetime);
    }
    let mut request = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_bytes(datetime) {
        request.insert(HeaderName::ACCEPT_DATETIME, value);
    }
    if let Ok(map) = TimeMap::parse(body) {
        timemap(&map, &request);
    }

    let mut response = HeaderMap::new();
    for line in link.split(|&b| b == b'\n') {
        if let Ok(value) = HeaderValue::from_bytes(line) {
            response.append(HeaderName::LINK, value);
        }
    }
    let links = Links::from_headers(&response);
    assert_eq!(links.datetime, None);
    for one in &links.mementos {
        let text = one.datetime().to_header_value();
        assert_eq!(parse_datetime(text.as_bytes()), Ok(one.datetime()));
    }
}

fn timemap(map: &TimeMap, request: &HeaderMap) {
    let text = map.serialize(Some("/timemap"));
    assert_eq!(TimeMap::parse(text.as_bytes()).as_ref(), Ok(map));
    let mementos = map.mementos();
    for pair in mementos.windows(2) {
        assert!(pair[0].datetime() <= pair[1].datetime());
    }

    let asked = accept_datetime(request);
    let head = timegate_redirect(request, map, Some("/timemap"));
    assert_eq!(
        head.headers
            .get(HeaderName::VARY)
            .map(HeaderValue::as_bytes),
        Some(&b"accept-datetime"[..])
    );
    match asked {
        Some(Err(_)) => assert_eq!(head.status, StatusCode::BAD_REQUEST),
        _ if mementos.is_empty() => assert_eq!(head.status, StatusCode::NOT_FOUND),
        _ => {
            assert_eq!(head.status, StatusCode::FOUND);
            let datetime = asked.and_then(Result::ok);
            let chosen = map.select(datetime).unwrap();
            if let Some(datetime) = datetime {
                let distance = |i: usize| {
                    mementos[i]
                        .datetime()
                        .unix_secs()
                        .abs_diff(datetime.unix_secs())
                };
                assert!((0..mementos.len()).all(|i| distance(chosen) <= distance(i)));
            } else {
                assert_eq!(chosen, mementos.len() - 1);
            }
            let location = head.headers.get(HeaderName::LOCATION).unwrap();
            assert_eq!(location.as_bytes(), mementos[chosen].uri().as_bytes());
        }
    }

    let mut fields = HeaderMap::new();
    memento::memento_fields(&mut fields, map, 0, Some("/timegate"), Some("/timemap"));
    match mementos.first() {
        Some(first) => {
            assert_eq!(memento_datetime(&fields), Some(Ok(first.datetime())));
            let links = Links::from_headers(&fields);
            assert_eq!(links.original.as_deref(), Some(map.original()));
            assert_eq!(links.datetime, Some(first.datetime()));
        }
        None => assert!(fields.is_empty()),
    }
}
