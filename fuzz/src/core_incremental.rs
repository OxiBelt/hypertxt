//! `core_incremental`: the `Incremental` field and the refusals of
//! `whitetext_core::incremental` (RFC 10036).
//!
//! The input is a program: up to three `Incremental` field lines, then an
//! intermediary name. The field is read as `Some` exactly when its lines
//! parse together as a Structured Field Item with a Boolean, whatever its
//! parameters, and `wants_incremental` agrees; the values written read
//! back. A refusal succeeds exactly for a non-empty printable ASCII name,
//! with status 501 or 429 and a `Proxy-Status` field that names the
//! intermediary with the matching error type.

use whitetext_core::incremental::{
    CONNECTION_LIMIT_REACHED, INCREMENTAL_REFUSED, Refusal, from_headers, header_value, refusal,
    wants_incremental,
};
use whitetext_core::sf::{BareItem, Item, List, ListEntry};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue, StatusCode};

use crate::input::Input;

/// The `core_incremental` fuzz target.
pub fn core_incremental(data: &[u8]) {
    let mut input = Input::new(data);
    let lines = (0..input.choose(4))
        .map(|_| input.short_field())
        .collect::<Vec<_>>();
    field(&lines);
    for incremental in [false, true] {
        let mut headers = HeaderMap::new();
        headers.insert(HeaderName::INCREMENTAL, header_value(incremental));
        assert_eq!(from_headers(&headers), Some(incremental));
    }
    let name = input.rest();
    if let Ok(name) = core::str::from_utf8(name) {
        refused(name, Refusal::Permanent);
        refused(name, Refusal::Temporary);
    }
}

fn field(lines: &[&[u8]]) {
    let mut headers = HeaderMap::new();
    for line in lines {
        let Ok(value) = HeaderValue::from_bytes(line) else {
            return;
        };
        headers.append(HeaderName::INCREMENTAL, value);
    }
    let expected = if lines.is_empty() {
        None
    } else {
        Item::parse_lines(lines.iter().copied())
            .ok()
            .and_then(|item| item.bare_item.as_boolean())
    };
    assert_eq!(from_headers(&headers), expected);
    assert_eq!(wants_incremental(&headers), expected == Some(true));
}

fn refused(name: &str, kind: Refusal) {
    let printable = !name.is_empty() && name.bytes().all(|b| (b' '..=b'~').contains(&b));
    let Ok(head) = refusal(name, kind) else {
        assert!(!printable);
        return;
    };
    assert!(printable);
    let (status, error_type) = match kind {
        Refusal::Permanent => (StatusCode::NOT_IMPLEMENTED, INCREMENTAL_REFUSED),
        Refusal::Temporary => (StatusCode::TOO_MANY_REQUESTS, CONNECTION_LIMIT_REACHED),
    };
    assert_eq!(head.status, status);
    assert_eq!((kind.status(), kind.error_type()), (status, error_type));
    let mut values = head.headers.get_all(HeaderName::PROXY_STATUS);
    let value = values.next().unwrap();
    assert!(values.next().is_none());
    let list = List::parse(value.as_bytes()).unwrap();
    let [ListEntry::Item(item)] = list.0.as_slice() else {
        panic!("Proxy-Status is not one Item: {list:?}");
    };
    let named = match &item.bare_item {
        BareItem::Token(token) => token.as_str(),
        BareItem::String(string) => string.as_str(),
        other => panic!("intermediary named by {other:?}"),
    };
    assert_eq!(named, name);
    let error = item.params.get("error").and_then(BareItem::as_token);
    assert_eq!(error.map(|token| token.as_str()), Some(error_type));
}
