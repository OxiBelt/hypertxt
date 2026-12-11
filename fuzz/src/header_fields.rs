//! `header_fields`: the field parsers of the header-field modules of
//! `hypertxt-core`: Structured Fields (RFC 9651), extended parameter values
//! (RFC 8187), `Content-Disposition` (RFC 6266), `Link` (RFC 8288),
//! `Accept-CH` (RFC 8942) and `Deprecation` (RFC 9745).
//!
//! The whole input is given to every parser. What a parser accepts must
//! serialize to a valid field value that parses again to an equal value.

use hypertxt_core::client_hints::AcceptCh;
use hypertxt_core::content_disposition::ContentDisposition;
use hypertxt_core::deprecation::Deprecation;
use hypertxt_core::ext_value::ExtValue;
use hypertxt_core::link::{self, Link};
use hypertxt_core::sf::{Dictionary, Item, List};

/// The `header_fields` fuzz target.
pub fn header_fields(data: &[u8]) {
    structured_fields(data);
    ext_value(data);
    content_disposition(data);
    links(data);
    accept_ch(data);
    deprecation(data);
}

fn structured_fields(data: &[u8]) {
    if let Ok(item) = Item::parse(data) {
        let text = item.serialize().unwrap();
        assert_eq!(Item::parse(text.as_bytes()).unwrap(), item);
        assert_eq!(item.to_header_value().unwrap(), text.as_str());
    }
    if let Ok(list) = List::parse(data) {
        let text = list.serialize().unwrap();
        assert_eq!(List::parse(text.as_bytes()).unwrap(), list);
        assert_eq!(list.to_header_value().is_ok(), !list.is_empty());
    }
    if let Ok(dict) = Dictionary::parse(data) {
        let text = dict.serialize().unwrap();
        assert_eq!(Dictionary::parse(text.as_bytes()).unwrap(), dict);
    }
}

fn ext_value(data: &[u8]) {
    let Ok(value) = ExtValue::parse(data) else {
        return;
    };
    // Encoding always uses UTF-8, so only the value and language survive.
    let again = ExtValue::parse(value.encode().as_bytes()).unwrap();
    assert_eq!(again.value(), value.value());
    assert_eq!(
        again.language().map(str::to_ascii_lowercase),
        value.language().map(str::to_ascii_lowercase)
    );
}

fn content_disposition(data: &[u8]) {
    let Ok(cd) = ContentDisposition::parse(data) else {
        return;
    };
    let again = ContentDisposition::parse(cd.to_header_value().as_bytes()).unwrap();
    assert_eq!(again.disposition(), cd.disposition());
    assert_eq!(again.filename(), cd.filename());
    if let Some(name) = cd.safe_filename() {
        assert!(!name.is_empty() && name != "." && name != "..");
        assert!(!name.contains(['/', '\\', ':', '\0']), "{name:?}");
        assert!(!name.chars().any(char::is_control), "{name:?}");
    }
}

fn links(data: &[u8]) {
    let parsed = Link::parse(data);
    let value = link::to_header_value(&parsed);
    assert_eq!(Link::parse(value.as_bytes()), parsed);
}

fn accept_ch(data: &[u8]) {
    let Ok(accept) = AcceptCh::parse_lines([data]) else {
        return;
    };
    match accept.to_header_value() {
        Some(v) => assert_eq!(AcceptCh::parse_lines([v.as_bytes()]).unwrap(), accept),
        None => assert!(accept.is_empty()),
    }
}

fn deprecation(data: &[u8]) {
    let Ok(d) = Deprecation::parse_lines([data]) else {
        return;
    };
    let v = d.to_header_value();
    assert_eq!(Deprecation::parse_lines([v.as_bytes()]).unwrap(), d);
    assert_eq!(Deprecation::new(d.date()), Ok(d));
}
