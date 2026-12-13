//! `header_fields`: the field parsers of the header-field modules of
//! `whitetext-core`: Structured Fields (RFC 9651), extended parameter values
//! (RFC 8187), `Content-Disposition` (RFC 6266), `Link` (RFC 8288),
//! `Accept-CH` (RFC 8942), `Deprecation` (RFC 9745) and `Sunset` (RFC
//! 8594).
//!
//! The whole input is given to every parser. What a parser accepts must
//! serialize to a valid field value that parses again to an equal value.

use whitetext_core::client_hints::AcceptCh;
use whitetext_core::content_disposition::{ContentDisposition, ParamValue};
use whitetext_core::date::HttpDate;
use whitetext_core::deprecation::Deprecation;
use whitetext_core::ext_value::{Charset, ExtValue};
use whitetext_core::link::{self, Link};
use whitetext_core::sf::{Dictionary, Item, List};
use whitetext_core::sunset::Sunset;

/// The `header_fields` fuzz target.
pub fn header_fields(data: &[u8]) {
    structured_fields(data);
    ext_value(data);
    content_disposition(data);
    links(data);
    accept_ch(data);
    deprecation(data);
    sunset(data);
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
    // Encoding always uses UTF-8 and keeps the value and language.
    let again = ExtValue::parse(value.encode().as_bytes()).unwrap();
    assert_eq!(again.charset(), Charset::Utf8);
    assert_eq!(again.value(), value.value());
    assert_eq!(again.language(), value.language());
}

fn content_disposition(data: &[u8]) {
    let Ok(cd) = ContentDisposition::parse(data) else {
        return;
    };
    let again = ContentDisposition::parse(cd.to_header_value().as_bytes()).unwrap();
    assert_eq!(again.disposition(), cd.disposition());
    assert_eq!(again.filename(), cd.filename());
    // Every parameter survives, as text and language; an extended value
    // is written in UTF-8 whatever its charset was.
    let params = |cd: &ContentDisposition| -> Vec<(String, String, Option<String>)> {
        cd.params()
            .map(|(name, v)| {
                let language = match v {
                    ParamValue::Ext(e) => e.language().map(String::from),
                    _ => None,
                };
                (String::from(name), String::from(v.as_str()), language)
            })
            .collect()
    };
    assert_eq!(params(&again), params(&cd));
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

fn sunset(data: &[u8]) {
    let Ok(s) = Sunset::parse_lines([data]) else {
        return;
    };
    // An IMF-fixdate of 29 bytes that reads back as the same date, also
    // relative to any time.
    let v = s.to_header_value();
    assert_eq!(v.as_bytes().len(), 29);
    assert_eq!(Sunset::parse_lines([v.as_bytes()]), Ok(s));
    assert_eq!(
        Sunset::parse_lines_at([v.as_bytes()], HttpDate::UNIX_EPOCH),
        Ok(s)
    );
    assert_eq!(HttpDate::parse(data.trim_ascii()).ok(), Some(s.date()));
}
