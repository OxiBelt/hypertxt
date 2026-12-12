//! `core_query`: the QUERY method's fields and checks in
//! `hypertxt_core::query` (RFC 10008).
//!
//! The input is a program: an `Accept-Query` field line, up to three
//! `Content-Type` field lines and a status code; the whole input is also
//! given to `MediaType::parse`. A media type that parses is a lowercase
//! `type/subtype` that is not a range, writes back to text that parses
//! equal and is in the ranges built from it; an `Accept-Query` field that
//! parses writes a field value that parses equal; `check_request` agrees
//! with parsing the `Content-Type` lines and with `AcceptQuery::accepts`;
//! and redirects repeat the QUERY except after 303.

use hypertxt_core::query::{
    AcceptQuery, MediaRange, MediaType, QueryError, check_request, redirect_method,
};
use hypertxt_core::sf::Key;
use hypertxt_core::{HeaderName, HeaderValue, Method, PathAndQuery, RequestHead, StatusCode};

use crate::input::Input;

/// The `core_query` fuzz target.
pub fn core_query(data: &[u8]) {
    media_type(data);
    let mut input = Input::new(data);
    let accepted = accept_query(input.short_field());
    let lines = (0..input.choose(4))
        .map(|_| input.short_field())
        .collect::<Vec<_>>();
    request(&lines, accepted.as_ref());
    redirect(input.u16());
}

fn media_type(data: &[u8]) {
    let Ok(media) = MediaType::parse(data) else {
        return;
    };
    for part in [media.type_(), media.subtype()] {
        assert!(!part.is_empty() && part != "*");
        assert!(!part.bytes().any(|b| b.is_ascii_uppercase()));
    }
    // Surrounding whitespace is not part of the value.
    let mut padded = b" \t".to_vec();
    padded.extend_from_slice(data);
    padded.extend_from_slice(b"\t ");
    assert_eq!(MediaType::parse(&padded).as_ref(), Ok(&media));
    // Written back with every value quoted, it parses equal.
    let text = write(&media);
    assert_eq!(MediaType::parse(text.as_bytes()).as_ref(), Ok(&media));
    // Every media type is in `*/*`, `type/*` and its own range; and in the
    // range of its first parameters, with `charset` in any case.
    for (type_, subtype) in [("*", "*"), (media.type_(), "*")] {
        assert!(MediaRange::new(type_, subtype).unwrap().matches(&media));
    }
    let mut own = MediaRange::new(media.type_(), media.subtype()).unwrap();
    assert!(own.matches(&media));
    for (name, _) in media.params() {
        let first = media.param(name).unwrap();
        let value = if name == "charset" {
            first.to_ascii_uppercase()
        } else {
            first.to_owned()
        };
        if Key::new(name).is_ok() && own.params().all(|(n, _)| n != name) {
            own = own.with_param(name, value).unwrap();
        }
    }
    assert!(own.matches(&media));
    assert!(AcceptQuery::new(vec![own]).accepts(&media));
    assert!(!AcceptQuery::default().accepts(&media));
}

/// `type/subtype; name="value"...`, quoting every value.
fn write(media: &MediaType) -> String {
    let mut text = format!("{}/{}", media.type_(), media.subtype());
    for (name, value) in media.params() {
        text.push_str("; ");
        text.push_str(name);
        text.push_str("=\"");
        for c in value.chars() {
            if c == '"' || c == '\\' {
                text.push('\\');
            }
            text.push(c);
        }
        text.push('"');
    }
    text
}

fn accept_query(line: &[u8]) -> Option<AcceptQuery> {
    let accepted = AcceptQuery::parse(line).ok()?;
    assert_eq!(AcceptQuery::parse_lines([line]).as_ref(), Ok(&accepted));
    for range in accepted.ranges() {
        assert!(range.type_() != "*" || range.subtype() == "*");
        for part in [range.type_(), range.subtype()] {
            assert!(!part.bytes().any(|b| b.is_ascii_uppercase()));
        }
        assert_eq!(
            MediaRange::parse(&range.to_string())
                .unwrap()
                .params()
                .len(),
            0
        );
    }
    match accepted.to_header_value() {
        Ok(value) => assert_eq!(AcceptQuery::parse(value.as_bytes()).as_ref(), Ok(&accepted)),
        // Only an empty field has no value.
        Err(_) => assert!(accepted.ranges().is_empty()),
    }
    Some(accepted)
}

fn request(lines: &[&[u8]], accepted: Option<&AcceptQuery>) {
    let mut head = RequestHead::new(Method::QUERY, PathAndQuery::from_bytes(b"/").unwrap());
    let mut values = Vec::new();
    for line in lines {
        let Ok(value) = HeaderValue::from_bytes(line) else {
            return;
        };
        head.headers.append(HeaderName::CONTENT_TYPE, value);
        values.push(*line);
    }
    let result = check_request(&head, accepted);
    let expected = match values.as_slice() {
        [] => Err(QueryError::MissingContentType),
        [value] => match MediaType::parse(value) {
            Ok(media) if accepted.is_some_and(|a| !a.accepts(&media)) => {
                Err(QueryError::UnsupportedMediaType)
            }
            Ok(media) => Ok(media),
            Err(_) => Err(QueryError::InvalidContentType),
        },
        _ => Err(QueryError::InvalidContentType),
    };
    assert_eq!(result, expected);
    if let Err(error) = result {
        let status = error.status();
        assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(
            status == StatusCode::UNSUPPORTED_MEDIA_TYPE,
            error == QueryError::UnsupportedMediaType
        );
    }
}

fn redirect(code: u16) {
    let Ok(status) = StatusCode::from_u16(code) else {
        return;
    };
    let expected = match code {
        301 | 302 | 307 | 308 => Some(Method::QUERY),
        303 => Some(Method::GET),
        _ => None,
    };
    assert_eq!(redirect_method(status), expected);
}
