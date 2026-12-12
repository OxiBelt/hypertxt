use alloc::string::ToString;
use alloc::vec;

use super::*;
use crate::PathAndQuery;

fn query(content_types: &[&'static str]) -> RequestHead {
    let mut head = RequestHead::new(Method::QUERY, PathAndQuery::ROOT);
    for &value in content_types {
        head.headers
            .append(HeaderName::CONTENT_TYPE, HeaderValue::from_static(value));
    }
    head
}

#[test]
fn accept_query_of_rfc_10008() {
    // RFC 10008 §3.
    let field =
        AcceptQuery::parse(br#""application/jsonpath", application/sql;charset="UTF-8""#).unwrap();
    let ranges: Vec<_> = field
        .ranges()
        .iter()
        .map(|r| {
            (
                r.to_string(),
                r.params().map(|(n, v)| (n.into(), v.into())).collect(),
            )
        })
        .collect::<Vec<(String, Vec<(String, String)>)>>();
    assert_eq!(
        ranges,
        [
            ("application/jsonpath".into(), vec![]),
            (
                "application/sql".into(),
                vec![("charset".into(), "UTF-8".into())]
            ),
        ]
    );
    // Canonical form: Tokens where they fit.
    assert_eq!(
        field.to_header_value().unwrap().as_bytes(),
        b"application/jsonpath, application/sql;charset=UTF-8"
    );
}

#[test]
fn tokens_and_strings_mean_the_same() {
    let a = AcceptQuery::parse(b"text/csv;header=present, */*").unwrap();
    let b = AcceptQuery::parse(br#""text/csv";header="present", "*/*""#).unwrap();
    assert_eq!(a, b);
    // A leading digit needs a String.
    let digit = AcceptQuery::new(vec![MediaRange::parse("3gpp/x").unwrap()]);
    assert_eq!(digit.to_header_value().unwrap().as_bytes(), br#""3gpp/x""#);
    assert_eq!(
        AcceptQuery::parse(br#""3gpp/x""#).unwrap(),
        digit,
        "round trip"
    );
}

#[test]
fn several_lines_are_one_list() {
    let lines: [&[u8]; 2] = [b"application/sql", b"text/*"];
    let field = AcceptQuery::parse_lines(lines).unwrap();
    assert_eq!(field.ranges().len(), 2);
}

#[test]
fn invalid_fields() {
    for bad in [
        &b"application/sql;"[..],
        b"(application/sql)",
        b"1",
        b"?1",
        b"*/sql",
        b"application",
        b"\"a b/c\"",
        b"text/csv;header=1",
        b"text/csv;header=?1",
    ] {
        assert_eq!(AcceptQuery::parse(bad), Err(InvalidAcceptQuery), "{bad:?}");
    }
    assert!(AcceptQuery::default().to_header_value().is_err());
    // RFC 9651 §4.2.3.2: a repeated parameter key keeps the last value.
    let field = AcceptQuery::parse(b"text/csv;a=x;a=y").unwrap();
    assert_eq!(field.ranges()[0].params().collect::<Vec<_>>(), [("a", "y")]);
}

#[test]
fn content_type_is_required() {
    // RFC 10008 §2: no Content-Type, or one that does not parse, is 400.
    for (fields, error) in [
        (&[][..], QueryError::MissingContentType),
        (&["application/sql"; 2][..], QueryError::InvalidContentType),
        (&["sql"][..], QueryError::InvalidContentType),
        (&[""][..], QueryError::InvalidContentType),
        (&["*/*"][..], QueryError::InvalidContentType),
        (&["text/*"][..], QueryError::InvalidContentType),
        (&["*/plain"][..], QueryError::InvalidContentType),
    ] {
        let got = check_request(&query(fields), None).unwrap_err();
        assert_eq!(got, error, "{fields:?}");
        assert_eq!(got.status(), StatusCode::BAD_REQUEST);
    }
    let media_type = check_request(&query(&["Application/SQL; charset=utf-8"]), None).unwrap();
    assert_eq!(media_type.subtype(), "sql");
    // Only a whole `*` makes a range.
    let media_type = check_request(&query(&["text/*x"]), None).unwrap();
    assert_eq!(media_type.subtype(), "*x");
}

#[test]
fn quoted_parameter_values_may_hold_obs_text() {
    // RFC 9110 §5.6.4 allows obs-text in quoted strings; the value cannot
    // match an `Accept-Query` range, whose values are ASCII.
    let mut head = query(&[]);
    head.headers.append(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_bytes(b"text/plain; charset=\"\xff\"").unwrap(),
    );
    assert!(check_request(&head, None).is_ok());
    let accepted = AcceptQuery::parse(b"text/plain;charset=utf-8").unwrap();
    let error = check_request(&head, Some(&accepted)).unwrap_err();
    assert_eq!(error, QueryError::UnsupportedMediaType);
}

#[test]
fn unsupported_media_types_get_415() {
    let accepted = AcceptQuery::parse(b"application/sql;charset=utf-8, text/*").unwrap();
    for ok in ["application/sql; charset=UTF-8", "text/plain"] {
        assert!(
            check_request(&query(&[ok]), Some(&accepted)).is_ok(),
            "{ok}"
        );
    }
    for refused in ["application/sql", "application/json"] {
        let error = check_request(&query(&[refused]), Some(&accepted)).unwrap_err();
        assert_eq!(error, QueryError::UnsupportedMediaType);
        assert_eq!(error.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
}

#[test]
fn redirects() {
    // RFC 10008 §2.5.
    for code in [301, 302, 307, 308] {
        let status = StatusCode::from_u16(code).unwrap();
        assert_eq!(redirect_method(status), Some(Method::QUERY), "{code}");
    }
    assert_eq!(redirect_method(StatusCode::SEE_OTHER), Some(Method::GET));
    for code in [200, 300, 304, 305, 400] {
        assert_eq!(redirect_method(StatusCode::from_u16(code).unwrap()), None);
    }
}
