use alloc::vec::Vec;

use super::*;

fn headers(lines: &[&'static str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for &line in lines {
        headers.append(HeaderName::INCREMENTAL, HeaderValue::from_static(line));
    }
    headers
}

#[test]
fn values() {
    // RFC 10036 §3.
    assert_eq!(from_headers(&headers(&["?1"])), Some(true));
    assert_eq!(from_headers(&headers(&["?0"])), Some(false));
    assert_eq!(from_headers(&headers(&[" ?1 "])), Some(true));
    // Unknown parameters are ignored.
    assert_eq!(from_headers(&headers(&["?1;future=x"])), Some(true));
    assert!(wants_incremental(&headers(&["?1"])));
    assert!(!wants_incremental(&headers(&["?0"])));
    assert!(!wants_incremental(&HeaderMap::new()));
}

#[test]
fn other_values_are_ignored() {
    for lines in [
        &[][..],
        &["1"],
        &["true"],
        &["\"?1\""],
        &["?2"],
        &["?1, ?1"],
        &["(?1)"],
        &[""],
        &["?1", "?1"],
    ] {
        assert_eq!(from_headers(&headers(lines)), None, "{lines:?}");
    }
}

#[test]
fn header_values() {
    for value in [true, false] {
        let mut map = HeaderMap::new();
        map.append(HeaderName::INCREMENTAL, header_value(value));
        assert_eq!(from_headers(&map), Some(value));
    }
    assert_eq!(header_value(true).as_bytes(), b"?1");
}

#[test]
fn refusals() {
    // RFC 10036 §4.1 and §4.2.
    let head = refusal("proxy.example", Refusal::Permanent).unwrap();
    assert_eq!(head.status, StatusCode::NOT_IMPLEMENTED);
    let fields: Vec<_> = head.headers.get_all(HeaderName::PROXY_STATUS).collect();
    assert_eq!(fields.len(), 1);
    assert_eq!(
        fields[0].as_bytes(),
        b"proxy.example;error=incremental_refused"
    );
    let head = refusal("10.0.0.1:8080", Refusal::Temporary).unwrap();
    assert_eq!(head.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        head.headers
            .get(HeaderName::PROXY_STATUS)
            .unwrap()
            .as_bytes(),
        b"\"10.0.0.1:8080\";error=connection_limit_reached"
    );
    for bad in ["", "caf\u{e9}", "a\nb"] {
        assert_eq!(
            refusal(bad, Refusal::Permanent),
            Err(InvalidProxyName),
            "{bad:?}"
        );
    }
}
