use alloc::vec;
use alloc::vec::Vec;

use super::*;

fn media(s: &str) -> MediaType {
    MediaType::parse(s.as_bytes()).unwrap()
}

fn q(weight: Weight) -> u16 {
    weight.thousandths()
}

#[test]
fn accept_example_of_rfc_9110() {
    // RFC 9110 §12.5.1.
    let accept = Accept::parse(
        b"text/*;q=0.3, text/plain;q=0.7, text/plain;format=flowed, text/plain;format=fixed;q=0.4, */*;q=0.5",
    )
    .unwrap();
    assert_eq!(q(accept.quality(&media("text/plain;format=flowed"))), 1000);
    assert_eq!(q(accept.quality(&media("text/plain"))), 700);
    assert_eq!(q(accept.quality(&media("text/html"))), 300);
    assert_eq!(q(accept.quality(&media("image/jpeg"))), 500);
    assert_eq!(q(accept.quality(&media("text/plain;format=fixed"))), 400);
    assert_eq!(q(accept.quality(&media("text/html;level=3"))), 300);
}

#[test]
fn media_range_parts() {
    let accept = Accept::parse(b"Text/HTML ; Level=1 ; q=0.5 ; ext=x").unwrap();
    let [range] = accept.ranges() else {
        panic!("one range")
    };
    assert_eq!(range.type_(), "text");
    assert_eq!(range.subtype(), "html");
    // The parameter after `q` is not part of the range.
    assert_eq!(range.params().len(), 1);
    assert_eq!(range.params().get("level").unwrap().as_bytes(), b"1");
    assert_eq!(q(range.weight()), 500);
    assert!(range.matches(&media("text/html;level=1")));
    assert!(range.matches(&media("text/html;LEVEL=1;charset=utf-8")));
    assert!(!range.matches(&media("text/html")));
    assert!(!range.matches(&media("text/html;level=2")));
    assert!(!range.matches(&media("text/plain;level=1")));
}

#[test]
fn concrete_types_beat_parameters() {
    // A concrete subtype is more specific than any number of parameters.
    let accept = Accept::parse(b"text/*;a=1;b=1;q=0.1, text/html;q=0.5").unwrap();
    assert_eq!(q(accept.quality(&media("text/html;a=1;b=1"))), 500);
    let accept = Accept::parse(b"*/*;charset=utf-8;q=0.1, text/*;q=0.5").unwrap();
    assert_eq!(q(accept.quality(&media("text/plain;charset=utf-8"))), 500);
}

#[test]
fn many_parameters_parse_in_linear_time() {
    // A 64 KiB head full of parameters: quadratic work would take seconds.
    let mut value = b"a/b".to_vec();
    let mut i = 0;
    while value.len() < 64 * 1024 {
        value.extend_from_slice(alloc::format!(";p{i}=1").as_bytes());
        i += 1;
    }
    let accept = Accept::parse(&value).unwrap();
    assert_eq!(accept.ranges()[0].params().len(), i);
    value.extend_from_slice(b";p0=2");
    assert_eq!(Accept::parse(&value), Err(InvalidField));
}

#[test]
fn empty_fields_state_no_preference() {
    let html = media("text/html");
    assert_eq!(q(Accept::parse(b"").unwrap().quality(&html)), 1000);
    assert_eq!(Accept::parse(b" , ,").unwrap().best(&[html]), Some(0));
    assert_eq!(q(AcceptCharset::parse(b"").unwrap().quality("utf-8")), 1000);
    assert_eq!(q(AcceptLanguage::parse(b"").unwrap().quality("ko")), 1000);
}

#[test]
fn accept_parameter_values_ignore_case() {
    let accept = Accept::parse(b"text/plain;charset=UTF-8;q=0.2").unwrap();
    assert_eq!(q(accept.quality(&media("text/plain;charset=utf-8"))), 200);
}

#[test]
fn accept_refuses_malformed() {
    for value in [
        &b"*/html"[..],
        b"text",
        b"text/",
        b"text/html;q=2",
        b"text/html;q=0.1234",
        b"text/html;q",
        b"text/html text/plain",
        b"text/html;;q=x",
        b"text/html;level=1;LEVEL=2",
    ] {
        assert_eq!(Accept::parse(value), Err(InvalidField), "{value:?}");
    }
}

#[test]
fn accept_lists() {
    let accept = Accept::parse(b" , text/html ,, application/json ,").unwrap();
    assert_eq!(accept.ranges().len(), 2);
    let accept = Accept::parse_lines([&b"text/html;q=0.1"[..], b"application/json"]).unwrap();
    assert_eq!(accept.ranges().len(), 2);
    assert_eq!(Accept::parse(b"").unwrap().ranges().len(), 0);
    let accept = Accept::parse(b"text/html").unwrap();
    assert_eq!(accept.best(&[] as &[MediaType]), None);
}

#[test]
fn accept_best() {
    let available = [media("application/json"), media("text/html")];
    let accept = Accept::parse(b"text/html, application/json;q=0.9").unwrap();
    assert_eq!(accept.best(&available), Some(1));
    // Ties go to the server's order.
    let accept = Accept::parse(b"*/*").unwrap();
    assert_eq!(accept.best(&available), Some(0));
    // q=0 excludes.
    let accept = Accept::parse(b"*/*, application/json;q=0").unwrap();
    assert_eq!(accept.best(&available), Some(1));
    let accept = Accept::parse(b"image/*").unwrap();
    assert_eq!(accept.best(&available), None);
    assert_eq!(accept.best(&[]), None);
    let accept = Accept::parse(b"text/html;q=0.5;level=1").unwrap();
    assert_eq!(q(accept.quality(&media("text/html"))), 500);
}

#[test]
fn accept_from_headers() {
    let mut headers = HeaderMap::new();
    assert!(Accept::from_headers(&headers).is_none());
    headers.append(HeaderName::ACCEPT, HeaderValue::from_static("text/html"));
    headers.append(
        HeaderName::ACCEPT,
        HeaderValue::from_static("image/png;q=0.5"),
    );
    let accept = Accept::from_headers(&headers).unwrap().unwrap();
    assert_eq!(accept.ranges().len(), 2);
    headers.append(HeaderName::ACCEPT, HeaderValue::from_static("*/x"));
    assert_eq!(Accept::from_headers(&headers), Some(Err(InvalidField)));
}

#[test]
fn accept_charset() {
    let accept = AcceptCharset::parse(b"iso-8859-5, Unicode-1-1;q=0.8").unwrap();
    assert_eq!(q(accept.quality("ISO-8859-5")), 1000);
    assert_eq!(q(accept.quality("unicode-1-1")), 800);
    assert_eq!(q(accept.quality("utf-8")), 0);
    let accept = AcceptCharset::parse(b"utf-8, *;q=0.1").unwrap();
    assert_eq!(q(accept.quality("latin1")), 100);
    assert_eq!(accept.best(&["latin1", "UTF-8"]), Some(1));
    assert_eq!(accept.preferences()[0].value(), "utf-8");
}

#[test]
fn accept_encoding_identity() {
    let accept = AcceptEncoding::parse(b"gzip;q=1.0, identity; q=0.5, *;q=0").unwrap();
    assert_eq!(q(accept.quality("gzip")), 1000);
    assert_eq!(q(accept.quality("identity")), 500);
    assert_eq!(q(accept.quality("br")), 0);
    // `identity` is acceptable unless excluded.
    let accept = AcceptEncoding::parse(b"gzip").unwrap();
    assert_eq!(q(accept.quality("identity")), 1000);
    assert_eq!(q(accept.quality("Identity")), 1000);
    let accept = AcceptEncoding::parse(b"").unwrap();
    assert_eq!(q(accept.quality("identity")), 1000);
    assert_eq!(q(accept.quality("gzip")), 0);
    let accept = AcceptEncoding::parse(b"gzip, *;q=0").unwrap();
    assert_eq!(q(accept.quality("identity")), 0);
    let accept = AcceptEncoding::parse(b"identity;q=0").unwrap();
    assert_eq!(accept.best(&["identity"]), None);
    let available = vec![String::from("br"), "gzip".into()];
    let accept = AcceptEncoding::parse(b"x-gzip;q=0.5, br;q=0.4").unwrap();
    assert_eq!(accept.best(&available), Some(1));
    let accept = AcceptEncoding::parse(b"gzip, X-Compress;q=0.2").unwrap();
    assert_eq!(q(accept.quality("x-gzip")), 1000);
    assert_eq!(q(accept.quality("compress")), 200);
    assert!(same_coding("X-GZIP", "gzip"));
    assert!(!same_coding("gzip", "x-compress"));
}

#[test]
fn accept_language_basic_filtering() {
    let accept = AcceptLanguage::parse(b"da, en-gb;q=0.8, en;q=0.7").unwrap();
    assert_eq!(q(accept.quality("da")), 1000);
    assert_eq!(q(accept.quality("en-GB")), 800);
    assert_eq!(q(accept.quality("en-gb-oxendict")), 800);
    assert_eq!(q(accept.quality("en-US")), 700);
    assert_eq!(q(accept.quality("en")), 700);
    // A prefix must end at a subtag boundary.
    assert_eq!(q(accept.quality("eng")), 0);
    assert_eq!(q(accept.quality("fr")), 0);
    assert_eq!(accept.best(&["fr", "en-US", "da-DK"]), Some(2));

    let accept = AcceptLanguage::parse(b"*;q=0.1, fr").unwrap();
    assert_eq!(q(accept.quality("fr-CA")), 1000);
    assert_eq!(q(accept.quality("de")), 100);
}

#[test]
fn accept_language_refuses_malformed() {
    for value in [
        &b"en_US"[..],
        b"toolonglang",
        b"en-",
        b"-en",
        b"en-toolongsub",
        b"1en",
        b"en;level=1",
        b"en;q=0.5;q=0.4",
        b"en fr",
    ] {
        assert_eq!(AcceptLanguage::parse(value), Err(InvalidField), "{value:?}");
    }
    assert!(AcceptLanguage::parse(b"zh-Hant-TW, x-private, *").is_ok());
}

#[test]
fn preferences_from_headers() {
    let mut headers = HeaderMap::new();
    assert!(AcceptLanguage::from_headers(&headers).is_none());
    headers.append(HeaderName::ACCEPT_LANGUAGE, HeaderValue::from_static("ko"));
    headers.append(
        HeaderName::ACCEPT_LANGUAGE,
        HeaderValue::from_static("en;q=0.5"),
    );
    let accept = AcceptLanguage::from_headers(&headers).unwrap().unwrap();
    let values: Vec<_> = accept.preferences().iter().map(Preference::value).collect();
    assert_eq!(values, vec!["ko", "en"]);
    headers.append(
        HeaderName::ACCEPT_ENCODING,
        HeaderValue::from_static("gzip;level=1"),
    );
    assert_eq!(
        AcceptEncoding::from_headers(&headers),
        Some(Err(InvalidField))
    );
}

#[test]
fn vary() {
    let mut headers = HeaderMap::new();
    add_vary(&mut headers, &HeaderName::ACCEPT);
    add_vary(&mut headers, &HeaderName::ACCEPT);
    add_vary(&mut headers, &HeaderName::ACCEPT_LANGUAGE);
    let values: Vec<_> = headers
        .get_all(HeaderName::VARY)
        .map(HeaderValue::as_bytes)
        .collect();
    assert_eq!(values, vec![&b"accept"[..], b"accept-language"]);

    let mut headers = HeaderMap::new();
    headers.append(HeaderName::VARY, HeaderValue::from_static("Origin, ACCEPT"));
    add_vary(&mut headers, &HeaderName::ACCEPT);
    assert_eq!(headers.get_all(HeaderName::VARY).count(), 1);

    let mut headers = HeaderMap::new();
    headers.append(HeaderName::VARY, HeaderValue::from_static("*"));
    add_vary(&mut headers, &HeaderName::ACCEPT);
    assert_eq!(headers.get_all(HeaderName::VARY).count(), 1);
}
