use super::*;
use crate::sf::Key;
use alloc::string::ToString;

fn headers(lines: &[&'static str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for line in lines {
        headers.append(HeaderName::SEC_PURPOSE, HeaderValue::from_static(line));
    }
    headers
}

#[test]
fn reads_the_fetch_token() {
    let purpose = Purpose::from_headers(&headers(&["prefetch"])).unwrap();
    assert!(purpose.is_prefetch());
    assert_eq!(purpose.token(), "prefetch");
    assert!(purpose.params().is_empty());
    assert!(has_purpose(&headers(&["prefetch"])));
}

#[test]
fn reads_parameters() {
    let purpose =
        Purpose::from_headers(&headers(&["prefetch; prerender; anonymous-client-ip"])).unwrap();
    assert!(purpose.is_prefetch());
    assert!(purpose.has_param("prerender"));
    assert!(purpose.has_param("anonymous-client-ip"));
    assert!(!purpose.has_param("other"));
}

#[test]
fn other_tokens_are_purposes_too() {
    let purpose = Purpose::from_headers(&headers(&["preview"])).unwrap();
    assert!(!purpose.is_prefetch());
    assert_eq!(purpose.token(), "preview");
}

#[test]
fn ignores_values_that_are_not_tokens() {
    for value in [
        "\"prefetch\"",
        "?1",
        "1",
        "(prefetch)",
        "prefetch, prefetch",
        "",
        "pre fetch",
    ] {
        assert_eq!(Purpose::from_headers(&headers(&[value])), None, "{value:?}");
    }
    assert_eq!(Purpose::from_headers(&HeaderMap::new()), None);
    assert!(!has_purpose(&HeaderMap::new()));
}

#[test]
fn several_lines_are_one_value() {
    // Two lines make a list, which is not an Item.
    assert_eq!(
        Purpose::from_headers(&headers(&["prefetch", "prefetch"])),
        None
    );
}

#[test]
fn tokens_are_case_sensitive() {
    let purpose = Purpose::from_headers(&headers(&["Prefetch"])).unwrap();
    assert!(!purpose.is_prefetch());
}

#[test]
fn writes_and_marks() {
    let mut headers = headers(&["preview"]);
    mark_prefetch(&mut headers);
    assert_eq!(headers.get(HeaderName::SEC_PURPOSE).unwrap(), "prefetch");

    let mut purpose = Purpose::new(Token::new("prefetch").unwrap());
    purpose
        .params
        .insert(Key::new("prerender").unwrap(), BareItem::Boolean(true));
    assert_eq!(purpose.to_header_value().unwrap(), "prefetch;prerender");
    let mut headers = HeaderMap::new();
    purpose.apply(&mut headers).unwrap();
    assert_eq!(Purpose::from_headers(&headers), Some(purpose));
}

#[test]
fn the_declined_head() {
    let head = declined();
    assert_eq!(head.status.as_u16(), 419);
    assert_eq!(head.status.canonical_reason(), Some("Purpose Declined"));
    assert_eq!(head.status.to_string(), "419 Purpose Declined");
    assert_eq!(
        head.headers.get(HeaderName::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert!(discards_content(head.status));
    assert!(!discards_content(StatusCode::SERVICE_UNAVAILABLE));
}

#[test]
fn who_may_send_it() {
    assert!(Generator::Origin.may_send());
    assert!(Generator::Gateway.may_send());
    assert!(!Generator::Proxy.may_send());
}

#[cfg(feature = "cache")]
#[test]
fn not_reused_by_caches() {
    use crate::cache::{CacheOptions, CachePolicy};
    use crate::date::HttpDate;
    use crate::{Method, RequestHead, Uri};
    let at = |secs: i64| HttpDate::from_unix_secs(1_700_000_000 + secs).unwrap();
    let request = RequestHead::from_uri(
        Method::GET,
        Uri::from_bytes(b"http://example.com/next").unwrap(),
    );
    // Without freshness information, 419 is not heuristically cacheable.
    let mut bare = ResponseHead::new(StatusCode::PURPOSE_DECLINED);
    bare.headers.insert(
        HeaderName::LAST_MODIFIED,
        HeaderValue::from_static("Mon, 01 Jan 2024 00:00:00 GMT"),
    );
    let options = CacheOptions::private();
    let policy = CachePolicy::new(&options, &request, &bare, at(0), at(0));
    assert!(!policy.is_storable());
    // The head the module builds is not storable either.
    let policy = CachePolicy::new(&options, &request, &declined(), at(0), at(0));
    assert!(!policy.is_storable());
}
