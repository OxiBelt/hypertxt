use alloc::string::ToString;
use alloc::vec::Vec;

use super::*;

fn parse(value: &str) -> CacheStatus {
    CacheStatus::parse(value.as_bytes()).unwrap()
}

#[test]
fn the_examples_of_rfc_9211_parse() {
    let status = parse("ExampleCache; hit; ttl=376");
    let [entry] = status.entries() else { panic!() };
    assert_eq!(entry.cache(), "ExampleCache");
    assert!(entry.hit);
    assert_eq!(entry.ttl, Some(376));

    let status = parse("ExampleCache; hit; ttl=-412");
    assert_eq!(status.entries()[0].ttl, Some(-412));

    let status = parse("ExampleCache; fwd=stale; fwd-status=304");
    let [entry] = status.entries() else { panic!() };
    assert!(!entry.hit);
    assert_eq!(entry.forward, Some(Forward::Stale));
    assert_eq!(entry.forward_status, Some(304));

    let status = parse("ExampleCache; fwd=uri-miss; collapsed=?0");
    assert_eq!(status.entries()[0].collapsed, Some(false));
    assert_eq!(status.entries()[0].forward, Some(Forward::UriMiss));

    let status = CacheStatus::parse_lines([
        &b"ReverseProxyCache; hit"[..],
        b"ForwardProxyCache; fwd=uri-miss; collapsed; stored",
        b"BrowserCache; fwd=uri-miss",
    ])
    .unwrap();
    let names: Vec<_> = status.entries().iter().map(Entry::cache).collect();
    assert_eq!(
        names,
        ["ReverseProxyCache", "ForwardProxyCache", "BrowserCache"]
    );
    assert_eq!(status.entries()[1].stored, Some(true));
    assert_eq!(status.entries()[1].collapsed, Some(true));

    let status = parse("OriginCache; hit; ttl=1100, \"CDN Company Here\"; hit; ttl=545");
    assert_eq!(status.entries()[1].cache(), "CDN Company Here");

    let status = parse("ExampleCache; hit; detail=MEMORY; key=\"/a\"");
    assert_eq!(
        status.entries()[0].detail,
        Some(Detail::Token(Token::new("MEMORY").unwrap()))
    );
    assert_eq!(status.entries()[0].key.as_deref(), Some("/a"));
}

#[test]
fn every_forward_reason_round_trips() {
    for reason in [
        "bypass",
        "method",
        "uri-miss",
        "vary-miss",
        "miss",
        "request",
        "stale",
        "partial",
        "later-reason",
    ] {
        let status = parse(&alloc::format!("c; fwd={reason}"));
        let forward = status.entries()[0].forward.clone().unwrap();
        assert_eq!(forward.as_str(), reason);
        assert_eq!(
            status.to_header_value().unwrap().as_bytes(),
            alloc::format!("c;fwd={reason}").as_bytes()
        );
    }
}

#[test]
fn malformed_parts_are_skipped() {
    // Members that do not name a cache with a String or a Token.
    let status = parse("1; hit, (a b); hit, ?1, good; hit");
    let [entry] = status.entries() else { panic!() };
    assert_eq!(entry.cache(), "good");
    // Parameters of the wrong type are ignored, unknown ones kept.
    let status = parse("c; hit=1; fwd=\"miss\"; ttl=1.5; fwd-status=42; stored=1; x-y=3");
    let [entry] = status.entries() else { panic!() };
    assert!(!entry.hit);
    assert_eq!(entry.forward, None);
    assert_eq!(entry.ttl, None);
    assert_eq!(entry.forward_status, None);
    assert_eq!(entry.stored, None);
    assert_eq!(entry.extensions.get("x-y"), Some(&BareItem::Integer(3)));
    assert_eq!(entry.to_header_value().unwrap().as_bytes(), b"c;x-y=3");
    // A field that is not a List fails.
    assert!(CacheStatus::parse(b"c; hit,").is_err());
    assert!(CacheStatus::parse(b"\"unterminated").is_err());
    assert_eq!(CacheStatus::parse(b"").unwrap().entries(), []);
}

#[test]
fn entries_are_written() {
    let mut entry = Entry::new("whitetext").unwrap();
    entry.hit = true;
    entry.ttl = Some(i64::MAX);
    entry.detail = Some(Detail::String("in memory".to_string()));
    assert_eq!(
        entry.to_header_value().unwrap().as_bytes(),
        b"whitetext;hit;ttl=999999999999999;detail=\"in memory\""
    );
    let mut entry = Entry::new("cache 1.example.com").unwrap();
    entry.forward = Some(Forward::Miss);
    entry.stored = Some(true);
    entry.collapsed = Some(false);
    entry.key = Some("http://example.com/".to_string());
    assert_eq!(
        entry.to_header_value().unwrap().as_bytes(),
        b"\"cache 1.example.com\";fwd=miss;stored;collapsed=?0;key=\"http://example.com/\""
    );
    // What cannot be written.
    assert!(Entry::new("caché").is_err());
    let mut entry = Entry::new("c").unwrap();
    entry.forward_status = Some(1000);
    assert!(entry.to_header_value().is_err());
    let mut entry = Entry::new("c").unwrap();
    entry.key = Some("\n".to_string());
    assert!(entry.to_header_value().is_err());
    assert!(CacheStatus::default().to_header_value().is_err());
}

#[test]
fn appending_keeps_the_members_before() {
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::CACHE_STATUS,
        HeaderValue::from_static("Origin; hit"),
    );
    let mut entry = Entry::new("Client").unwrap();
    entry.forward = Some(Forward::UriMiss);
    entry.append_to(&mut headers).unwrap();
    let status = CacheStatus::from_headers(&headers).unwrap();
    assert_eq!(status.entries().len(), 2);
    assert_eq!(status.entries()[1], entry);
    let mut combined = CacheStatus::default();
    combined.push(status.entries()[0].clone());
    combined.push(entry);
    assert_eq!(
        combined.to_header_value().unwrap().as_bytes(),
        b"Origin;hit, Client;fwd=uri-miss"
    );
}
