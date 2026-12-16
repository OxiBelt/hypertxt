//! RFC 9875: cache groups.

use alloc::string::String;
use alloc::vec::Vec;

use super::*;
use crate::{HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Uri};

const T0: i64 = 1_000_000_000;

fn at(secs: i64) -> HttpDate {
    HttpDate::from_unix_secs(T0 + secs).unwrap()
}

fn request(method: Method, uri: &str) -> RequestHead {
    RequestHead::from_uri(method, Uri::from_bytes(uri.as_bytes()).unwrap())
}

fn response(status: StatusCode, fields: &[(HeaderName, &'static str)]) -> ResponseHead {
    let mut head = ResponseHead::new(status);
    for (name, value) in fields {
        head.headers
            .append(name.clone(), HeaderValue::from_static(value));
    }
    head
}

fn names(groups: &[String]) -> Vec<&str> {
    groups.iter().map(String::as_str).collect()
}

const GROUPS: HeaderName = HeaderName::CACHE_GROUPS;
const INVALIDATION: HeaderName = HeaderName::CACHE_GROUP_INVALIDATION;

#[test]
fn groups_are_read() {
    let head = response(StatusCode::OK, &[(GROUPS, "\"scripts\"")]);
    assert_eq!(names(&groups(&head.headers)), ["scripts"]);
    // Members that are not Strings are skipped, parameters ignored,
    // repetitions kept once, and lines combined.
    let head = response(
        StatusCode::OK,
        &[
            (GROUPS, "\"a\";p=1, b, 1, (\"c\"), \"a\""),
            (GROUPS, "\"A\""),
        ],
    );
    assert_eq!(names(&groups(&head.headers)), ["a", "A"]);
    // A field that does not parse counts as absent.
    let head = response(StatusCode::OK, &[(GROUPS, "\"a\", \"b")]);
    assert!(groups(&head.headers).is_empty());
    assert!(groups(&HeaderMap::new()).is_empty());
}

#[test]
fn the_required_sizes_are_supported() {
    let member = "x".repeat(32);
    let value: Vec<String> = (0..32)
        .map(|i| alloc::format!("\"{}{i:02}\"", &member[..30]))
        .collect();
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers.append(
        GROUPS,
        HeaderValue::from_bytes(value.join(", ").as_bytes()).unwrap(),
    );
    let read = groups(&head.headers);
    assert_eq!(read.len(), 32);
    assert!(read.iter().all(|group| group.len() == 32));
}

#[test]
fn invalidations_come_from_unsafe_requests_only() {
    let options = CacheOptions::private();
    // RFC 9875 §3.
    let head = response(
        StatusCode::OK,
        &[(INVALIDATION, "\"eurovision-results\", \"australia\"")],
    );
    let post = request(Method::POST, "http://example.com/vote");
    assert_eq!(
        names(&group_invalidations(&options, &post, &head)),
        ["eurovision-results", "australia"]
    );
    for safe in [Method::GET, Method::HEAD, Method::QUERY] {
        let request = request(safe, "http://example.com/vote");
        assert!(group_invalidations(&options, &request, &head).is_empty());
    }
    let search = Method::from_bytes(b"SEARCH").unwrap();
    let options = options.safe_method(search.clone());
    let request = request(search, "http://example.com/vote");
    assert!(group_invalidations(&options, &request, &head).is_empty());
}

#[test]
fn a_group_is_a_string_and_an_origin() {
    let options = CacheOptions::private();
    let get = request(Method::GET, "http://example.com/app.js");
    let head = response(
        StatusCode::OK,
        &[
            (HeaderName::CACHE_CONTROL, "max-age=3600"),
            (GROUPS, "\"scripts\", \"all\""),
        ],
    );
    let policy = CachePolicy::new(&options, &get, &head, at(0), at(0));
    assert_eq!(names(policy.groups()), ["scripts", "all"]);
    let key = CacheKey::new(&get).unwrap();
    let origin = |uri: &str| CacheKey::new(&request(Method::POST, uri)).unwrap();
    let scripts = [String::from("scripts")];
    assert!(policy.in_groups(&key, &origin("http://example.com/vote"), &scripts));
    assert!(policy.in_groups(&key, &origin("http://EXAMPLE.com:80/x"), &scripts));
    // Case-sensitive, and per origin.
    let upper = [String::from("Scripts")];
    assert!(!policy.in_groups(&key, &origin("http://example.com/vote"), &upper));
    assert!(!policy.in_groups(&key, &origin("http://example.org/vote"), &scripts));
    assert!(!policy.in_groups(&key, &origin("http://example.com:8080/"), &scripts));
    assert!(!policy.in_groups(&key, &origin("https://example.com/"), &scripts));
    assert!(!policy.in_groups(&key, &origin("http://example.com/"), &[]));
}

#[test]
fn a_304_updates_the_groups() {
    let options = CacheOptions::private();
    let get = request(Method::GET, "http://example.com/a");
    let head = response(StatusCode::OK, &[(GROUPS, "\"old\"")]);
    let policy = CachePolicy::new(&options, &get, &head, at(0), at(0));
    let not_modified = response(StatusCode::NOT_MODIFIED, &[(GROUPS, "\"new\"")]);
    let Revalidation::NotModified(updated) =
        policy.after_revalidation(&get, &not_modified, at(1), at(1))
    else {
        panic!("not a 304 update");
    };
    assert_eq!(names(updated.groups()), ["new"]);
}

#[test]
fn groups_are_capped() {
    let mut value = String::new();
    for i in 0..(MAX_GROUPS + 10) {
        value.push_str(&alloc::format!("\"g{i}\", \"g{i}\", "));
    }
    value.push_str("\"last\"");
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::CACHE_GROUPS,
        HeaderValue::from_bytes(value.as_bytes()).unwrap(),
    );
    let read = groups(&headers);
    assert_eq!(read.len(), MAX_GROUPS);
    assert_eq!(read[0], "g0");
    assert_eq!(read[MAX_GROUPS - 1], alloc::format!("g{}", MAX_GROUPS - 1));
}
