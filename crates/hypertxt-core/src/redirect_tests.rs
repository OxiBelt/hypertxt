use super::*;
use crate::{HeaderValue, StatusCode};
use alloc::string::ToString;

fn response(status: u16, locations: &[&'static str]) -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
    for location in locations {
        head.headers
            .append(HeaderName::LOCATION, HeaderValue::from_static(location));
    }
    head
}

fn base() -> Reference {
    Reference::parse(b"http://example.com/a/b?q#frag").unwrap()
}

fn follow(status: u16, method: Method, location: &'static str) -> Redirect {
    Redirect::from_response(&base(), &method, &response(status, &[location]))
        .unwrap()
        .unwrap()
}

#[test]
fn methods() {
    for (status, method, next, keep) in [
        (301, Method::POST, Method::GET, false),
        (302, Method::POST, Method::GET, false),
        (301, Method::PUT, Method::PUT, true),
        (302, Method::DELETE, Method::DELETE, true),
        (303, Method::POST, Method::GET, false),
        (303, Method::PUT, Method::GET, false),
        (303, Method::HEAD, Method::HEAD, false),
        (303, Method::GET, Method::GET, false),
        (307, Method::POST, Method::POST, true),
        (308, Method::PUT, Method::PUT, true),
        (301, Method::GET, Method::GET, true),
    ] {
        let redirect = follow(status, method.clone(), "/x");
        assert_eq!(
            (redirect.method, redirect.keep_content),
            (next, keep),
            "{status} {method}"
        );
    }
}

#[test]
fn targets() {
    let redirect = follow(301, Method::GET, "c d/\u{e9}");
    assert_eq!(
        redirect.target.to_string(),
        "http://example.com/a/c%20d/%C3%A9#frag"
    );
    assert!(!redirect.cross_origin);
    let redirect = follow(302, Method::GET, "//EXAMPLE.com:80/x#new");
    assert_eq!(redirect.target.to_string(), "http://EXAMPLE.com:80/x#new");
    assert!(!redirect.cross_origin);
    for other in [
        "https://example.com/",
        "http://example.com:81/",
        "http://other/",
    ] {
        assert!(follow(307, Method::GET, other).cross_origin, "{other}");
    }
    for status in [200, 300, 304, 305, 306, 399] {
        let none = Redirect::from_response(&base(), &Method::GET, &response(status, &["/x"]));
        assert_eq!(none, None, "{status}");
    }
    assert_eq!(
        Redirect::from_response(&base(), &Method::GET, &response(301, &[])),
        None
    );
    for bad in [&["/a", "/b"][..], &["http://[x/"], &["1a:b"]] {
        let result = Redirect::from_response(&base(), &Method::GET, &response(301, bad));
        assert_eq!(result, Some(Err(InvalidLocation(()))), "{bad:?}");
    }
    // A relative base cannot resolve anything.
    let relative = Reference::parse(b"/a").unwrap();
    let result = Redirect::from_response(&relative, &Method::GET, &response(301, &["/x"]));
    assert_eq!(result, Some(Err(InvalidLocation(()))));
}

#[test]
fn applying() {
    let uri = Uri::from_bytes(b"http://example.com/a/b").unwrap();
    let mut head = RequestHead::from_uri(Method::POST, uri);
    for (name, value) in [
        (HeaderName::AUTHORIZATION, "Basic x"),
        (HeaderName::COOKIE, "a=b"),
        (HeaderName::HOST, "example.com"),
        (HeaderName::CONTENT_TYPE, "text/plain"),
        (HeaderName::CONTENT_LENGTH, "4"),
        (HeaderName::ACCEPT, "*/*"),
        (HeaderName::EXPECT, "100-continue"),
        (HeaderName::PROXY_AUTHORIZATION, "Basic y"),
        (HeaderName::from_static("content-digest"), "sha-256=:x:"),
    ] {
        head.headers.append(name, HeaderValue::from_static(value));
    }
    let base = request_target(&head).unwrap();
    assert_eq!(base.to_string(), "http://example.com/a/b");

    let mut same = head.clone();
    let redirect = Redirect::from_response(&base, &head.method, &response(307, &["/c"]))
        .unwrap()
        .unwrap();
    redirect.apply(&mut same).unwrap();
    assert_eq!(same.path.as_ref().unwrap().as_str(), "/c");
    assert_eq!(same.method, Method::POST);
    assert_eq!(same.headers.len(), head.headers.len());

    let mut other = head.clone();
    let redirect = Redirect::from_response(&base, &head.method, &response(303, &["http://o/"]))
        .unwrap()
        .unwrap();
    redirect.apply(&mut other).unwrap();
    assert_eq!(other.authority.as_ref().unwrap().as_str(), "o");
    assert_eq!(other.method, Method::GET);
    assert_eq!(other.headers.len(), 1);
    assert!(other.headers.contains(HeaderName::ACCEPT));

    // A target that cannot be requested leaves the head as it was.
    let mut kept = head.clone();
    let redirect = Redirect::from_response(&base, &head.method, &response(307, &["http://u@h/"]))
        .unwrap()
        .unwrap();
    assert!(redirect.apply(&mut kept).is_err());
    assert_eq!(kept, head);
    assert!(request_target(&RequestHead::new(Method::GET, crate::PathAndQuery::ROOT)).is_none());
}

#[test]
fn origins() {
    let r = |s: &str| Reference::parse(s.as_bytes()).unwrap();
    assert!(same_origin(&r("http://h/"), &r("HTTP://H:80/x")));
    assert!(same_origin(&r("https://h:443"), &r("https://h")));
    assert!(!same_origin(&r("http://h/"), &r("https://h/")));
    assert!(!same_origin(&r("foo://h/"), &r("foo://h:1/")));
    assert!(same_origin(&r("foo://h:1/"), &r("foo://h:1/")));
    assert!(!same_origin(&r("/a"), &r("/a")));
    assert!(!same_origin(&r("mailto:x"), &r("mailto:x")));
}
