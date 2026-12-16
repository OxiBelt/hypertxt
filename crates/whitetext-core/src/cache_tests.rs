use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::{HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Uri};

const T0: i64 = 1_000_000_000;

fn at(secs: i64) -> HttpDate {
    HttpDate::from_unix_secs(T0 + secs).unwrap()
}

fn get(uri: &str) -> RequestHead {
    RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap())
}

fn request(fields: &[(HeaderName, &'static str)]) -> RequestHead {
    let mut head = get("http://example.com/a");
    for (name, value) in fields {
        head.headers
            .append(name.clone(), HeaderValue::from_static(value));
    }
    head
}

fn response(status: u16, fields: &[(HeaderName, &'static str)]) -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
    for (name, value) in fields {
        head.headers
            .append(name.clone(), HeaderValue::from_static(value));
    }
    head
}

fn policy(options: &CacheOptions, req: &RequestHead, res: &ResponseHead) -> CachePolicy {
    CachePolicy::new(options, req, res, at(0), at(0))
}

const CC: HeaderName = HeaderName::CACHE_CONTROL;

#[test]
fn delta_seconds() {
    assert_eq!(parse_delta_seconds(b"0"), Ok(0));
    assert_eq!(parse_delta_seconds(b"0086400"), Ok(86_400));
    assert_eq!(parse_delta_seconds(b"2147483647"), Ok(2_147_483_647));
    assert_eq!(parse_delta_seconds(b"2147483648"), Ok(MAX_DELTA_SECONDS));
    assert_eq!(
        parse_delta_seconds(b"99999999999999999999999999"),
        Ok(MAX_DELTA_SECONDS)
    );
    for bad in [&b""[..], b"-1", b"1.5", b" 1", b"0x10"] {
        assert!(parse_delta_seconds(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn dates_ignore_case() {
    let now = at(0);
    let expected = HttpDate::parse(b"Sun, 06 Nov 1994 08:49:37 GMT").unwrap();
    for text in [
        &b"Sun, 06 Nov 1994 08:49:37 GMT"[..],
        b"SUN, 06 NOV 1994 08:49:37 gmt",
        b"sunday, 06-nov-94 08:49:37 Gmt",
        b"sun nov  6 08:49:37 1994",
        b" Sun, 06 Nov 1994 08:49:37 GMT ",
    ] {
        assert_eq!(parse_date(text, now), Some(expected), "{text:?}");
    }
    assert_eq!(parse_date(b"0", now), None);
    assert_eq!(parse_date(b"Sun, 06 Nov 1994 08:49:37 PST", now), None);
}

#[test]
fn age_field() {
    let mut headers = HeaderMap::new();
    assert_eq!(age(&headers), None);
    headers.append(HeaderName::AGE, HeaderValue::from_static("15, 30"));
    assert_eq!(age(&headers), Some(15));
    headers.insert(HeaderName::AGE, HeaderValue::from_static("-1"));
    assert_eq!(age(&headers), None);
}

#[test]
fn cache_control_parsing() {
    let control = CacheControl::parse_lines([
        &b"Max-Age=60, no-cache=\"Set-Cookie, X-Foo\""[..],
        b" private , community=\"UCI\",, s-maxage=\"30\"",
    ])
    .unwrap();
    assert_eq!(control.directives().len(), 5);
    assert_eq!(control.max_age(), Some(Ok(60)));
    assert_eq!(control.s_maxage(), Some(Ok(30)));
    assert_eq!(
        control.no_cache(),
        Some(FieldNames::Listed(vec![
            HeaderName::from_static("set-cookie"),
            HeaderName::from_static("x-foo")
        ]))
    );
    assert_eq!(control.private(), Some(FieldNames::All));
    assert_eq!(
        control.get("COMMUNITY").unwrap().argument(),
        Some(&b"UCI"[..])
    );
    assert_eq!(control.min_fresh(), None);
    assert_eq!(
        control.to_string(),
        "max-age=60, no-cache=\"Set-Cookie, X-Foo\", private, community=UCI, s-maxage=30"
    );

    let control = CacheControl::parse(b"max-age=1.5, max-stale, min-fresh").unwrap();
    assert!(control.max_age().unwrap().is_err());
    assert_eq!(control.max_stale(), Some(Ok(None)));
    assert!(control.min_fresh().unwrap().is_err());
    // The first occurrence counts.
    let control = CacheControl::parse(b"max-age=5, max-age=10").unwrap();
    assert_eq!(control.max_age(), Some(Ok(5)));

    for bad in [&b"max-age=\"5"[..], b"=5", b"a b", b"a=", b"a;b"] {
        assert!(CacheControl::parse(bad).is_err(), "{bad:?}");
    }
    assert!(CacheControl::parse(b"").unwrap().is_empty());

    let built = CacheControl::new()
        .with(Directive::new("no-cache", Some(b"ETag")).unwrap())
        .with(Directive::new("Max-Age", Some(b"0")).unwrap());
    assert_eq!(
        built.to_header_value().as_bytes(),
        b"no-cache=\"ETag\", max-age=0"
    );
    assert!(Directive::new("a b", None).is_err());
    assert!(Directive::new("a", Some(b"\n")).is_err());
}

#[test]
fn storable() {
    let private = CacheOptions::private();
    let shared = CacheOptions::shared();
    let req = request(&[]);
    let storable = |options: &CacheOptions, req: &RequestHead, res: ResponseHead| {
        policy(options, req, &res).is_storable()
    };
    // Heuristically cacheable without directives.
    assert!(storable(&private, &req, response(200, &[])));
    assert!(storable(&private, &req, response(404, &[])));
    // Not heuristically cacheable: only with explicit freshness.
    assert!(!storable(&private, &req, response(302, &[])));
    assert!(storable(
        &private,
        &req,
        response(302, &[(CC, "max-age=5")])
    ));
    assert!(storable(
        &private,
        &req,
        response(500, &[(HeaderName::EXPIRES, "0")])
    ));
    // Not understood, and not final.
    assert!(!storable(
        &private,
        &req,
        response(206, &[(CC, "max-age=5")])
    ));
    assert!(!storable(
        &private,
        &req,
        response(304, &[(CC, "max-age=5")])
    ));
    assert!(!storable(&private, &req, response(100, &[])));
    // no-store, and must-understand overriding it.
    assert!(!storable(
        &private,
        &req,
        response(200, &[(CC, "no-store")])
    ));
    assert!(storable(
        &private,
        &req,
        response(200, &[(CC, "no-store, must-understand")])
    ));
    assert!(!storable(
        &private,
        &req,
        response(299, &[(CC, "max-age=5, must-understand")])
    ));
    // 226 (IM Used): never, since the cache knows no instance
    // manipulation (RFC 3229 §10.6), and `im` does not lift `no-store`.
    for control in [
        "max-age=60",
        "public, max-age=60",
        "max-age=60, must-understand",
        "no-store, im, max-age=30",
    ] {
        let mut res = ResponseHead::new(StatusCode::IM_USED);
        res.headers.append(CC, HeaderValue::from_static(control));
        assert!(!storable(&private, &req, res.clone()), "{control}");
        assert!(!storable(&shared, &req, res), "{control}");
    }
    // private.
    assert!(storable(&private, &req, response(302, &[(CC, "private")])));
    assert!(!storable(&shared, &req, response(200, &[(CC, "private")])));
    assert!(!storable(
        &shared,
        &req,
        response(200, &[(CC, "private=\"x\"")])
    ));
    // s-maxage only counts for shared caches.
    assert!(storable(
        &shared,
        &req,
        response(302, &[(CC, "s-maxage=5")])
    ));
    assert!(!storable(
        &private,
        &req,
        response(302, &[(CC, "s-maxage=5")])
    ));
    // Authorization in a shared cache.
    let authorized = request(&[(HeaderName::AUTHORIZATION, "Basic eDp5")]);
    assert!(!storable(&shared, &authorized, response(200, &[])));
    assert!(storable(&private, &authorized, response(200, &[])));
    for directive in ["public", "must-revalidate", "s-maxage=5"] {
        let mut res = response(200, &[]);
        res.headers
            .append(CC, HeaderValue::from_bytes(directive.as_bytes()).unwrap());
        assert!(storable(&shared, &authorized, res), "{directive}");
    }
    // The method, request no-store, Vary: *, a malformed Cache-Control.
    let post = RequestHead::from_uri(
        Method::POST,
        Uri::from_bytes(b"http://example.com/a").unwrap(),
    );
    assert!(!storable(
        &private,
        &post,
        response(200, &[(CC, "max-age=5")])
    ));
    let query = Method::from_bytes(b"QUERY").unwrap();
    let mut q = post.clone();
    q.method = query.clone();
    assert!(storable(
        &private.clone().method(query),
        &q,
        response(200, &[(CC, "max-age=5")])
    ));
    let no_store = request(&[(CC, "no-store")]);
    assert!(!storable(&private, &no_store, response(200, &[])));
    let bad = request(&[(CC, "max-age=\"")]);
    assert!(!storable(&private, &bad, response(200, &[])));
    assert!(!storable(
        &private,
        &req,
        response(200, &[(HeaderName::VARY, "*")])
    ));
    assert!(!storable(
        &private,
        &req,
        response(200, &[(CC, "max-age=5 x")])
    ));
}

#[test]
fn freshness_lifetime() {
    let private = CacheOptions::private();
    let shared = CacheOptions::shared();
    let req = request(&[]);
    let lifetime = |options: &CacheOptions, res: ResponseHead| {
        policy(options, &req, &res).freshness_lifetime()
    };
    let both = response(200, &[(CC, "max-age=10, s-maxage=20")]);
    assert_eq!(lifetime(&private, both.clone()), 10);
    assert_eq!(lifetime(&shared, both), 20);
    // max-age wins over Expires; invalid max-age is stale.
    let res = response(
        200,
        &[
            (CC, "max-age=10"),
            (HeaderName::EXPIRES, "Thu, 01 Jan 2099 00:00:00 GMT"),
        ],
    );
    assert_eq!(lifetime(&private, res), 10);
    assert_eq!(lifetime(&private, response(200, &[(CC, "max-age=x")])), 0);
    // Expires minus Date, without regard to case; invalid is in the past.
    let date = at(0).to_header_value();
    let expires = at(100).to_header_value();
    let mut res = response(200, &[]);
    res.headers.append(HeaderName::DATE, date.clone());
    res.headers.append(HeaderName::EXPIRES, expires);
    assert_eq!(lifetime(&private, res), 100);
    let mut res = response(200, &[(HeaderName::EXPIRES, "0")]);
    res.headers.append(HeaderName::DATE, date.clone());
    assert_eq!(lifetime(&private, res), 0);
    let mut res = response(200, &[]);
    res.headers
        .append(HeaderName::DATE, at(50).to_header_value());
    res.headers.append(
        HeaderName::EXPIRES,
        HeaderValue::from_bytes(at(10).to_string().to_uppercase().as_bytes()).unwrap(),
    );
    assert_eq!(lifetime(&private, res), 0);
    // Heuristic: 10% of the time since Last-Modified, capped.
    let mut res = response(200, &[]);
    res.headers.append(HeaderName::DATE, date.clone());
    res.headers
        .append(HeaderName::LAST_MODIFIED, at(-10_000).to_header_value());
    assert_eq!(lifetime(&private, res.clone()), 1_000);
    assert_eq!(
        lifetime(&private.clone().heuristic(10, 600), res.clone()),
        600
    );
    assert_eq!(lifetime(&private.clone().heuristic(0, 600), res.clone()), 0);
    // Not for statuses that are not heuristically cacheable, unless public.
    res.status = StatusCode::FOUND;
    assert_eq!(lifetime(&private, res.clone()), 0);
    res.headers.append(CC, HeaderValue::from_static("public"));
    assert_eq!(lifetime(&private, res), 1_000);
}

#[test]
fn age_calculation() {
    let req = request(&[]);
    let mut res = response(200, &[(CC, "max-age=100"), (HeaderName::AGE, "10")]);
    res.headers
        .append(HeaderName::DATE, at(-5).to_header_value());
    // Sent at -2, received at 0: apparent 5, corrected 10 + 2.
    let policy = CachePolicy::new(&CacheOptions::private(), &req, &res, at(-2), at(0));
    assert_eq!(policy.age(at(0)), 12);
    assert_eq!(policy.age(at(30)), 42);
    // The clock going back does not make it younger than received.
    assert_eq!(policy.age(at(-100)), 12);
    assert!(policy.is_fresh(at(87)));
    assert!(!policy.is_fresh(at(88)));
    let head = policy.response_head(at(30));
    assert_eq!(head.headers.get(HeaderName::AGE).unwrap().as_bytes(), b"42");
    assert_eq!(head.headers.get_all(HeaderName::AGE).count(), 1);
}

#[test]
fn before_request_freshness() {
    let options = CacheOptions::private();
    let req = request(&[]);
    let stored = policy(&options, &req, &response(200, &[(CC, "max-age=100")]));
    assert_eq!(stored.before_request(&req, at(99)), BeforeRequest::Fresh);
    assert_eq!(
        stored.before_request(&req, at(100)),
        BeforeRequest::Revalidate
    );
    // HEAD from a stored GET; not the other way round.
    let mut head = req.clone();
    head.method = Method::HEAD;
    assert_eq!(stored.before_request(&head, at(1)), BeforeRequest::Fresh);
    let from_head = policy(
        &options.clone().method(Method::HEAD),
        &head,
        &response(200, &[(CC, "max-age=100")]),
    );
    assert_eq!(
        from_head.before_request(&req, at(1)),
        BeforeRequest::Mismatch
    );
    let mut post = req.clone();
    post.method = Method::POST;
    assert_eq!(stored.before_request(&post, at(1)), BeforeRequest::Mismatch);

    let ask = |fields: &[(HeaderName, &'static str)], now| {
        stored.before_request(&request(fields), at(now))
    };
    assert_eq!(ask(&[(CC, "no-cache")], 1), BeforeRequest::Revalidate);
    assert_eq!(ask(&[(CC, "max-age=10")], 10), BeforeRequest::Fresh);
    assert_eq!(ask(&[(CC, "max-age=10")], 11), BeforeRequest::Revalidate);
    assert_eq!(ask(&[(CC, "max-age=x")], 0), BeforeRequest::Revalidate);
    assert_eq!(ask(&[(CC, "min-fresh=50")], 50), BeforeRequest::Fresh);
    assert_eq!(ask(&[(CC, "min-fresh=50")], 51), BeforeRequest::Revalidate);
    assert_eq!(ask(&[(CC, "max-stale")], 5_000), BeforeRequest::Stale);
    assert_eq!(ask(&[(CC, "max-stale=10")], 110), BeforeRequest::Stale);
    assert_eq!(ask(&[(CC, "max-stale=10")], 111), BeforeRequest::Revalidate);
    assert_eq!(ask(&[(CC, "max-stale=x")], 101), BeforeRequest::Revalidate);
    assert_eq!(ask(&[(CC, "bad\"")], 1), BeforeRequest::Revalidate);
}

#[test]
fn before_request_directives() {
    let private = CacheOptions::private();
    let shared = CacheOptions::shared();
    let req = request(&[]);
    let stale = request(&[(CC, "max-stale")]);
    let decide = |options: &CacheOptions, cc: &'static str, req: &RequestHead, now| {
        policy(options, &request(&[]), &response(200, &[(CC, cc)])).before_request(req, at(now))
    };
    assert_eq!(
        decide(&private, "no-cache", &req, 0),
        BeforeRequest::Revalidate
    );
    assert_eq!(
        decide(&private, "no-cache=\"x\", max-age=9", &req, 0),
        BeforeRequest::Revalidate
    );
    assert_eq!(
        decide(&private, "max-age=1, must-revalidate", &stale, 5),
        BeforeRequest::Revalidate
    );
    assert_eq!(
        decide(&private, "max-age=1, proxy-revalidate", &stale, 5),
        BeforeRequest::Stale
    );
    assert_eq!(
        decide(&shared, "max-age=1, proxy-revalidate", &stale, 5),
        BeforeRequest::Revalidate
    );
    assert_eq!(
        decide(&shared, "s-maxage=1", &stale, 5),
        BeforeRequest::Revalidate
    );
    assert_eq!(
        decide(&private, "s-maxage=1", &stale, 5),
        BeforeRequest::Stale
    );
    let stored = policy(&private, &req, &response(200, &[(CC, "max-age=1")]));
    assert!(stored.serves_stale_on_error(&req, at(100)));
    let no_cache = request(&[(CC, "no-cache")]);
    assert!(!stored.serves_stale_on_error(&no_cache, at(100)));
    let young = request(&[(CC, "max-age=50")]);
    assert!(stored.serves_stale_on_error(&young, at(50)));
    assert!(!stored.serves_stale_on_error(&young, at(51)));
    let mut post = req.clone();
    post.method = Method::POST;
    assert!(!stored.serves_stale_on_error(&post, at(1)));
    let stored = policy(
        &private,
        &req,
        &response(200, &[(CC, "max-age=1, must-revalidate")]),
    );
    assert!(!stored.serves_stale_on_error(&req, at(100)));
}

#[test]
fn vary() {
    let options = CacheOptions::private();
    let original = request(&[
        (HeaderName::ACCEPT_LANGUAGE, " en "),
        (HeaderName::ACCEPT_ENCODING, "gzip"),
        (HeaderName::ACCEPT_ENCODING, "br"),
    ]);
    let res = response(
        200,
        &[
            (CC, "max-age=60"),
            (HeaderName::VARY, "Accept-Language, accept-encoding, Origin"),
        ],
    );
    let stored = policy(&options, &original, &res);
    let same = request(&[
        (HeaderName::ACCEPT_LANGUAGE, "en"),
        (HeaderName::ACCEPT_ENCODING, "gzip, br"),
    ]);
    assert_eq!(stored.before_request(&same, at(1)), BeforeRequest::Fresh);
    let other = request(&[
        (HeaderName::ACCEPT_LANGUAGE, "ko"),
        (HeaderName::ACCEPT_ENCODING, "gzip, br"),
    ]);
    assert_eq!(
        stored.before_request(&other, at(1)),
        BeforeRequest::Mismatch
    );
    // A field absent then must be absent now.
    let origin = request(&[
        (HeaderName::ACCEPT_LANGUAGE, "en"),
        (HeaderName::ACCEPT_ENCODING, "gzip, br"),
        (HeaderName::from_static("origin"), "http://x"),
    ]);
    assert_eq!(
        stored.before_request(&origin, at(1)),
        BeforeRequest::Mismatch
    );
    let star = policy(
        &options,
        &original,
        &response(200, &[(CC, "max-age=60"), (HeaderName::VARY, "*")]),
    );
    assert_eq!(
        star.before_request(&original, at(1)),
        BeforeRequest::Mismatch
    );
}

#[test]
fn stored_fields() {
    let res = response(
        200,
        &[
            (HeaderName::CONNECTION, "close, X-Hop"),
            (HeaderName::from_static("x-hop"), "1"),
            (HeaderName::KEEP_ALIVE, "timeout=5"),
            (HeaderName::PROXY_AUTHENTICATE, "Basic"),
            (HeaderName::TRANSFER_ENCODING, "chunked"),
            (HeaderName::from_static("x-kept"), "1"),
        ],
    );
    let stored = policy(&CacheOptions::private(), &request(&[]), &res);
    let names: Vec<&str> = stored
        .head()
        .headers
        .iter()
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(names, vec!["x-kept", "date"]);
    assert_eq!(
        stored.head().headers.get(HeaderName::DATE),
        Some(&at(0).to_header_value())
    );
}

#[test]
fn revalidation() {
    let options = CacheOptions::private();
    let req = request(&[(HeaderName::IF_NONE_MATCH, "\"client\"")]);
    let res = response(
        200,
        &[
            (CC, "max-age=10"),
            (HeaderName::ETAG, "\"v1\""),
            (HeaderName::LAST_MODIFIED, "Sun, 06 Nov 1994 08:49:37 GMT"),
            (HeaderName::CONTENT_LENGTH, "5"),
            (HeaderName::AGE, "3"),
            (HeaderName::from_static("x-old"), "a"),
            (HeaderName::from_static("x-old"), "b"),
        ],
    );
    let stored = CachePolicy::new(&options, &req, &res, at(0), at(0));
    let conditional = stored.revalidation_request(&req);
    assert_eq!(
        conditional
            .headers
            .get(HeaderName::IF_NONE_MATCH)
            .unwrap()
            .as_bytes(),
        b"\"v1\""
    );
    assert_eq!(
        conditional
            .headers
            .get_all(HeaderName::IF_NONE_MATCH)
            .count(),
        1
    );
    assert!(conditional.headers.contains(HeaderName::IF_MODIFIED_SINCE));
    let ranged = stored.revalidation_request(&request(&[(HeaderName::RANGE, "bytes=0-1")]));
    assert!(!ranged.headers.contains(HeaderName::IF_MODIFIED_SINCE));

    let not_modified = response(
        304,
        &[
            (CC, "max-age=100"),
            (HeaderName::ETAG, "\"v1\""),
            (HeaderName::CONTENT_LENGTH, "0"),
            (HeaderName::from_static("x-old"), "c"),
        ],
    );
    let Revalidation::NotModified(updated) =
        stored.after_revalidation(&conditional, &not_modified, at(20), at(21))
    else {
        panic!("not modified")
    };
    let fields = &updated.head().headers;
    assert_eq!(
        fields.get(HeaderName::CONTENT_LENGTH).unwrap().as_bytes(),
        b"5"
    );
    let old: Vec<_> = fields.get_all("x-old").map(HeaderValue::as_bytes).collect();
    assert_eq!(old, vec![&b"c"[..]]);
    assert!(!fields.contains(HeaderName::AGE));
    assert_eq!(updated.head().status, StatusCode::OK);
    assert_eq!(updated.freshness_lifetime(), 100);
    assert_eq!(updated.age(at(31)), 11);
    assert_eq!(updated.before_request(&req, at(31)), BeforeRequest::Fresh);

    // Validators that do not match.
    for (etag, expected_ok) in [("\"v2\"", false), ("W/\"v1\"", true), ("W/\"v2\"", false)] {
        let mut res304 = response(304, &[]);
        res304
            .headers
            .append(HeaderName::ETAG, HeaderValue::from_static(etag));
        let ok = matches!(
            stored.after_revalidation(&req, &res304, at(1), at(1)),
            Revalidation::NotModified(_)
        );
        assert_eq!(ok, expected_ok, "{etag}");
    }
    let no_validators = response(304, &[]);
    assert!(matches!(
        stored.after_revalidation(&req, &no_validators, at(1), at(1)),
        Revalidation::Unmatched
    ));
    let bare = policy(&options, &req, &response(200, &[(CC, "max-age=1")]));
    assert!(matches!(
        bare.after_revalidation(&req, &no_validators, at(1), at(1)),
        Revalidation::NotModified(_)
    ));
    let lm = response(
        304,
        &[(HeaderName::LAST_MODIFIED, "Sun, 06 Nov 1994 08:49:37 GMT")],
    );
    assert!(matches!(
        stored.after_revalidation(&req, &lm, at(1), at(1)),
        Revalidation::NotModified(_)
    ));

    // A full response replaces the stored one.
    let Revalidation::Modified(new) =
        stored.after_revalidation(&req, &response(200, &[(CC, "max-age=7")]), at(1), at(2))
    else {
        panic!("modified")
    };
    assert_eq!(new.freshness_lifetime(), 7);
}

#[test]
fn keys() {
    let a = CacheKey::new(&get("HTTP://Example.COM:80/a/./b/../c?x#f")).unwrap();
    let b = CacheKey::from_reference(&"http://example.com/a/c?x".parse().unwrap()).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.uri().to_string(), "http://example.com/a/c?x");
    let root = CacheKey::from_reference(&"http://example.com?q".parse().unwrap()).unwrap();
    assert_eq!(root.uri().to_string(), "http://example.com/?q");
    assert!(CacheKey::from_reference(&"/relative".parse().unwrap()).is_none());
    let mut origin_form = get("http://example.com/a");
    origin_form.scheme = None;
    assert!(CacheKey::new(&origin_form).is_none());
    let digest = b.clone().with_content_digest(b"sha".to_vec());
    assert_ne!(digest, b);
    assert_eq!(digest.content_digest(), Some(&b"sha"[..]));
}

#[test]
fn invalidation() {
    let options = CacheOptions::private();
    let mut post = get("http://example.com/items/");
    post.method = Method::POST;
    let res = response(
        201,
        &[
            (HeaderName::LOCATION, "/items/7"),
            (HeaderName::CONTENT_LOCATION, "http://other.example/items/7"),
        ],
    );
    let keys: Vec<_> = invalidated(&options, &post, &res)
        .iter()
        .map(|k| k.uri().to_string())
        .collect();
    assert_eq!(
        keys,
        vec!["http://example.com/items/", "http://example.com/items/7"]
    );
    assert!(invalidated(&options, &post, &response(500, &[])).is_empty());
    assert!(invalidated(&options, &get("http://example.com/"), &res).is_empty());
    // QUERY is safe (RFC 10008 §2).
    let mut query = post.clone();
    query.method = Method::QUERY;
    assert!(invalidated(&options, &query, &res).is_empty());
    // An extension method that `Method` does not know to be safe.
    let mut search = post.clone();
    search.method = Method::from_bytes(b"SEARCH").unwrap();
    assert_eq!(invalidated(&options, &search, &res).len(), 2);
    assert_eq!(
        invalidated(
            &options.clone().method(search.method.clone()),
            &search,
            &res
        )
        .len(),
        2
    );
    let options = options.safe_method(search.method.clone());
    assert!(invalidated(&options, &search, &res).is_empty());
}

#[test]
fn not_modified_can_restrict() {
    // A `304` that makes the response private in a shared cache, or adds
    // `no-store`: it answers the request that revalidated, nobody else.
    let shared = CacheOptions::shared();
    let req = request(&[]);
    let res = response(200, &[(CC, "max-age=0"), (HeaderName::ETAG, "\"1\"")]);
    let stored = policy(&shared, &req, &res);
    for cc in ["max-age=100, private", "max-age=100, no-store"] {
        let mut not_modified = response(304, &[(HeaderName::ETAG, "\"1\"")]);
        not_modified
            .headers
            .append(CC, HeaderValue::from_bytes(cc.as_bytes()).unwrap());
        let Revalidation::NotModified(updated) =
            stored.after_revalidation(&req, &not_modified, at(1), at(1))
        else {
            panic!("not modified")
        };
        assert!(!updated.is_storable(), "{cc}");
        assert_eq!(updated.before_request(&req, at(2)), BeforeRequest::Mismatch);
        assert!(!updated.serves_stale_on_error(&req, at(2)));
    }
}

#[test]
fn not_modified_can_change_vary() {
    let options = CacheOptions::private();
    let alice = request(&[(HeaderName::COOKIE, "user=alice")]);
    let bob = request(&[(HeaderName::COOKIE, "user=bob")]);
    let res = response(200, &[(CC, "max-age=0"), (HeaderName::ETAG, "\"1\"")]);
    let stored = policy(&options, &alice, &res);
    let not_modified = response(
        304,
        &[
            (CC, "max-age=100"),
            (HeaderName::ETAG, "\"1\""),
            (HeaderName::VARY, "Cookie"),
        ],
    );
    let Revalidation::NotModified(updated) =
        stored.after_revalidation(&alice, &not_modified, at(1), at(1))
    else {
        panic!("not modified")
    };
    assert_eq!(updated.before_request(&alice, at(2)), BeforeRequest::Fresh);
    assert_eq!(updated.before_request(&bob, at(2)), BeforeRequest::Mismatch);
}

#[test]
fn heuristic_is_bounded() {
    let options = CacheOptions::private().heuristic(255, u64::MAX);
    let mut res = response(200, &[]);
    res.headers
        .append(HeaderName::DATE, at(0).to_header_value());
    res.headers.append(
        HeaderName::LAST_MODIFIED,
        HeaderValue::from_static("Mon, 01 Jan 0001 00:00:00 GMT"),
    );
    let stored = policy(&options, &request(&[]), &res);
    assert_eq!(stored.freshness_lifetime(), MAX_DELTA_SECONDS);
}

#[test]
fn unsafe_cacheable_methods_invalidate() {
    let mut post = get("http://example.com/a");
    post.method = Method::POST;
    let options = CacheOptions::private().method(Method::POST);
    assert_eq!(invalidated(&options, &post, &response(200, &[])).len(), 1);
    let query = Method::from_bytes(b"QUERY").unwrap();
    let mut q = post.clone();
    q.method = query.clone();
    let options = CacheOptions::private().safe_method(query.clone());
    assert!(options.methods().contains(&query));
    assert!(invalidated(&options, &q, &response(200, &[])).is_empty());
}
