use super::*;
use alloc::vec;

fn headers(fields: &[(HeaderName, &'static str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in fields {
        map.append(name.clone(), HeaderValue::from_static(value));
    }
    map
}

fn date(secs: i64) -> HttpDate {
    HttpDate::from_unix_secs(secs).unwrap()
}

const DAY1: &str = "Thu, 01 Jan 1970 00:00:01 GMT";
const DAY2: &str = "Thu, 01 Jan 1970 00:00:02 GMT";

#[test]
fn parsing() {
    let p = Preconditions::from_headers(&headers(&[
        (HeaderName::IF_MATCH, "\"a\", W/\"b\""),
        (HeaderName::IF_MATCH, "\"c\""),
        (HeaderName::IF_NONE_MATCH, " * "),
        (HeaderName::IF_MODIFIED_SINCE, DAY1),
        (
            HeaderName::IF_UNMODIFIED_SINCE,
            "Thursday, 01-Jan-70 00:00:02 GMT",
        ),
        (HeaderName::IF_RANGE, "\"r\""),
    ]));
    let tag = |t: &str| EntityTag::strong(t).unwrap();
    assert_eq!(
        p.if_match,
        Some(Condition::Valid(EntityTags::List(vec![
            tag("a"),
            EntityTag::weak("b").unwrap(),
            tag("c")
        ])))
    );
    assert_eq!(p.if_none_match, Some(Condition::Valid(EntityTags::Any)));
    assert_eq!(
        (p.if_modified_since, p.if_unmodified_since),
        (Some(date(1)), Some(date(2)))
    );
    assert_eq!(p.if_range, Some(Condition::Valid(IfRange::Tag(tag("r")))));
    assert!(Preconditions::from_headers(&HeaderMap::new()).is_empty());

    // Invalid values are kept as such; dates are ignored.
    let p = Preconditions::from_headers(&headers(&[
        (HeaderName::IF_MATCH, "a"),
        (HeaderName::IF_NONE_MATCH, "*, \"x\""),
        (HeaderName::IF_MODIFIED_SINCE, "yesterday"),
        (HeaderName::IF_UNMODIFIED_SINCE, DAY1),
        (HeaderName::IF_UNMODIFIED_SINCE, DAY1),
        (HeaderName::IF_RANGE, "nope"),
    ]));
    assert_eq!(p.if_match, Some(Condition::Invalid));
    assert_eq!(p.if_none_match, Some(Condition::Invalid));
    assert_eq!((p.if_modified_since, p.if_unmodified_since), (None, None));
    assert_eq!(p.if_range, Some(Condition::Invalid));
    assert_eq!(IfRange::parse(DAY2.as_bytes()), Ok(IfRange::Date(date(2))));
    let lines = [&b"*"[..], b"*"];
    assert!(EntityTags::parse(lines).is_err());
}

#[test]
fn evaluation_order() {
    let etag = EntityTag::strong("v").unwrap();
    let weak = EntityTag::weak("v").unwrap();
    let current = Validators::new().etag(&etag).last_modified(date(2));
    let eval = |fields: &[(HeaderName, &'static str)], method: Method, current: &Validators<'_>| {
        Preconditions::from_headers(&headers(fields)).evaluate(&method, current)
    };
    use HeaderName as H;
    use Outcome::*;
    for (fields, method, outcome) in [
        (&[][..], Method::GET, Proceed),
        (&[(H::IF_MATCH, "\"v\"")][..], Method::PUT, Proceed),
        (&[(H::IF_MATCH, "W/\"v\"")], Method::PUT, PreconditionFailed),
        (&[(H::IF_MATCH, "\"w\"")], Method::PUT, PreconditionFailed),
        (&[(H::IF_MATCH, "*")], Method::PUT, Proceed),
        // If-Unmodified-Since only without If-Match.
        (
            &[(H::IF_UNMODIFIED_SINCE, DAY1)],
            Method::PUT,
            PreconditionFailed,
        ),
        (&[(H::IF_UNMODIFIED_SINCE, DAY2)], Method::PUT, Proceed),
        (
            &[(H::IF_MATCH, "\"v\""), (H::IF_UNMODIFIED_SINCE, DAY1)],
            Method::PUT,
            Proceed,
        ),
        // If-None-Match: weak comparison; 304 for GET and HEAD only.
        (&[(H::IF_NONE_MATCH, "W/\"v\"")], Method::GET, NotModified),
        (&[(H::IF_NONE_MATCH, "\"v\"")], Method::HEAD, NotModified),
        (
            &[(H::IF_NONE_MATCH, "\"v\"")],
            Method::POST,
            PreconditionFailed,
        ),
        (&[(H::IF_NONE_MATCH, "*")], Method::PUT, PreconditionFailed),
        (&[(H::IF_NONE_MATCH, "\"w\"")], Method::GET, Proceed),
        // If-Modified-Since only without If-None-Match, for GET and HEAD.
        (&[(H::IF_MODIFIED_SINCE, DAY2)], Method::GET, NotModified),
        (&[(H::IF_MODIFIED_SINCE, DAY1)], Method::GET, Proceed),
        (&[(H::IF_MODIFIED_SINCE, DAY2)], Method::POST, Proceed),
        (
            &[(H::IF_NONE_MATCH, "\"w\""), (H::IF_MODIFIED_SINCE, DAY2)],
            Method::GET,
            Proceed,
        ),
        // If-Match fails before If-None-Match is looked at.
        (
            &[(H::IF_MATCH, "\"w\""), (H::IF_NONE_MATCH, "\"v\"")],
            Method::GET,
            PreconditionFailed,
        ),
        // An invalid If-Match fails; an invalid If-None-Match fails a write,
        // and for GET is ignored but keeps If-Modified-Since out.
        (&[(H::IF_MATCH, "v")], Method::PUT, PreconditionFailed),
        (
            &[(H::IF_NONE_MATCH, "*"), (H::IF_NONE_MATCH, "*")],
            Method::PUT,
            PreconditionFailed,
        ),
        (
            &[(H::IF_NONE_MATCH, "*, \"x\"")],
            Method::PUT,
            PreconditionFailed,
        ),
        (
            &[(H::IF_NONE_MATCH, "\"v0"), (H::IF_MODIFIED_SINCE, DAY2)],
            Method::GET,
            Proceed,
        ),
        // Not for CONNECT, OPTIONS and TRACE.
        (&[(H::IF_MATCH, "\"w\"")], Method::OPTIONS, Proceed),
        (&[(H::IF_NONE_MATCH, "*")], Method::TRACE, Proceed),
    ] {
        assert_eq!(
            eval(fields, method.clone(), &current),
            outcome,
            "{fields:?} {method}"
        );
    }
    // A weak current tag never matches If-Match; a missing resource
    // matches no `*`; dates are ignored without a modification date.
    let weak_current = Validators::new().etag(&weak);
    assert_eq!(
        eval(&[(H::IF_MATCH, "W/\"v\"")], Method::PUT, &weak_current),
        PreconditionFailed
    );
    assert_eq!(
        eval(&[(H::IF_NONE_MATCH, "\"v\"")], Method::GET, &weak_current),
        NotModified
    );
    let missing = Validators::missing();
    assert_eq!(
        eval(&[(H::IF_MATCH, "*")], Method::PUT, &missing),
        PreconditionFailed
    );
    assert_eq!(
        eval(&[(H::IF_NONE_MATCH, "*")], Method::PUT, &missing),
        Proceed
    );
    let bare = Validators::new();
    assert_eq!(
        eval(&[(H::IF_UNMODIFIED_SINCE, DAY1)], Method::PUT, &bare),
        Proceed
    );
    assert_eq!(
        eval(&[(H::IF_MODIFIED_SINCE, DAY2)], Method::GET, &bare),
        Proceed
    );
    assert_eq!(NotModified.status(), Some(StatusCode::NOT_MODIFIED));
    assert_eq!(Proceed.status(), None);
}

#[test]
fn if_range() {
    let etag = EntityTag::strong("v").unwrap();
    let weak = EntityTag::weak("v").unwrap();
    let current = Validators::new()
        .etag(&etag)
        .last_modified(date(1))
        .date(date(2));
    let applies = |value: &'static str, current: &Validators<'_>| {
        Preconditions::from_headers(&headers(&[(HeaderName::IF_RANGE, value)]))
            .range_applies(current)
    };
    assert!(Preconditions::default().range_applies(&current));
    assert!(applies("\"v\"", &current));
    assert!(!applies("W/\"v\"", &current));
    assert!(!applies("\"w\"", &current));
    assert!(applies(DAY1, &current));
    assert!(!applies(DAY2, &current));
    assert!(!applies("junk", &current));
    assert!(!applies("\"v\"", &Validators::new().etag(&weak)));
    // A date only counts when the modification date is strong: at least a
    // second before the response.
    let unknown = Validators::new().last_modified(date(1));
    let same_second = unknown.date(date(1));
    assert!(!unknown.last_modified_is_strong() && !same_second.last_modified_is_strong());
    assert!(!applies(DAY1, &unknown) && !applies(DAY1, &same_second));
}

#[test]
fn not_modified_head() {
    let mut ok = ResponseHead::new(StatusCode::OK);
    for (name, value) in [
        (HeaderName::ETAG, "\"v\""),
        (HeaderName::CONTENT_TYPE, "text/plain"),
        (HeaderName::CONTENT_LENGTH, "4"),
        (HeaderName::VARY, "accept"),
        (HeaderName::VARY, "accept-language"),
        (HeaderName::CACHE_CONTROL, "max-age=60"),
        (HeaderName::LAST_MODIFIED, DAY1),
    ] {
        ok.headers.append(name, HeaderValue::from_static(value));
    }
    let head = not_modified(&ok);
    assert_eq!(head.status, StatusCode::NOT_MODIFIED);
    assert_eq!(head.headers.len(), 4);
    assert!(!head.headers.contains(HeaderName::LAST_MODIFIED));
    ok.headers.remove(HeaderName::ETAG);
    assert!(
        not_modified(&ok)
            .headers
            .contains(HeaderName::LAST_MODIFIED)
    );
    assert!(!head.headers.contains(HeaderName::CONTENT_TYPE));
    assert_eq!(head.headers.get_all(HeaderName::VARY).count(), 2);
}
