use alloc::vec;

use super::*;

fn alternatives(value: &[u8]) -> Vec<Alternative> {
    match AltSvc::parse(value).unwrap() {
        AltSvc::Alternatives(list) => list,
        AltSvc::Clear => panic!("clear"),
    }
}

#[test]
fn parses_the_examples_of_the_rfc() {
    let list = alternatives(br#"h2=":8000""#);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].protocol(), b"h2");
    assert_eq!(list[0].host(), None);
    assert_eq!(list[0].port(), 8000);
    assert_eq!(list[0].max_age(), Alternative::DEFAULT_MAX_AGE);
    assert!(!list[0].persist());

    let list = alternatives(br#"h2="new.example.org:80""#);
    assert_eq!(list[0].host(), Some("new.example.org"));
    assert_eq!(list[0].port(), 80);

    let list = alternatives(br#"h2="alt.example.com:8000", h2=":443""#);
    assert_eq!(list.len(), 2);
    assert_eq!(list[1].port(), 443);

    let list = alternatives(br#"h2=":443"; ma=2592000; persist=1"#);
    assert_eq!(list[0].max_age(), 2_592_000);
    assert!(list[0].persist());

    assert_eq!(AltSvc::parse(b"clear").unwrap(), AltSvc::Clear);
}

#[test]
fn protocol_ids_are_percent_decoded() {
    assert_eq!(
        alternatives(br#"w%3Dx%3Ay#z=":1""#)[0].protocol(),
        b"w=x:y#z"
    );
    assert_eq!(alternatives(br#"x%25y=":1""#)[0].protocol(), b"x%y");
    // Lowercase hex digits are accepted, though senders use uppercase.
    assert_eq!(alternatives(br#"x%3ay=":1""#)[0].protocol(), b"x:y");
    for bad in [&br#"x%2=":1""#[..], br#"x%zz=":1""#, br#"%=":1""#] {
        assert_eq!(AltSvc::parse(bad), Err(InvalidAltSvc), "{bad:?}");
    }
}

#[test]
fn parameters() {
    let list = alternatives(br#"h2=":443";ma=60 ; persist="1"; foo=bar"#);
    assert_eq!(list[0].max_age(), 60);
    assert!(list[0].persist());
    // Other persist values are ignored, and malformed ma values make the
    // alternative stale (RFC 9111 §4.2.1).
    let list = alternatives(br#"h2=":443"; persist=true"#);
    assert_eq!(list[0].max_age(), Alternative::DEFAULT_MAX_AGE);
    assert!(!list[0].persist());
    for ma in ["soon", "-1", r#"" 5""#, r#""""#] {
        let value = alloc::format!(r#"h2=":443"; ma={ma}"#);
        assert_eq!(alternatives(value.as_bytes())[0].max_age(), 0, "{ma}");
    }
    // delta-seconds beyond 2^31 count as 2^31 (RFC 9111 §1.2.2).
    let list = alternatives(br#"h2=":443"; ma=99999999999999999999999"#);
    assert_eq!(list[0].max_age(), Alternative::MAX_MAX_AGE);
    // The first of repeated parameters counts.
    let list = alternatives(br#"h2=":443"; ma=5; ma=6"#);
    assert_eq!(list[0].max_age(), 5);
}

#[test]
fn hosts() {
    let list = alternatives(br#"h2="[2001:db8::1]:443", h2="192.0.2.1:80""#);
    assert_eq!(list[0].host(), Some("[2001:db8::1]"));
    assert_eq!(list[0].port(), 443);
    assert_eq!(list[1].host(), Some("192.0.2.1"));
    // Escapes in the quoted string are undone first.
    assert_eq!(
        alternatives(br#"h2="a\.example:1""#)[0].host(),
        Some("a.example")
    );
}

#[test]
fn refuses_malformed_values() {
    for bad in [
        &b""[..],
        b" , ",
        b"h2",
        b"h2=",
        b"h2=:443",
        br#"h2="""#,
        br#"h2="example.com""#,
        br#"h2="example.com:""#,
        br#"h2="example.com:65536""#,
        br#"h2="example.com:-1""#,
        br#"h2="example.com:0""#,
        br#"h2="a b:1""#,
        br#"h2="a:b:1""#,
        br#"h2="[::1:1""#,
        br#"h2="::1""#,
        br#"h2=":443" x"#,
        br#"h2=":443"; ma"#,
        br#"h2=":443"#,
        br#"=":443""#,
        b"Clear",
        b"clear; ma=1",
        br#"h2=":443", bad"#,
    ] {
        assert_eq!(AltSvc::parse(bad), Err(InvalidAltSvc), "{bad:?}");
    }
}

#[test]
fn clear_among_alternatives_clears() {
    // Even among malformed ones (§3).
    assert_eq!(AltSvc::parse(b"clear, bogus").unwrap(), AltSvc::Clear);
    assert_eq!(AltSvc::parse(b"bogus, clear").unwrap(), AltSvc::Clear);
    assert_eq!(
        AltSvc::parse(br#"h2=":443", clear"#).unwrap(),
        AltSvc::Clear
    );
    let lines: [&[u8]; 2] = [br#"h2=":443""#, b"clear"];
    assert_eq!(AltSvc::parse_lines(lines).unwrap(), AltSvc::Clear);
}

#[test]
fn field_lines_form_one_list() {
    let mut headers = HeaderMap::new();
    assert_eq!(AltSvc::from_headers(&headers), None);
    headers.append(
        HeaderName::ALT_SVC,
        HeaderValue::from_static(r#"h3=":443""#),
    );
    headers.append(
        HeaderName::ALT_SVC,
        HeaderValue::from_static(r#"h2=":8443"; ma=10"#),
    );
    let Some(AltSvc::Alternatives(list)) = AltSvc::from_headers(&headers) else {
        panic!("no alternatives");
    };
    assert_eq!(list.len(), 2);
    assert_eq!(list[1].port(), 8443);

    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers = headers;
    assert!(AltSvc::from_response(&head).is_some());
    head.status = StatusCode::MISDIRECTED_REQUEST;
    assert_eq!(AltSvc::from_response(&head), None);

    let mut bad = HeaderMap::new();
    bad.append(HeaderName::ALT_SVC, HeaderValue::from_static("h2"));
    assert_eq!(AltSvc::from_headers(&bad), None);
}

#[test]
fn serializes() {
    let value = AltSvc::Alternatives(vec![
        Alternative::new("h3", None, 443).unwrap(),
        Alternative::new(&b"w=x:y#z"[..], Some("alt.example"), 8443)
            .unwrap()
            .with_max_age(60)
            .with_persist(true),
        Alternative::new("x%y", Some("[::1]"), 1).unwrap(),
    ]);
    let text = value.serialize().unwrap();
    assert_eq!(
        text,
        r#"h3=":443", w%3Dx%3Ay#z="alt.example:8443"; ma=60; persist=1, x%25y="[::1]:1""#
    );
    assert_eq!(AltSvc::parse(text.as_bytes()).unwrap(), value);
    assert_eq!(AltSvc::Clear.to_header_value().unwrap(), "clear");
    assert_eq!(AltSvc::Alternatives(vec![]).serialize(), Err(InvalidAltSvc));
    // Octets beyond ASCII are percent-encoded too.
    let odd = AltSvc::Alternatives(vec![Alternative::new(vec![0xff, b' '], None, 1).unwrap()]);
    assert_eq!(odd.serialize().unwrap(), r#"%FF%20=":1""#);
    assert_eq!(
        AltSvc::parse(odd.serialize().unwrap().as_bytes()).unwrap(),
        odd
    );
}

#[test]
fn new_checks_its_arguments() {
    assert!(Alternative::new("", None, 1).is_err());
    assert!(Alternative::new("h2", None, 0).is_err());
    assert!(Alternative::new(vec![b'a'; 255], None, 1).is_ok());
    assert!(Alternative::new(vec![b'a'; 256], None, 1).is_err());
    let long = "a".repeat(256);
    assert!(Alternative::new("h2", Some(&long[1..]), 1).is_ok());
    assert!(Alternative::new("h2", Some(&long), 1).is_err());
    let value = alloc::format!(r#"h2="{long}:1""#);
    assert_eq!(AltSvc::parse(value.as_bytes()), Err(InvalidAltSvc));
    for bad in ["", "a b", "a:1", "a:", "[::1", "a/b"] {
        assert!(Alternative::new("h2", Some(bad), 1).is_err(), "{bad}");
    }
    assert_eq!(
        Alternative::new("h2", None, 1)
            .unwrap()
            .with_max_age(u64::MAX)
            .max_age(),
        Alternative::MAX_MAX_AGE
    );
}

#[test]
fn origins() {
    let of = |scheme: &[u8], authority: &[u8]| {
        origin(
            &Scheme::from_bytes(scheme).unwrap(),
            &Authority::from_bytes(authority).unwrap(),
        )
    };
    assert_eq!(of(b"http", b"Example.COM"), "http://example.com");
    assert_eq!(of(b"HTTP", b"example.com:80"), "http://example.com");
    assert_eq!(of(b"http", b"example.com:8080"), "http://example.com:8080");
    assert_eq!(of(b"https", b"[::1]:443"), "https://[::1]");
}

fn alt(port: u16, max_age: u64, persist: bool) -> Alternative {
    Alternative::new("h2", None, port)
        .unwrap()
        .with_max_age(max_age)
        .with_persist(persist)
}

fn ports<'a>(it: impl Iterator<Item = &'a Alternative>) -> Vec<u16> {
    it.map(Alternative::port).collect()
}

#[test]
fn cache_replaces_expires_and_clears() {
    let mut cache = Cache::new(8);
    let o = "http://example.com";
    cache.update(
        o,
        &AltSvc::Alternatives(vec![alt(1, 100, false), alt(2, 10, false)]),
        1000,
        0,
    );
    assert_eq!(ports(cache.get(o, 1000)), [1, 2]);
    assert_eq!(ports(cache.get(o, 1010)), [1]);
    assert_eq!(ports(cache.get(o, 1100)), [] as [u16; 0]);
    assert_eq!(cache.entries(o).len(), 2);
    cache.purge(1010);
    assert_eq!(cache.entries(o).len(), 1);

    // A new advertisement replaces the old one.
    cache.update(o, &AltSvc::Alternatives(vec![alt(3, 100, false)]), 1000, 0);
    assert_eq!(ports(cache.get(o, 1000)), [3]);
    // The age of the response shortens freshness (§3.1).
    cache.update(o, &AltSvc::Alternatives(vec![alt(4, 60, false)]), 1000, 30);
    assert_eq!(cache.entries(o)[0].expires, 1030);
    // Already stale: nothing is kept, and the old entries are gone too.
    cache.update(o, &AltSvc::Alternatives(vec![alt(5, 60, false)]), 1000, 60);
    assert!(cache.is_empty());

    cache.update(o, &AltSvc::Alternatives(vec![alt(6, 60, false)]), 1000, 0);
    cache.update(o, &AltSvc::Clear, 1000, 0);
    assert!(cache.is_empty());
    assert_eq!(cache.get("http://other", 0).count(), 0);
}

#[test]
fn cache_network_change_and_misdirected() {
    let mut cache = Cache::new(8);
    let list = AltSvc::Alternatives(vec![alt(1, 100, true), alt(2, 100, false)]);
    cache.update("a", &list, 0, 0);
    cache.update("b", &AltSvc::Alternatives(vec![alt(3, 100, false)]), 0, 0);
    cache.network_changed();
    assert_eq!(ports(cache.get("a", 0)), [1]);
    assert_eq!(cache.len(), 1);
    cache.remove("a", &alt(1, 5, false));
    assert!(cache.is_empty());
}

#[test]
fn cache_is_bounded() {
    let mut cache = Cache::new(2);
    let many: Vec<_> = (1..=40).map(|p| alt(p, 100, false)).collect();
    cache.update("a", &AltSvc::Alternatives(many), 0, 0);
    assert_eq!(cache.entries("a").len(), Cache::MAX_ALTERNATIVES);
    assert_eq!(ports(cache.get("a", 0))[..2], [1, 2]);
    cache.update("b", &AltSvc::Alternatives(vec![alt(1, 10, false)]), 0, 0);
    // A third origin evicts the one that expires first.
    cache.update("c", &AltSvc::Alternatives(vec![alt(1, 50, false)]), 0, 0);
    assert_eq!(cache.len(), 2);
    assert!(cache.entries("b").is_empty());
    // Updating a known origin evicts nothing.
    cache.update("a", &AltSvc::Alternatives(vec![alt(1, 5, false)]), 0, 0);
    assert_eq!(cache.len(), 2);

    // Duplicates take no room.
    let mut cache = Cache::new(1);
    let twice: Vec<_> = [1, 1, 2, 1, 2, 3].map(|p| alt(p, 100, false)).into();
    cache.update("a", &AltSvc::Alternatives(twice), 0, 0);
    assert_eq!(ports(cache.get("a", 0)), [1, 2, 3]);
    // Stale origins go before fresh ones, even those that expire first.
    let mut cache = Cache::new(2);
    cache.update("a", &AltSvc::Alternatives(vec![alt(1, 10, false)]), 0, 0);
    cache.update("b", &AltSvc::Alternatives(vec![alt(1, 1000, false)]), 0, 0);
    cache.update("c", &AltSvc::Alternatives(vec![alt(1, 5, false)]), 500, 0);
    assert!(cache.entries("a").is_empty());
    assert_eq!(cache.len(), 2);
    cache.update(
        "d",
        &AltSvc::Alternatives(vec![alt(1, 5000, false)]),
        501,
        0,
    );
    assert!(cache.entries("c").is_empty());
    assert_eq!(cache.entries("b").len(), 1);

    let mut none = Cache::new(0);
    none.update("a", &AltSvc::Alternatives(vec![alt(1, 10, false)]), 0, 0);
    assert!(none.is_empty());
}
