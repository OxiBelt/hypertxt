use super::*;

fn headers(lines: &[&'static str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for &line in lines {
        headers.append(HeaderName::CDN_LOOP, HeaderValue::from_static(line));
    }
    headers
}

#[test]
fn rfc_example() {
    // RFC 8586 §2.
    let h = headers(&[
        r#"foo123.foocdn.example, barcdn.example; trace="abcdef""#,
        r#"AnotherCDN; abc=123; def="456""#,
    ]);
    let field = CdnLoop::from_headers(&h).unwrap();
    let ids: Vec<_> = field.entries().iter().map(CdnInfo::id).collect();
    assert_eq!(
        ids,
        ["foo123.foocdn.example", "barcdn.example", "AnotherCDN"]
    );
    assert_eq!(field.entries()[1].param("TRACE"), Some(&b"abcdef"[..]));
    let params: Vec<_> = field.entries()[2].params().collect();
    assert_eq!(params, [("abc", &b"123"[..]), ("def", &b"456"[..])]);
    assert_eq!(field.count("anothercdn"), 1);
    assert_eq!(count(&h, "AnotherCDN"), 1);
    assert_eq!(count(&h, "foocdn.example"), 0);
}

#[test]
fn identifiers() {
    for id in [
        "cdn.example",
        "cdn.example:8080",
        "[2001:db8::1]:443",
        "192.0.2.1",
        "Pseudo_123",
        "a#b",
    ] {
        assert!(CdnInfo::new(id).is_ok(), "{id}");
        assert_eq!(CdnLoop::parse_lines([id]).unwrap().entries()[0].id(), id);
    }
    for id in ["", "a b", "a\"b", "[::1", "cdn.example:port"] {
        assert!(CdnInfo::new(id).is_err(), "{id}");
    }
}

#[test]
fn strict_and_lenient_reading() {
    // An empty parameter is skipped.
    assert!(CdnLoop::parse_lines(["a;"]).is_ok());
    for value in ["a; b", "a; b=", "a b", "\"quoted\"", "a; b=\"open"] {
        assert_eq!(
            CdnLoop::parse_lines([value]),
            Err(InvalidCdnLoop),
            "{value}"
        );
    }
    // Garbage does not hide an identifier from `count`.
    let h = headers(&[
        "mycdn.example; x=\"open, garbage (",
        "MyCDN.example ;y=1, \"x\"",
    ]);
    assert!(CdnLoop::from_headers(&h).is_err());
    assert_eq!(count(&h, "mycdn.example"), 2);
    assert_eq!(count(&HeaderMap::new(), "mycdn.example"), 0);
    // An unterminated quoted string from the client cannot swallow the
    // entry a hop appended, even once a later hop merges the lines.
    let merged = headers(&["evil;x=\", mycdn.example"]);
    assert_eq!(count(&merged, "mycdn.example"), 1);
    let split = headers(&["evil;x=\"", "mycdn.example"]);
    assert_eq!(count(&split, "mycdn.example"), 1);
    assert!(
        CdnLoop::from_headers(&HeaderMap::new())
            .unwrap()
            .entries()
            .is_empty()
    );
}

#[test]
fn writing() {
    let info = CdnInfo::new("mycdn.example")
        .unwrap()
        .with_param("Trace", "a b;c")
        .unwrap()
        .with_param("hop", "1")
        .unwrap()
        .with_param("trace", "x")
        .unwrap();
    assert_eq!(
        info.to_header_value().unwrap(),
        "mycdn.example; hop=1; trace=x"
    );
    let info = CdnInfo::new("c").unwrap().with_param("t", "a b;c").unwrap();
    assert_eq!(info.to_header_value().unwrap(), r#"c; t="a b;c""#);
    let mut h = headers(&["other"]);
    append(&mut h, &info).unwrap();
    let field = CdnLoop::from_headers(&h).unwrap();
    assert_eq!(field.entries()[1], info);
    assert!(CdnInfo::new("c").unwrap().with_param("a b", "x").is_err());
    assert!(CdnInfo::new("c").unwrap().with_param("a", "\n").is_err());
}
