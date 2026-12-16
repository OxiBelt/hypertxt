use super::*;
use crate::{ResponseHead, StatusCode};

fn value(text: &str) -> HeaderValue {
    HeaderValue::from_bytes(text.as_bytes()).unwrap()
}

fn version(major: u16, minor: u16) -> RvsaVersion {
    RvsaVersion { major, minor }
}

#[test]
fn parses_negotiate() {
    let negotiate = Negotiate::parse(b"TRANS, vlist ,, 1.0, 2.5, x-y = z, 9999.9999").unwrap();
    assert_eq!(
        negotiate.directives(),
        [
            Directive::Trans,
            Directive::Vlist,
            Directive::Rvsa(version(1, 0)),
            Directive::Rvsa(version(2, 5)),
            Directive::Extension(Extension::new("x-y", Some("z")).unwrap()),
            Directive::Rvsa(version(9999, 9999)),
        ]
    );
    assert!(negotiate.is_transparent() && negotiate.wants_variant_list());
    assert!(negotiate.allows_choice() && !negotiate.allows_guess_small());
    assert!(!negotiate.requires_list_response());
    // 1.0 allows 1.x; 2.5 allows 2.5 and later minors only.
    assert!(negotiate.allows_rvsa(version(1, 7)));
    assert!(negotiate.allows_rvsa(version(2, 6)));
    assert!(!negotiate.allows_rvsa(version(2, 4)));
    assert!(!negotiate.allows_rvsa(version(3, 0)));
    assert_eq!(
        negotiate.to_header_value().as_bytes(),
        b"trans, vlist, 1.0, 2.5, x-y=z, 9999.9999"
    );
    assert_eq!(
        Negotiate::parse(negotiate.to_header_value().as_bytes()).unwrap(),
        negotiate
    );
}

#[test]
fn applies_negotiate_rules() {
    let rules = |text: &[u8]| {
        let n = Negotiate::parse(text).unwrap();
        (
            n.is_transparent(),
            n.wants_variant_list(),
            n.allows_choice(),
            n.requires_list_response(),
        )
    };
    assert_eq!(rules(b"trans"), (true, false, false, true));
    assert_eq!(rules(b"vlist"), (true, true, false, true));
    assert_eq!(rules(b"guess-small"), (true, true, true, false));
    assert_eq!(rules(b"1.0"), (true, false, true, false));
    assert_eq!(rules(b"*"), (true, false, true, false));
    // An unknown directive alone does not mean transparent negotiation.
    assert_eq!(rules(b"x-new"), (false, false, false, false));
    let any = Negotiate::parse(b"*").unwrap();
    assert!(any.allows_rvsa(version(7, 0)));
    // A token that starts with a digit but is no version is an extension.
    let odd = Negotiate::parse(b"1.0x, 12345.0").unwrap();
    assert!(
        odd.directives()
            .iter()
            .all(|d| matches!(d, Directive::Extension(_)))
    );
}

#[test]
fn refuses_invalid_negotiate() {
    for bad in [
        &b""[..],
        b",",
        b"trans vlist",
        b"x=\"quoted\"",
        b"x=",
        b"=y",
        b"x=y=z",
        b"\"trans\"",
        b"trans\r\n",
        b"tr\xc3\xa4ns",
    ] {
        assert_eq!(
            Negotiate::parse(bad),
            Err(InvalidTcn),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
    assert_eq!(Negotiate::new(Vec::new()), Err(InvalidTcn));
    // An extension must not read back as another directive.
    for name in ["trans", "VLIST", "guess-small", "*", "1.0"] {
        let extension = Extension::new(name, None).unwrap();
        assert_eq!(
            Negotiate::new(alloc::vec![Directive::Extension(extension)]),
            Err(InvalidTcn),
            "{name}"
        );
    }
    let valued = Extension::new("trans", Some("1")).unwrap();
    let negotiate = Negotiate::new(alloc::vec![Directive::Extension(valued)]).unwrap();
    assert_eq!(
        Negotiate::parse(negotiate.to_header_value().as_bytes()).unwrap(),
        negotiate
    );
    let quoted = Extension::new("x", Some("\"a b\"")).unwrap();
    assert_eq!(
        Negotiate::new(alloc::vec![Directive::Extension(quoted)]),
        Err(InvalidTcn)
    );
    for bad in [&b"1"[..], b"1.", b".1", b"12345.1", b"1.-1", b"a.b"] {
        assert_eq!(RvsaVersion::parse(bad), Err(InvalidTcn));
    }
}

#[test]
fn reads_negotiate_lines() {
    let mut headers = HeaderMap::new();
    assert_eq!(Negotiate::from_headers(&headers), Ok(None));
    headers.append(HeaderName::NEGOTIATE, value(" , "));
    assert_eq!(Negotiate::from_headers(&headers), Ok(None));
    headers.append(HeaderName::NEGOTIATE, value("trans"));
    headers.append(HeaderName::NEGOTIATE, value("2.0"));
    let negotiate = Negotiate::from_headers(&headers).unwrap().unwrap();
    assert_eq!(
        negotiate.directives(),
        [Directive::Trans, Directive::Rvsa(version(2, 0))]
    );
    headers.append(HeaderName::NEGOTIATE, value("a b"));
    assert_eq!(Negotiate::from_headers(&headers), Err(InvalidTcn));
}

#[test]
fn parses_tcn() {
    let tcn = Tcn::parse(b"Choice, keep, x-a = \"b, c\", re-choose=1").unwrap();
    assert_eq!(tcn.response_type(), Some(ResponseType::Choice));
    assert_eq!(tcn.server_override(), Some(ServerOverride::Keep));
    let extensions: Vec<_> = tcn
        .extensions()
        .iter()
        .map(|e| (e.name(), e.value()))
        .collect();
    // `re-choose=1` is an extension: the directive takes no value.
    assert_eq!(
        extensions,
        [("x-a", Some("\"b, c\"")), ("re-choose", Some("1"))]
    );
    assert_eq!(
        tcn.to_header_value().as_bytes(),
        b"choice, keep, x-a=\"b, c\", re-choose=1"
    );
    assert_eq!(Tcn::parse(tcn.to_header_value().as_bytes()).unwrap(), tcn);
    // A repeated element is the same element.
    let twice = Tcn::parse(b"list, list, keep, KEEP").unwrap();
    assert_eq!(twice.to_header_value().as_bytes(), b"list, keep");
    for bad in [
        &b"list, choice"[..],
        b"keep, re-choose",
        b"list list",
        b"x=\"open",
        b"x=",
    ] {
        assert_eq!(Tcn::parse(bad), Err(InvalidTcn));
    }
    let built = Tcn::new(Some(ResponseType::Adhoc), Some(ServerOverride::Keep))
        .with_extension(Extension::new("x", None).unwrap())
        .unwrap();
    assert_eq!(built.to_header_value().as_bytes(), b"adhoc, keep, x");
    let clash = Tcn::default().with_extension(Extension::new("LIST", None).unwrap());
    assert_eq!(clash, Err(InvalidTcn));
}

#[test]
fn reads_tcn_lines() {
    let mut headers = HeaderMap::new();
    assert_eq!(Tcn::from_headers(&headers), Ok(None));
    // An empty TCN still marks a negotiated resource (§8.5).
    headers.append(HeaderName::TCN, value(""));
    assert_eq!(Tcn::from_headers(&headers), Ok(Some(Tcn::default())));
    headers.append(HeaderName::TCN, value("list"));
    headers.append(HeaderName::TCN, value("keep"));
    let tcn = Tcn::from_headers(&headers).unwrap().unwrap();
    assert_eq!(
        (tcn.response_type(), tcn.server_override()),
        (Some(ResponseType::List), Some(ServerOverride::Keep))
    );
    headers.append(HeaderName::TCN, value("adhoc"));
    assert_eq!(Tcn::from_headers(&headers), Err(InvalidTcn));
}

#[test]
fn parses_variant_vary() {
    let vary = VariantVary::parse(b"Accept-Language , cookie").unwrap();
    let VariantVary::Fields(names) = &vary else {
        panic!("{vary:?}");
    };
    assert_eq!(names[0].as_str(), "accept-language");
    assert_eq!(names[1].as_str(), "cookie");
    assert_eq!(
        vary.to_header_value().unwrap().as_bytes(),
        b"accept-language, cookie"
    );
    assert_eq!(VariantVary::parse(b" * "), Ok(VariantVary::Any));
    for bad in [&b""[..], b"*, a", b"a, *", b"*, *", b"a b", b"a:", b"\"a\""] {
        assert_eq!(VariantVary::parse(bad), Err(InvalidTcn));
    }
    assert_eq!(
        VariantVary::Fields(Vec::new()).to_header_value(),
        Err(InvalidTcn)
    );
    let mut headers = HeaderMap::new();
    assert_eq!(VariantVary::from_headers(&headers), Ok(None));
    headers.append(HeaderName::VARIANT_VARY, value("a"));
    headers.append(HeaderName::VARIANT_VARY, value(", b"));
    let joined = VariantVary::from_headers(&headers).unwrap().unwrap();
    assert_eq!(joined.to_header_value().unwrap().as_bytes(), b"a, b");
    headers.append(HeaderName::VARIANT_VARY, value("*"));
    assert_eq!(VariantVary::from_headers(&headers), Err(InvalidTcn));
}

#[test]
fn structures_entity_tags() {
    assert_eq!(
        structured_etag(b"\"etag\"", "vlv").unwrap(),
        b"\"etag;vlv\""
    );
    assert_eq!(
        structured_etag(b"W/\"etag\"", "vlv").unwrap(),
        b"W/\"etag;vlv\""
    );
    for (tag, validator) in [
        (&b"etag"[..], "v"),
        (b"\"etag\"", ""),
        (b"\"etag\"", "a;b"),
        (b"\"etag\"", "a\"b"),
        (b"\"etag\"", "a\\b"),
        (b"\"etag\"", "a b"),
    ] {
        assert_eq!(structured_etag(tag, validator), Err(InvalidTcn));
    }
    // RFC 2295 §9.2: the normal tag of "a;b;c;;1234" is "a;b;c;".
    let (normal, validator) = split_structured(b"\"a;b;c;;1234\"").unwrap();
    assert_eq!((normal.as_slice(), validator), (&b"\"a;b;c;\""[..], "1234"));
    let (normal, validator) = split_structured(b"W/\"xyzzy;1234\"").unwrap();
    assert_eq!(
        (normal.as_slice(), validator),
        (&b"W/\"xyzzy\""[..], "1234")
    );
    for bad in [&b"\"xyzzy\""[..], b"\"xyzzy;\"", b"xyzzy;1", b"\"a;b\\c\""] {
        assert_eq!(split_structured(bad), None);
    }
}

fn variants() -> VariantList {
    VariantList::new(
        value(r#"{"paper.1" 0.9 {type text/html} {language en}}"#),
        "1234",
        value("negotiate, accept, accept-language"),
    )
    .unwrap()
}

#[test]
fn builds_list_responses() {
    let head = variants()
        .list(StatusCode::MULTIPLE_CHOICES, Some(b"\"blah\""))
        .unwrap();
    assert_eq!(head.status, StatusCode::MULTIPLE_CHOICES);
    let field = |name: &str| head.headers.get(name).unwrap().as_bytes();
    assert_eq!(field("tcn"), b"list");
    assert_eq!(field("alternates"), variants().alternates().as_bytes());
    assert_eq!(field("vary"), b"negotiate, accept, accept-language");
    assert_eq!(field("etag"), b"\"blah;1234\"");
    let plain = variants().list(StatusCode::OK, None).unwrap();
    assert!(!plain.headers.contains("etag"));
    for status in [StatusCode::NOT_MODIFIED, StatusCode::CONTINUE] {
        assert_eq!(variants().list(status, None), Err(InvalidTcn));
    }
    assert_eq!(
        variants().list(StatusCode::OK, Some(b"blah")),
        Err(InvalidTcn)
    );
    for (alternates, validator, vary) in [
        (" ", "1", "*"),
        ("x", "1", ""),
        ("x", "", "*"),
        ("x", "a;b", "*"),
        ("x", "1", "a b"),
        ("x", "1", "*, a"),
    ] {
        assert_eq!(
            VariantList::new(value(alternates), validator, value(vary)),
            Err(InvalidTcn)
        );
    }
}

fn variant() -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers
        .append(HeaderName::from_static("vary"), value("cookie"));
    head.headers
        .append(HeaderName::from_static("vary"), value("user-agent"));
    head.headers
        .append(HeaderName::from_static("etag"), value(" \"gonkyyyy\" "));
    head.headers.append(
        HeaderName::from_static("content-location"),
        value("/elsewhere"),
    );
    head.headers
        .append(HeaderName::ALTERNATES, value("{\"x\"}"));
    head
}

#[test]
fn builds_choice_responses() {
    let head = variants().choice(variant(), "paper.1", true, None).unwrap();
    assert_eq!(head.status, StatusCode::OK);
    let all = |name: &'static str| -> Vec<Vec<u8>> {
        head.headers
            .get_all(name)
            .map(|value| value.as_bytes().to_vec())
            .collect()
    };
    assert_eq!(all("tcn"), [b"choice"]);
    assert_eq!(all("content-location"), [b"paper.1"]);
    assert_eq!(all("variant-vary"), [&b"cookie"[..], b"user-agent"]);
    // HTTP/1.1 caches see the list's and the variant's fields.
    assert_eq!(
        all("vary"),
        [b"negotiate, accept, accept-language, cookie, user-agent"]
    );
    assert_eq!(all("alternates"), [variants().alternates().as_bytes()]);
    assert_eq!(all("etag"), [b"\"gonkyyyy;1234\""]);
    assert_eq!(
        Tcn::from_headers(&head.headers)
            .unwrap()
            .unwrap()
            .response_type(),
        Some(ResponseType::Choice)
    );

    // Without the list, the variant's own Alternates is still dropped.
    let bare = variants()
        .choice(variant(), "paper.1", false, Some(ServerOverride::Keep))
        .unwrap();
    assert!(!bare.headers.contains("alternates"));
    assert_eq!(bare.headers.get("tcn").unwrap().as_bytes(), b"choice, keep");
    // `re-choose` requires the list.
    let again = variants()
        .choice(variant(), "paper.1", false, Some(ServerOverride::ReChoose))
        .unwrap();
    assert!(again.headers.contains("alternates"));
}

#[test]
fn keeps_choice_details() {
    // A weak tag stays weak; a query names the same neighbor.
    let mut weak = ResponseHead::new(StatusCode::OK);
    weak.headers
        .append(HeaderName::from_static("etag"), value("W/\"x\""));
    weak.headers
        .append(HeaderName::VARIANT_VARY, value("accept-charset"));
    let head = variants().choice(weak, "paper.1?v=2", true, None).unwrap();
    let field = |name: &str| head.headers.get(name).unwrap().as_bytes();
    assert_eq!(field("etag"), b"W/\"x;1234\"");
    assert_eq!(field("content-location"), b"paper.1?v=2");
    // Without a Vary of its own, the variant gets the list's.
    assert_eq!(field("vary"), b"negotiate, accept, accept-language");
    // A Variant-Vary the variant had is kept (step c only adds).
    assert_eq!(field("variant-vary"), b"accept-charset");

    // `*` on either side makes `Vary: *`.
    let mut any = ResponseHead::new(StatusCode::OK);
    any.headers
        .append(HeaderName::from_static("vary"), value("*"));
    let head = variants().choice(any, "paper.1", true, None).unwrap();
    assert_eq!(head.headers.get("vary").unwrap().as_bytes(), b"*");
    let star = VariantList::new(value("x"), "1", value("*")).unwrap();
    let head = star.choice(variant(), "paper.1", true, None).unwrap();
    assert_eq!(head.headers.get("vary").unwrap().as_bytes(), b"*");
    // A field the list already varies on is listed once.
    let mut same = ResponseHead::new(StatusCode::OK);
    same.headers
        .append(HeaderName::from_static("vary"), value("Accept, x-a"));
    let head = variants().choice(same, "paper.1", true, None).unwrap();
    assert_eq!(
        head.headers.get("vary").unwrap().as_bytes(),
        b"negotiate, accept, accept-language, x-a"
    );
}

#[test]
fn refuses_negotiating_variants() {
    let mut negotiating = variant();
    negotiating.headers.append(HeaderName::TCN, value("list"));
    let head = variants()
        .choice(negotiating, "paper.1", true, None)
        .unwrap();
    assert_eq!(head, variant_also_negotiates());
    assert_eq!(head.status.as_u16(), 506);
    assert!(head.headers.is_empty());

    let mut not_modified = variant();
    not_modified.status = StatusCode::NOT_MODIFIED;
    assert_eq!(
        variants().choice(not_modified, "paper.1", true, None),
        Err(InvalidTcn)
    );
    for location in ["", "a b", "a\"b", "a\r\nb", "\u{e9}"] {
        assert_eq!(
            variants().choice(variant(), location, true, None),
            Err(InvalidTcn)
        );
    }
    for location in [
        "http://evil.example/x",
        "//evil.example/x",
        "/other/dir",
        "sub/x",
        "../x",
        "..",
        ".",
        "x:y",
        "?q",
        "x#f",
    ] {
        assert_eq!(
            variants().choice(variant(), location, true, None),
            Err(InvalidTcn),
            "{location}"
        );
    }
    let mut bad_vary = variant();
    bad_vary
        .headers
        .append(HeaderName::from_static("vary"), value("a b"));
    assert_eq!(
        variants().choice(bad_vary, "paper.1", true, None),
        Err(InvalidTcn)
    );
    let mut two_tags = variant();
    two_tags
        .headers
        .append(HeaderName::from_static("etag"), value("\"b\""));
    assert_eq!(
        variants().choice(two_tags, "paper.1", true, None),
        Err(InvalidTcn)
    );
    let mut bad_tag = ResponseHead::new(StatusCode::OK);
    bad_tag
        .headers
        .append(HeaderName::from_static("etag"), value("plain"));
    assert_eq!(
        variants().choice(bad_tag, "paper.1", true, None),
        Err(InvalidTcn)
    );
}
