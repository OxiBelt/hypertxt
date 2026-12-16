use alloc::vec;
use alloc::vec::Vec;

use super::*;

fn parse(value: &str) -> Result<ProxyStatus, InvalidProxyStatus> {
    ProxyStatus::parse_lines([value])
}

#[test]
fn rfc_9209_examples() {
    // §2.
    let f = parse("revproxy1.example.net, ExampleCDN").unwrap();
    let names: Vec<_> = f.members().iter().map(Member::name).collect();
    assert_eq!(names, ["revproxy1.example.net", "ExampleCDN"]);

    // §2.1.1.
    let f = parse("ExampleCDN; error=connection_timeout").unwrap();
    let error = f.members()[0].error().unwrap();
    assert_eq!(error, ErrorType::ConnectionTimeout);
    assert_eq!(
        error.recommended_status(),
        Some(StatusCode::GATEWAY_TIMEOUT)
    );
    assert!(error.intermediary_only());
    let f = parse("r34.example.net; error=http_request_error, ExampleCDN").unwrap();
    assert_eq!(f.members()[0].error(), Some(ErrorType::HttpRequestError));
    assert_eq!(f.members()[1].error(), None);

    // §2.1.2 to §2.1.5.
    let f = parse("cdn.example.org; next-hop=backend.example.org:8001").unwrap();
    assert_eq!(f.members()[0].next_hop(), Some("backend.example.org:8001"));
    let f = parse(r#""proxy.example.org"; next-protocol=h2"#).unwrap();
    assert_eq!(f.members()[0].name(), "proxy.example.org");
    assert_eq!(f.members()[0].next_protocol(), Some(&b"h2"[..]));
    let f = parse("ExampleCDN; received-status=200").unwrap();
    assert_eq!(f.members()[0].received_status(), Some(StatusCode::OK));
    let f = parse(
        r#"proxy.example.net; error="http_protocol_error"; details="Malformed response header: space before colon""#,
    )
    .unwrap();
    let m = &f.members()[0];
    // A String where a Token belongs is ignored.
    assert_eq!(m.error(), None);
    assert_eq!(
        m.details(),
        Some("Malformed response header: space before colon")
    );
}

#[test]
fn wrong_types_are_ignored() {
    let f = parse(
        "p; error=1; next-hop=?1; next-protocol=1.5; received-status=\"200\"; details=x; unknown=1",
    )
    .unwrap();
    let m = &f.members()[0];
    assert_eq!(m.error(), None);
    assert_eq!(m.next_hop(), None);
    assert_eq!(m.next_protocol(), None);
    assert_eq!(m.received_status(), None);
    assert_eq!(m.details(), None);
    assert_eq!(m.param("unknown"), Some(&BareItem::Integer(1)));
    let f =
        parse("p; received-status=1000, q; received-status=-1, r; next-protocol=:aDI=:").unwrap();
    assert_eq!(f.members()[0].received_status(), None);
    assert_eq!(f.members()[1].received_status(), None);
    assert_eq!(f.members()[2].next_protocol(), Some(&b"h2"[..]));
}

#[test]
fn invalid_fields() {
    for value in [
        "1", "?1", "(a b)", "p, 2", "p;", "p,,", ":aGk=:", "\"\"", "p, \"\"",
    ] {
        assert_eq!(parse(value), Err(InvalidProxyStatus), "{value}");
    }
    assert!(
        ProxyStatus::parse_lines(Vec::<&[u8]>::new())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn error_types() {
    for (name, status, only) in [
        ("dns_timeout", Some(504), true),
        ("dns_error", Some(502), true),
        ("destination_not_found", Some(500), true),
        ("destination_unavailable", Some(503), true),
        ("connection_terminated", Some(502), false),
        ("connection_limit_reached", Some(503), true),
        ("http_request_error", None, true),
        ("http_request_denied", Some(403), true),
        ("proxy_internal_response", None, true),
        ("proxy_loop_detected", Some(502), true),
        ("incremental_refused", Some(501), true),
        ("future_error", None, false),
    ] {
        let error = ErrorType::from_token(&Token::new(name).unwrap());
        assert_eq!(error.as_str(), name);
        assert_eq!(
            error.recommended_status().map(StatusCode::as_u16),
            status,
            "{name}"
        );
        assert_eq!(error.intermediary_only(), only, "{name}");
    }
    assert!(matches!(
        ErrorType::from_token(&Token::new("future_error").unwrap()),
        ErrorType::Other(_)
    ));
}

#[test]
fn building_members() {
    let m = Member::new("ExampleCDN")
        .unwrap()
        .with_error(ErrorType::DnsError)
        .with_param("rcode", BareItem::String("NXDOMAIN".into()))
        .unwrap()
        .with_next_hop("2001:db8::1")
        .unwrap()
        .with_next_protocol(b"h2")
        .unwrap()
        .with_received_status(StatusCode::BAD_GATEWAY)
        .with_details("no such name")
        .unwrap();
    assert_eq!(
        m.to_header_value().unwrap(),
        r#"ExampleCDN;error=dns_error;rcode="NXDOMAIN";next-hop="2001:db8::1";next-protocol=h2;received-status=502;details="no such name""#
    );
    // A name that is not a Token is a String; non-ASCII names fail.
    assert_eq!(
        Member::new("proxy 3").unwrap().to_header_value().unwrap(),
        r#""proxy 3""#
    );
    assert!(Member::new("").is_err());
    assert!(Member::new("prox\u{e9}").is_err());
    assert!(m.clone().with_details("\u{e9}").is_err());
    assert!(m.clone().with_param("Bad", BareItem::Integer(1)).is_err());
    // An ALPN identifier that is not a Token is a Byte Sequence.
    let m = Member::new("p")
        .unwrap()
        .with_next_protocol(&[0xff, 0x01])
        .unwrap();
    assert_eq!(m.to_header_value().unwrap(), "p;next-protocol=:/wE=:");
    assert_eq!(m.next_protocol(), Some(&[0xff, 0x01][..]));
    assert!(Member::new("p").unwrap().with_next_protocol(b"").is_err());
}

#[test]
fn appending_and_round_trips() {
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::PROXY_STATUS,
        HeaderValue::from_static("SomeOtherProxy"),
    );
    let member = Member::new("ThisProxy").unwrap();
    append(&mut headers, &member).unwrap();
    let f = ProxyStatus::from_headers(&headers).unwrap();
    assert_eq!(f.to_header_value().unwrap(), "SomeOtherProxy, ThisProxy");
    assert_eq!(ProxyStatus::new().to_header_value(), None);
    let mut f2 = ProxyStatus::new();
    f2.push(Member::new("SomeOtherProxy").unwrap());
    f2.push(member);
    assert_eq!(f, f2);
}

#[test]
fn trailer_promotion() {
    // RFC 9209 §2.
    let mut header = parse("SomeOtherProxy, ThisProxy, ThisProxy").unwrap();
    let trailer = parse("ThisProxy; error=read_timeout, Missing; error=x").unwrap();
    promote(&mut header, &trailer);
    assert_eq!(
        header.to_header_value().unwrap(),
        "SomeOtherProxy, ThisProxy;error=read_timeout, ThisProxy"
    );
}

#[test]
fn next_hop_aliases() {
    // RFC 9532 §2.
    let f = parse(
        r#"proxy.example.net; next-hop="2001:db8::1"; next-hop-aliases="tracker.example.com,service1.example.com""#,
    )
    .unwrap();
    assert_eq!(
        f.members()[0].next_hop_aliases().unwrap().unwrap(),
        ["tracker.example.com", "service1.example.com"]
    );
    // §2.1: a comma, an escaped dot and an escaped backslash.
    let f = parse(
        r#"p; next-hop-aliases="comma%2Cname.example.com,dot%5C.label.example.com,backslash%5C%5Cname.example.com""#,
    )
    .unwrap();
    let names = f.members()[0].next_hop_aliases().unwrap().unwrap();
    assert_eq!(
        names,
        [
            "comma,name.example.com",
            r"dot\.label.example.com",
            r"backslash\\name.example.com"
        ]
    );
    let m = Member::new("p")
        .unwrap()
        .with_next_hop_aliases(names.iter().map(String::as_str))
        .unwrap();
    assert_eq!(
        m.to_header_value().unwrap(),
        r#"p;next-hop-aliases="comma%2Cname.example.com,dot%5C.label.example.com,backslash%5C%5Cname.example.com""#
    );
    // No CNAME records: the empty string.
    let m = Member::new("p")
        .unwrap()
        .with_next_hop_aliases(vec![])
        .unwrap();
    assert_eq!(m.to_header_value().unwrap(), r#"p;next-hop-aliases="""#);
    assert_eq!(m.next_hop_aliases().unwrap().unwrap(), Vec::<String>::new());
    // Invalid names.
    for value in ["a,,b", "%zz", "bad%5Cescape", "%FF", "trailing,"] {
        let m = Member::new("p")
            .unwrap()
            .with_param("next-hop-aliases", BareItem::String(value.into()))
            .unwrap();
        assert_eq!(
            m.next_hop_aliases(),
            Some(Err(InvalidProxyStatus)),
            "{value}"
        );
    }
    assert!(
        Member::new("p")
            .unwrap()
            .with_next_hop_aliases(["a\\b"])
            .is_err()
    );
    assert!(
        Member::new("p")
            .unwrap()
            .with_next_hop_aliases([""])
            .is_err()
    );
    assert_eq!(Member::new("p").unwrap().next_hop_aliases(), None);
}
