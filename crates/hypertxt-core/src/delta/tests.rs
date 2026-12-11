use super::*;

fn names(accept: &AcceptIm) -> Vec<(&str, u16)> {
    accept.entries().map(|(im, q)| (im.name(), q)).collect()
}

#[test]
fn parses_accept_im() {
    let accept =
        AcceptIm::parse(b"VCDIFF, gdiff;q=0.3 ,, diffe;x=\"a, b\";q=0, identity;q=0.5").unwrap();
    assert_eq!(
        names(&accept),
        [
            ("vcdiff", 1000),
            ("gdiff", 300),
            ("diffe", 0),
            ("identity", 500)
        ]
    );
    let diffe = accept.entries().nth(2).unwrap().0;
    assert_eq!(
        diffe.params().collect::<Vec<_>>(),
        [("x", Some("\"a, b\""))]
    );
    assert!(accept.accepts("vcdiff") && accept.accepts("GDIFF"));
    assert!(!accept.accepts("diffe") && !accept.accepts("gzip"));
    assert_eq!(accept.weight("identity"), 500);
    assert!(accept.wants_delta());
    assert_eq!(accept.preferred_delta(&["gdiff", "vcdiff"]), Some("vcdiff"));
    assert_eq!(accept.preferred_delta(&["gdiff", "diffe"]), Some("gdiff"));
    assert_eq!(accept.preferred_delta(&["diffe", "gzip"]), None);
    assert_eq!(
        accept.to_header_value().as_bytes(),
        b"vcdiff, gdiff;q=0.3, diffe;x=\"a, b\";q=0, identity;q=0.5"
    );
    assert_eq!(
        AcceptIm::parse(accept.to_header_value().as_bytes()),
        Ok(accept)
    );

    // `identity` is acceptable unless refused.
    let plain = AcceptIm::parse(b"gzip").unwrap();
    assert!(plain.accepts("identity") && !plain.wants_delta());
    assert!(
        !AcceptIm::parse(b"identity;q=0")
            .unwrap()
            .accepts("identity")
    );
}

#[test]
fn refuses_invalid_fields() {
    for bad in [
        &b""[..],
        b",",
        b"vc diff",
        b"vcdiff;",
        b"vcdiff;q",
        b"vcdiff;q=2",
        b"vcdiff;q=0.1234",
        b"vcdiff;q=1.5",
        b"vcdiff;q=0.5;x=y",
        b"vcdiff;q=0.5;q=0.5",
        b"vcdiff;x=\"open",
        b"vcdiff;x=",
        b"vcdiff x",
        b"vcdiff;x=a\r\n",
        b"\"vcdiff\"",
    ] {
        assert_eq!(
            AcceptIm::parse(bad),
            Err(InvalidDelta),
            "{:?}",
            core::str::from_utf8(bad)
        );
    }
    assert_eq!(Im::parse(b"vcdiff;q=1"), Err(InvalidDelta));
    assert_eq!(Im::parse(b"identity"), Err(InvalidDelta));
    assert_eq!(Im::parse(b""), Err(InvalidDelta));
    assert_eq!(InstanceManipulation::new("a b"), Err(InvalidDelta));
    let vcdiff = InstanceManipulation::new("vcdiff").unwrap();
    assert_eq!(AcceptIm::new([(vcdiff, 1001)]), Err(InvalidDelta));
}

#[test]
fn reads_im() {
    let im = Im::parse(b"diffe, deflate;level=9, range").unwrap();
    let applied: Vec<_> = im
        .manipulations()
        .iter()
        .map(InstanceManipulation::name)
        .collect();
    assert_eq!(applied, ["diffe", "deflate", "range"]);
    assert_eq!(
        im.delta_coding().map(InstanceManipulation::name),
        Some("diffe")
    );
    assert_eq!(
        im.to_header_value().as_bytes(),
        b"diffe, deflate;level=9, range"
    );
    assert_eq!(Im::parse(b"gzip").unwrap().delta_coding(), None);
    let mut headers = HeaderMap::new();
    headers.append(HeaderName::IM, HeaderValue::from_static("vcdiff"));
    headers.append(HeaderName::IM, HeaderValue::from_static("gzip"));
    assert_eq!(
        Im::from_headers(&headers)
            .unwrap()
            .unwrap()
            .manipulations()
            .len(),
        2
    );
    assert_eq!(Im::from_headers(&HeaderMap::new()), Ok(None));
}

#[test]
fn negotiates() {
    let accept = AcceptIm::parse(b"vcdiff").unwrap();
    let mut headers = HeaderMap::new();
    assert_eq!(ask(&mut headers, &accept, &[]), Err(InvalidDelta));
    assert_eq!(ask(&mut headers, &accept, &[b"v1"]), Err(InvalidDelta));
    ask(&mut headers, &accept, &[b"\"v1\"", b"W/\"v,2\""]).unwrap();
    assert_eq!(
        headers.get(IF_NONE_MATCH).unwrap().as_bytes(),
        b"\"v1\", W/\"v,2\""
    );
    let request = DeltaRequest::from_headers(&headers).unwrap().unwrap();
    assert_eq!(request.bases, [b"\"v1\"".to_vec(), b"W/\"v,2\"".to_vec()]);

    // Not a delta request: no delta coding, or no entity tag.
    let mut plain = HeaderMap::new();
    plain.insert(HeaderName::A_IM, HeaderValue::from_static("gzip"));
    plain.insert(IF_NONE_MATCH, HeaderValue::from_static("\"v1\""));
    assert_eq!(DeltaRequest::from_headers(&plain), Ok(None));
    plain.insert(HeaderName::A_IM, HeaderValue::from_static("vcdiff"));
    plain.insert(IF_NONE_MATCH, HeaderValue::from_static("*"));
    assert_eq!(DeltaRequest::from_headers(&plain), Ok(None));
    assert_eq!(DeltaRequest::from_headers(&HeaderMap::new()), Ok(None));
    plain.insert(IF_NONE_MATCH, HeaderValue::from_static("v1"));
    assert_eq!(DeltaRequest::from_headers(&plain), Err(InvalidDelta));

    let im = Im::parse(b"vcdiff").unwrap();
    let head = im_used(&im, Some(b"\"v1\"")).unwrap();
    assert_eq!(head.status, StatusCode::IM_USED);
    assert_eq!(
        head.headers.get(HeaderName::IM).unwrap().as_bytes(),
        b"vcdiff"
    );
    assert_eq!(delta_base(&head.headers), Ok(Some(&b"\"v1\""[..])));
    assert_eq!(im_used(&im, Some(b"v1")).err(), Some(InvalidDelta));
    assert_eq!(delta_base(&HeaderMap::new()), Ok(None));
    assert_eq!(not_acceptable().status, StatusCode::NOT_ACCEPTABLE);
}

#[test]
fn writes_weights() {
    let mut out = String::new();
    for q in [0, 1, 10, 100, 120, 999, 1000] {
        out.clear();
        write_qvalue(q, &mut out);
        assert_eq!(qvalue(out.as_bytes()), Some(q), "{out}");
    }
}
