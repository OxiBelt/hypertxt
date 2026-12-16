use super::*;

fn names(accept: &AcceptIm) -> Vec<(&str, u16)> {
    accept.entries().map(|(im, q)| (im.name(), q)).collect()
}

fn value(text: &str) -> HeaderValue {
    HeaderValue::from_bytes(text.as_bytes()).unwrap()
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

    // `Q` is `q`; `1.000` is 1; the first listing of a name counts.
    let upper = AcceptIm::parse(b"vcdiff;Q=1.000, gdiff ; x=1 ;q=0.5, vcdiff;q=0").unwrap();
    assert_eq!(
        names(&upper),
        [("vcdiff", 1000), ("gdiff", 500), ("vcdiff", 0)]
    );
    assert!(upper.accepts("vcdiff"));
    // `0.` is a qvalue (RFC 9110 §12.4.2: "0" [ "." 0*3DIGIT ]).
    assert_eq!(
        names(&AcceptIm::parse(b"vcdiff;q=0.").unwrap()),
        [("vcdiff", 0)]
    );
    // Any other token is a delta coding (RFC 3229 §10.1).
    assert!(AcceptIm::parse(b"*").unwrap().wants_delta());
    // A line of empty elements adds nothing.
    let mut lines = HeaderMap::new();
    lines.append(HeaderName::A_IM, value(" , "));
    lines.append(HeaderName::A_IM, value("vcdiff"));
    let both = AcceptIm::from_headers(&lines).unwrap().unwrap();
    assert_eq!(names(&both), [("vcdiff", 1000)]);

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
        b"vcdiff;q=\"0.5\"",
        b"vcdiff;q=0.5;x=y",
        b"vcdiff;q=0.5;q=0.5",
        b"vcdiff ; q = 0.5",
        b"vcdiff;q =0.5",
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

    let diffe = InstanceManipulation::new("diffe").unwrap();
    assert_eq!(diffe.clone().with_param("q", Some("1")), Err(InvalidDelta));
    assert_eq!(
        diffe.clone().with_param("x", Some("a b")),
        Err(InvalidDelta)
    );
    assert_eq!(
        diffe.clone().with_param("x", Some("\"a\"b")),
        Err(InvalidDelta)
    );
    let with = diffe.with_param("X", Some("\"a b\"")).unwrap();
    assert_eq!(with.params().collect::<Vec<_>>(), [("x", Some("\"a b\""))]);
    let im = Im::new([with]).unwrap();
    assert_eq!(im.to_header_value().as_bytes(), b"diffe;x=\"a b\"");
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
    headers.append(HeaderName::IM, value("vcdiff"));
    headers.append(HeaderName::IM, value(""));
    headers.append(HeaderName::IM, value("gzip"));
    let both = Im::from_headers(&headers).unwrap().unwrap();
    assert_eq!(both.manipulations().len(), 2);
    assert_eq!(Im::from_headers(&HeaderMap::new()), Ok(None));
}

#[test]
fn negotiates() {
    let accept = AcceptIm::parse(b"vcdiff").unwrap();
    let mut headers = HeaderMap::new();
    assert_eq!(ask(&mut headers, &accept, &[]), Err(InvalidDelta));
    assert_eq!(ask(&mut headers, &accept, &[b"v1"]), Err(InvalidDelta));
    assert_eq!(
        ask(&mut headers, &accept, &[b"W/\"v1\""]),
        Err(InvalidDelta)
    );
    // Entity tags have no escapes: a backslash is a character.
    ask(&mut headers, &accept, &[b"\"v1\\\"", b"\"v,2\""]).unwrap();
    assert_eq!(
        headers.get(IF_NONE_MATCH).unwrap().as_bytes(),
        b"\"v1\\\", \"v,2\""
    );
    let request = DeltaRequest::from_headers(&headers).unwrap().unwrap();
    assert_eq!(request.bases, [b"\"v1\\\"".to_vec(), b"\"v,2\"".to_vec()]);
    // Weak tags are no bases.
    headers.insert(IF_NONE_MATCH, value("W/\"w\", \"s\""));
    let request = DeltaRequest::from_headers(&headers).unwrap().unwrap();
    assert_eq!(request.bases, [b"\"s\"".to_vec()]);
    headers.insert(IF_NONE_MATCH, value("W/\"w\""));
    assert_eq!(DeltaRequest::from_headers(&headers), Ok(None));
    for bad in [
        "*, \"a\"", "\"a\", *", "*, *", "W/", "w/\"a\"", "\"open", "v1",
    ] {
        headers.insert(IF_NONE_MATCH, value(bad));
        assert_eq!(
            DeltaRequest::from_headers(&headers),
            Err(InvalidDelta),
            "{bad}"
        );
    }

    // Not a delta request: no delta coding, or no entity tag.
    let mut plain = HeaderMap::new();
    plain.insert(HeaderName::A_IM, value("gzip"));
    plain.insert(IF_NONE_MATCH, value("\"v1\""));
    assert_eq!(DeltaRequest::from_headers(&plain), Ok(None));
    // Without a delta coding, If-None-Match is not looked at.
    plain.insert(IF_NONE_MATCH, value("bad"));
    assert_eq!(DeltaRequest::from_headers(&plain), Ok(None));
    plain.insert(HeaderName::A_IM, value("vcdiff"));
    plain.insert(IF_NONE_MATCH, value("*"));
    assert_eq!(DeltaRequest::from_headers(&plain), Ok(None));
    assert_eq!(DeltaRequest::from_headers(&HeaderMap::new()), Ok(None));
    assert_eq!(not_acceptable().status, StatusCode::NOT_ACCEPTABLE);
}

#[test]
fn answers_with_226() {
    let im = Im::parse(b"vcdiff").unwrap();
    let head = im_used(&im, b"\"v2\"", Some(b"\"v1\"")).unwrap();
    assert_eq!(head.status, StatusCode::IM_USED);
    assert_eq!(
        head.headers.get(HeaderName::IM).unwrap().as_bytes(),
        b"vcdiff"
    );
    assert_eq!(head.headers.get(ETAG).unwrap().as_bytes(), b"\"v2\"");
    assert_eq!(delta_base(&head.headers), Ok(Some(&b"\"v1\""[..])));
    // A delta needs a strong base; other manipulations take none.
    for base in [Some(&b"v1"[..]), Some(b"W/\"v1\""), None] {
        assert_eq!(im_used(&im, b"\"v2\"", base).err(), Some(InvalidDelta));
    }
    assert_eq!(
        im_used(&im, b"v2", Some(b"\"v1\"")).err(),
        Some(InvalidDelta)
    );
    let gzip = Im::parse(b"gzip").unwrap();
    assert_eq!(
        im_used(&gzip, b"\"v2\"", Some(b"\"v1\"")).err(),
        Some(InvalidDelta)
    );
    assert!(im_used(&gzip, b"W/\"v2\"", None).is_ok());

    let mut two = HeaderMap::new();
    two.append(HeaderName::DELTA_BASE, value("\"a\""));
    two.append(HeaderName::DELTA_BASE, value("\"b\""));
    assert_eq!(delta_base(&two), Err(InvalidDelta));
    two.insert(HeaderName::DELTA_BASE, value(" \"a\"\t"));
    assert_eq!(delta_base(&two), Ok(Some(&b"\"a\""[..])));
    assert_eq!(delta_base(&HeaderMap::new()), Ok(None));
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

#[cfg(feature = "cache")]
#[test]
fn reads_retain() {
    use crate::cache::CacheControl;
    let read = |text: &str| retain(&CacheControl::parse(text.as_bytes()).unwrap());
    assert_eq!(read("max-age=60"), None);
    assert_eq!(read("retain"), Some(Ok(Retain::Unbounded)));
    assert_eq!(read("retain=3600, max-age=0"), Some(Ok(Retain::For(3600))));
    assert_eq!(read("retain=\"10\""), Some(Ok(Retain::For(10))));
    assert_eq!(read("retain=soon"), Some(Err(InvalidDelta)));
    assert!(Retain::Unbounded.is_base_at(u64::MAX));
    assert!(Retain::For(3600).is_base_at(3599));
    assert!(!Retain::For(3600).is_base_at(3600));
    assert!(!Retain::For(0).is_base_at(0));
}
