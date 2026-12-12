use super::*;
use crate::tcn::FeatureElement;

fn tag(text: &str) -> FeatureTag {
    FeatureTag::new(text).unwrap()
}

fn value(text: &str) -> TagValue {
    TagValue::new(text)
}

/// The `Accept-Features` example of RFC 2295 §8.2.
const EXAMPLE: &[u8] =
    b"blex, !blebber, colordepth={5}, !screenwidth, paper = A4, paper!=\"A2\", x-version=104, *";

#[test]
fn parses_the_rfc_example() {
    let accept = AcceptFeatures::parse(EXAMPLE).unwrap();
    assert_eq!(
        accept.exprs().cloned().collect::<Vec<_>>(),
        [
            FeatureExpr::Present(tag("blex")),
            FeatureExpr::Absent(tag("blebber")),
            FeatureExpr::Exactly(tag("colordepth"), value("5")),
            FeatureExpr::Absent(tag("screenwidth")),
            FeatureExpr::Equals(tag("paper"), value("A4")),
            FeatureExpr::NotEquals(tag("paper"), value("A2")),
            FeatureExpr::Equals(tag("x-version"), value("104")),
            FeatureExpr::Any,
        ]
    );
    assert!(!accept.is_complete());
    assert_eq!(
        accept.to_header_value().as_bytes(),
        b"blex, !blebber, colordepth={5}, !screenwidth, paper=A4, paper!=A2, x-version=104, *"
    );
    assert_eq!(
        AcceptFeatures::parse(accept.to_header_value().as_bytes()).unwrap(),
        accept
    );
}

#[test]
fn determines_what_the_rfc_example_tells() {
    let accept = AcceptFeatures::parse(EXAMPLE).unwrap();
    let truth = |text: &str| accept.truth(&Predicate::parse(text.as_bytes()).unwrap());
    for text in [
        "blex",
        "colordepth=[4-]",
        "colordepth!=6",
        "colordepth",
        "!screenwidth",
        "paper=A4",
        "colordepth=[4-6]",
        // A listed value from 100 up makes the highest one so too.
        "x-version=[100-]",
    ] {
        assert_eq!(truth(text), Some(true), "{text}");
    }
    for text in [
        "!blex",
        "blebber",
        "colordepth=6",
        "colordepth=foo",
        "!colordepth",
        "screenwidth",
        "screenwidth=640",
        "screenwidth!=640",
        "paper=A2",
        // A listed value above 99 makes the highest one so too.
        "x-version=[-99]",
    ] {
        assert_eq!(truth(text), Some(false), "{text}");
    }
    for text in [
        "UA-media=stationary",
        "UA-media!=screen",
        "paper!=a0",
        "x-version=[100-300]",
        "x-version=[200-300]",
        "x-version=99",
        "UA-media=screen",
        "paper=A0",
        "paper=a4",
        "x-version=[100-199]",
        "wuxta",
    ] {
        assert_eq!(truth(text), None, "{text}");
    }
}

#[test]
fn completes_without_a_star() {
    let accept = AcceptFeatures::parse(b"blex, x=1, x=3, y!=2").unwrap();
    assert!(accept.is_complete());
    let truth = |text: &str| accept.truth(&Predicate::parse(text.as_bytes()).unwrap());
    assert_eq!(truth("wuxta"), Some(false));
    assert_eq!(truth("x=2"), Some(false));
    assert_eq!(truth("x=[2-3]"), Some(true));
    assert_eq!(truth("x=[4-]"), Some(false));
    assert_eq!(truth("y"), Some(true));
    assert_eq!(truth("y=2"), Some(false));
    assert_eq!(truth("y=[-]"), Some(false));
    assert_eq!(truth("blex=[-]"), Some(false));
    assert_eq!(truth("nope=[-]"), Some(false));
}

#[test]
fn rates_feature_lists() {
    let accept = AcceptFeatures::parse(EXAMPLE).unwrap();
    let list = FeatureList::parse(b"blex;+1.5 [wuxta colordepth=5];+2 !blebber").unwrap();
    // 1.5 * 2 (the bag is true by its second predicate) * 1.
    assert!((accept.quality(&list).unwrap() - 3.0).abs() < 1e-9);
    let unknown = FeatureList::parse(b"blex [wuxta colordepth=6]").unwrap();
    assert_eq!(accept.quality(&unknown), None);
    let none = FeatureList::new(alloc::vec![FeatureElement::new(Predicate::Present(tag(
        "blebber"
    )))])
    .unwrap();
    assert_eq!(accept.quality(&none), Some(0.0));
    let mut text = "blex;+999.999 ".repeat(150);
    let large = FeatureList::parse(text.as_bytes()).unwrap();
    assert_eq!(accept.quality(&large), Some(f64::MAX));
    text.push_str("blebber;+1-0");
    let zero = FeatureList::parse(text.as_bytes()).unwrap();
    assert_eq!(accept.quality(&zero), Some(0.0));
}

#[test]
fn reads_lines_and_extensions() {
    let mut headers = HeaderMap::new();
    assert_eq!(AcceptFeatures::from_headers(&headers), Ok(None));
    headers.append(HeaderName::ACCEPT_FEATURES, HeaderValue::from_static(""));
    let empty = AcceptFeatures::from_headers(&headers).unwrap().unwrap();
    // An empty field describes an empty feature set.
    assert!(empty.is_complete());
    assert_eq!(empty.truth(&Predicate::Present(tag("a"))), Some(false));
    headers.append(
        HeaderName::ACCEPT_FEATURES,
        HeaderValue::from_static("a ; x = \"1;2\" ;y, *;z=w"),
    );
    let accept = AcceptFeatures::from_headers(&headers).unwrap().unwrap();
    let extensions: Vec<_> = accept
        .extensions()
        .map(|(expr, extensions)| {
            (
                expr.clone(),
                extensions
                    .iter()
                    .map(|e| (e.name(), e.value()))
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(
        extensions,
        [
            (
                FeatureExpr::Present(tag("a")),
                alloc::vec![("x", Some("\"1;2\"")), ("y", None)]
            ),
            (FeatureExpr::Any, alloc::vec![("z", Some("w"))]),
        ]
    );
    assert_eq!(accept.to_header_value().as_bytes(), b"a;x=\"1;2\";y, *;z=w");
    // A tag that starts with `*` is a tag.
    let star = AcceptFeatures::parse(b"*x, x={ \"a b\" }").unwrap();
    assert_eq!(
        star.exprs().cloned().collect::<Vec<_>>(),
        [
            FeatureExpr::Present(tag("*x")),
            FeatureExpr::Exactly(tag("x"), value("a b")),
        ]
    );
    assert_eq!(star.to_header_value().as_bytes(), b"*x, x={a%20b}");
    let tag_star = AcceptFeatures::parse(b"* = x, *;a, * ").unwrap();
    assert_eq!(
        tag_star.exprs().cloned().collect::<Vec<_>>(),
        [
            FeatureExpr::Equals(tag("*"), value("x")),
            FeatureExpr::Any,
            FeatureExpr::Any,
        ]
    );
    assert!(!tag_star.is_complete());
    assert_eq!(
        AcceptFeatures::parse(tag_star.to_header_value().as_bytes()).unwrap(),
        tag_star
    );
    assert_eq!(
        AcceptFeatures::new(alloc::vec![FeatureExpr::Present(tag("*"))])
            .to_header_value()
            .as_bytes(),
        b"\"*\""
    );
    for bad in [
        &b"a=[1-2]"[..],
        b"a={}",
        b"a={1",
        b"a={1 2}",
        b"a b",
        b"a;",
        b"a;=x",
        b"a;x=",
        b"a;x=\"open",
        b"*;",
        b"!",
        b"a=\"\xc3\xa4\"",
    ] {
        assert_eq!(
            AcceptFeatures::parse(bad),
            Err(InvalidTcn),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}
