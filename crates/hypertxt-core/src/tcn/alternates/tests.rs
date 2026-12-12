use super::*;
use crate::tcn::{FeatureSet, FeatureTag};

/// The `Alternates` example of RFC 2295 §8.3.
const EXAMPLE: &[u8] = b"{\"paper.1\" 0.9 {type text/html} {language en}},\r
 {\"paper.2\" 0.7 {type text/html} {language fr}},\r
 {\"paper.3\" 1.0 {type application/postscript}\r
 {language en}},\r
 proxy-rvsa=\"1.0, 2.5\"";

fn unfolded(bytes: &[u8]) -> Vec<u8> {
    // Field values reach the parser without line folding.
    bytes
        .iter()
        .copied()
        .filter(|&b| b != b'\r' && b != b'\n')
        .collect()
}

fn version(major: u16, minor: u16) -> RvsaVersion {
    RvsaVersion { major, minor }
}

#[test]
fn parses_the_rfc_example() {
    let alternates = Alternates::parse(&unfolded(EXAMPLE)).unwrap();
    let variants = alternates.variants();
    assert_eq!(variants.len(), 3);
    let summary: Vec<_> = variants
        .iter()
        .map(|v| {
            (
                v.uri(),
                v.source_quality(),
                v.media_type(),
                v.languages().collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("paper.1", 900, Some("text/html"), alloc::vec!["en"]),
            ("paper.2", 700, Some("text/html"), alloc::vec!["fr"]),
            (
                "paper.3",
                1000,
                Some("application/postscript"),
                alloc::vec!["en"]
            ),
        ]
    );
    assert_eq!(
        alternates.proxy_rvsa(),
        Some(&[version(1, 0), version(2, 5)][..])
    );
    assert!(alternates.proxy_allows(version(1, 3)));
    assert!(!alternates.proxy_allows(version(2, 4)));
    assert!(!alternates.proxy_allows(version(3, 0)));
    let written = alternates.to_header_value();
    assert_eq!(
        written.as_bytes(),
        &b"{\"paper.1\" 0.9 {type text/html} {language en}}, \
           {\"paper.2\" 0.7 {type text/html} {language fr}}, \
           {\"paper.3\" 1 {type application/postscript} {language en}}, \
           proxy-rvsa=\"1.0, 2.5\""[..]
    );
    assert_eq!(Alternates::parse(written.as_bytes()).unwrap(), alternates);
}

#[test]
fn reads_every_attribute() {
    let value = b"{\"a?x=1,2\" 0.5{TYPE text/html; level=\"1}\"} {charset UTF-8} \
        {language en-US, , de} {length 1234} \
        {features !textonly [blebber !wolx] colordepth=3;+0.7} \
        {description \"Caf%C3%A9 \\\"menu\\\" 50%\" fr} {x-y a \"b}\" ;c} {x-flag}}, \
        {\"fallback\"}, x-ext=\"q\", other";
    let alternates = Alternates::parse(value).unwrap();
    let variant = &alternates.variants()[0];
    assert_eq!(variant.uri(), "a?x=1,2");
    assert_eq!(variant.source_quality(), 500);
    assert_eq!(variant.media_type(), Some("text/html; level=\"1}\""));
    assert_eq!(variant.charset(), Some("UTF-8"));
    assert_eq!(variant.languages().collect::<Vec<_>>(), ["en-US", "de"]);
    assert_eq!(variant.length(), Some(1234));
    let features = variant.features().unwrap();
    assert_eq!(features.elements().len(), 3);
    let mut set = FeatureSet::new();
    set.insert(FeatureTag::new("blebber").unwrap());
    assert!((features.quality(&set) - 1.0).abs() < 1e-9);
    assert_eq!(
        variant.description(),
        Some(("Caf\u{e9} \"menu\" 50%", Some("fr")))
    );
    assert_eq!(
        variant.extensions().collect::<Vec<_>>(),
        [("x-y", "a \"b}\" ;c"), ("x-flag", "")]
    );
    assert_eq!(alternates.fallback(), Some("fallback"));
    let directives: Vec<_> = alternates
        .directives()
        .iter()
        .map(|d| (d.name(), d.value()))
        .collect();
    assert_eq!(directives, [("x-ext", Some("\"q\"")), ("other", None)]);
    assert_eq!(alternates.proxy_rvsa(), None);
    assert!(alternates.has_extension_attributes());
    assert!(alternates.proxy_allows(version(9, 9)));
    let written = alternates.to_header_value();
    assert_eq!(
        written.as_bytes(),
        &b"{\"a?x=1,2\" 0.5 {type text/html; level=\"1}\"} {charset UTF-8} \
           {language en-US, de} {length 1234} \
           {features !textonly [blebber !wolx] colordepth=3;+0.7} \
           {description \"Caf%C3%A9 %22menu%22 50%25\" fr} {x-y a \"b}\" ;c} {x-flag}}, \
           {\"fallback\"}, x-ext=\"q\", other"[..]
    );
    assert_eq!(Alternates::parse(written.as_bytes()).unwrap(), alternates);
}

#[test]
fn builds_lists() {
    let features = FeatureList::parse(b"tables").unwrap();
    let variant = VariantDescription::new("paper.5", 900)
        .unwrap()
        .with_type("text/html")
        .unwrap()
        .with_charset("iso-8859-4")
        .unwrap()
        .with_languages(&["fr", "fr-CA"])
        .unwrap()
        .with_length(5327)
        .with_features(features)
        .with_description("A \u{2603}", None)
        .unwrap()
        .with_extension("X-Rating", "\"PG\"")
        .unwrap();
    let alternates = Alternates::new(alloc::vec![variant])
        .with_fallback("paper.txt")
        .unwrap()
        .with_proxy_rvsa(Vec::new())
        .with_directive(Extension::new("x-a", None).unwrap())
        .unwrap();
    let written = alternates.to_header_value();
    assert_eq!(
        written.as_bytes(),
        &b"{\"paper.5\" 0.9 {type text/html} {charset iso-8859-4} \
           {language fr, fr-CA} {length 5327} {features tables} \
           {description \"A %E2%98%83\"} {x-rating \"PG\"}}, \
           {\"paper.txt\"}, proxy-rvsa=\"\", x-a"[..]
    );
    let read = Alternates::parse(written.as_bytes()).unwrap();
    assert_eq!(read, alternates);
    // `proxy-rvsa=""` disables selection by proxies.
    assert!(!read.proxy_allows(version(1, 0)));

    let base = || VariantDescription::new("v", 1000).unwrap();
    assert_eq!(VariantDescription::new("", 1).map(drop), Err(InvalidTcn));
    assert_eq!(VariantDescription::new("a b", 1).map(drop), Err(InvalidTcn));
    assert_eq!(VariantDescription::new("a\"", 1).map(drop), Err(InvalidTcn));
    assert_eq!(
        VariantDescription::new("a", 1001).map(drop),
        Err(InvalidTcn)
    );
    assert_eq!(base().with_type("text").map(drop), Err(InvalidTcn));
    for typed in ["text/html; charset=utf-8", "text/html;a=\"b\"; CharSet = x"] {
        assert_eq!(
            base().with_type(typed).map(drop),
            Err(InvalidTcn),
            "{typed}"
        );
    }
    let quoted = base().with_type("text/html; a=\";charset=x\"").unwrap();
    assert_eq!(quoted.media_type(), Some("text/html; a=\";charset=x\""));
    assert_eq!(base().with_charset("a b").map(drop), Err(InvalidTcn));
    assert_eq!(base().with_languages(&[]).map(drop), Err(InvalidTcn));
    for tag in ["", "e1", "toolongtag", "en-", "en--us", "*"] {
        assert_eq!(base().with_languages(&[tag]).map(drop), Err(InvalidTcn));
    }
    assert_eq!(
        base().with_description("x", Some("1")).map(drop),
        Err(InvalidTcn)
    );
    for (name, value) in [
        ("type", "x"),
        ("a b", "x"),
        ("x", "}"),
        ("x", "{"),
        ("x", "\"open"),
        ("x", "a\r\nb"),
        ("x", " a"),
        ("x", "a\t"),
        ("x", "  "),
    ] {
        assert_eq!(
            base().with_extension(name, value).map(drop),
            Err(InvalidTcn),
            "{name} {value}"
        );
    }
    let once = base().with_extension("x", "1").unwrap();
    assert_eq!(once.with_extension("X", "2").map(drop), Err(InvalidTcn));
    assert_eq!(
        Alternates::default().with_fallback("a b").map(drop),
        Err(InvalidTcn)
    );
    let proxy = Extension::new("proxy-rvsa", Some("\"1.0\"")).unwrap();
    assert_eq!(
        Alternates::default().with_directive(proxy).map(drop),
        Err(InvalidTcn)
    );
}

#[test]
fn refuses_invalid_lists() {
    for bad in [
        &b""[..],
        b" , ",
        b"{\"a\" 1",
        b"{\"a\" 1}}",
        b"{a 1}",
        b"{\"a\" 1.5}",
        b"{\"a\" x}",
        b"{\"a b\" 1}",
        b"{\"a\\\"b\" 1}",
        b"{\"a\" 1 x}",
        b"{\"a\" 1 {type}}",
        b"{\"a\" 1 {type text}}",
        b"{\"a\" 1 {type a/b} {type a/b}}",
        b"{\"a\" 1 {x 1} {X 2}}",
        b"{\"a\" 1 {length x}}",
        b"{\"a\" 1 {length 99999999999999999999}}",
        b"{\"a\" 1 {language}}",
        b"{\"a\" 1 {features}}",
        b"{\"a\" 1 {features [a}}",
        b"{\"a\" 1 {description x}}",
        b"{\"a\" 1 {description \"x\"fr}}",
        b"{\"a\" 1 {description \"%FF\"}}",
        b"{\"a\" 1 {x a{b}}}",
        b"{\"a\"}, {\"b\"}",
        b"{\"a b\"}",
        b"proxy-rvsa=1.0",
        b"proxy-rvsa=\"x\"",
        b"proxy-rvsa=\"1.0\", proxy-rvsa=\"2.0\"",
        b"a b",
        b"{\"a\" 1 {type \xc3\xa4/b}}",
        b"{\"a\" 1 {type text/html;charset=x}}",
        // Stricter than RFC 2068's implied whitespace, by choice.
        b"{\"a\" 1 {description\"x\"}}",
        b"proxy-rvsa",
    ] {
        assert_eq!(
            Alternates::parse(bad).map(drop),
            Err(InvalidTcn),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn reads_lines() {
    let mut headers = HeaderMap::new();
    assert_eq!(Alternates::from_headers(&headers), Ok(None));
    headers.append(
        HeaderName::ALTERNATES,
        HeaderValue::from_static("{\"a\" 1}"),
    );
    headers.append(
        HeaderName::ALTERNATES,
        HeaderValue::from_static("{\"b\" 0.5}, {\"c\"}"),
    );
    let alternates = Alternates::from_headers(&headers).unwrap().unwrap();
    let uris: Vec<_> = alternates.variants().iter().map(|v| v.uri()).collect();
    assert_eq!(uris, ["a", "b"]);
    assert_eq!(alternates.fallback(), Some("c"));
    headers.append(HeaderName::ALTERNATES, HeaderValue::from_static("{\"d\"}"));
    assert_eq!(
        Alternates::from_headers(&headers).map(drop),
        Err(InvalidTcn)
    );
}

#[test]
fn reads_many_attributes_in_linear_time() {
    let mut value = String::from("{\"a\" 1");
    for i in 0..20_000 {
        value.push_str(&alloc::format!(" {{x{i}}}"));
    }
    value.push('}');
    let alternates = Alternates::parse(value.as_bytes()).unwrap();
    assert_eq!(alternates.variants()[0].extensions().count(), 20_000);
    value.insert_str(value.len() - 1, " {x7}");
    assert_eq!(
        Alternates::parse(value.as_bytes()).map(drop),
        Err(InvalidTcn)
    );
    let plain = Alternates::parse(b"{\"a\" 1 {type a/b}}").unwrap();
    assert!(!plain.has_extension_attributes());
}
