//! Tests with the examples of draft-ietf-httpbis-no-vary-search-11.

use alloc::string::String;
use alloc::vec::Vec;

use super::*;

fn config(value: &'static str) -> VariationConfig {
    let mut headers = HeaderMap::new();
    headers.insert(HeaderName::NO_VARY_SEARCH, HeaderValue::from_static(value));
    VariationConfig::from_headers(&headers)
}

fn list(names: &[&str]) -> Params {
    Params::List(names.iter().map(|n| String::from(*n)).collect())
}

fn uri(text: &str) -> Reference {
    Reference::parse(text.as_bytes()).unwrap()
}

#[test]
fn absent_or_unparsable_fields_give_the_default() {
    assert!(VariationConfig::from_headers(&HeaderMap::new()).is_default());
    assert!(config("key-order=").is_default());
    assert!(config("(a b)").is_default());
    assert!(config("params=(\"a\"").is_default());
}

#[test]
fn table_1_parsing() {
    let c = config("key-order");
    assert_eq!(c.no_vary_params(), &list(&[]));
    assert_eq!(c.vary_params(), &Params::Wildcard);
    assert!(!c.varies_on_key_order());
    assert_eq!(config("key-order=?1"), c);

    let c = config("params=(\"a\")");
    assert_eq!(c.no_vary_params(), &list(&["a"]));
    assert_eq!(c.vary_params(), &Params::Wildcard);
    assert!(c.varies_on_key_order());

    let c = config("except=(\"x\")");
    assert_eq!(c.no_vary_params(), &Params::Wildcard);
    assert_eq!(c.vary_params(), &list(&["x"]));

    let c = config("params=()");
    assert_eq!(c.no_vary_params(), &list(&[]));
    assert_eq!(c.vary_params(), &Params::Wildcard);
    assert!(c.is_default());

    let c = config("except=()");
    assert_eq!(c.no_vary_params(), &Params::Wildcard);
    assert_eq!(c.vary_params(), &list(&[]));
}

#[test]
fn table_2_invalid_inputs() {
    for value in [
        "key-order=\"not a boolean\"",
        "params=\"not an inner list\"",
        "params=(not-a-string)",
        "params=?0",
        "params=?1",
        "params=?1, except=(\"x\")",
        "params=(\"a\"), except=(\"x\")",
        "params=(), except=()",
        "except=\"not an inner list\"",
        "except=(not-a-string)",
        "except=?1",
    ] {
        assert!(config(value).is_default(), "{value}");
    }
}

#[test]
fn table_3_conventional_forms() {
    assert_eq!(config("key-order=?1"), config("key-order"));
    assert_eq!(
        config("except=(\"x\"), key-order"),
        config("key-order, except=(\"x\")")
    );
    assert!(config("params=()").is_default());
    assert!(config("key-order=?0").is_default());
    assert_eq!(
        config("except=(\"x\"), key-order")
            .to_header_value()
            .unwrap()
            .unwrap(),
        "key-order, except=(\"x\")"
    );
    assert!(config("params=()").to_header_value().is_none());
}

#[test]
fn unknown_members_and_parameters_are_ignored() {
    let c = config("key-order;x=1, params=(\"a\";y \"b\");z, future=?1");
    assert_eq!(c.no_vary_params(), &list(&["a", "b"]));
    assert!(!c.varies_on_key_order());
}

#[test]
fn several_lines_form_one_dictionary() {
    let mut headers = HeaderMap::new();
    headers.append(
        HeaderName::NO_VARY_SEARCH,
        HeaderValue::from_static("key-order"),
    );
    headers.append(
        HeaderName::NO_VARY_SEARCH,
        HeaderValue::from_static("params=(\"a\")"),
    );
    let c = VariationConfig::from_headers(&headers);
    assert!(!c.varies_on_key_order());
    assert_eq!(c.no_vary_params(), &list(&["a"]));
}

#[test]
fn keys_are_decoded() {
    // §5.3.1.
    let c = config("params=(\"%C3%A9+%E6%B0%97\")");
    assert_eq!(c.no_vary_params(), &list(&["é 気"]));
    for query in ["é 気=1", "é+気=2", "%C3%A9%20気=3", "%C3%A9+%E6%B0%97=4"] {
        // The URIs of the draft hold non-ASCII; a URI carries them
        // percent-encoded.
        let mut encoded = String::new();
        urlencoded::encode_into(&mut encoded, query, false);
        let encoded = encoded
            .replace("%3D", "=")
            .replace("%25", "%")
            .replace("%2B", "+");
        let a = uri(&alloc::format!("https://example.com/?{encoded}"));
        assert!(c.equivalent(&a, &uri("https://example.com/")), "{query}");
    }
    assert_eq!(parse_key("a%zz%4"), "a%zz%4");
    assert_eq!(parse_key("%f6"), "\u{fffd}");
}

#[test]
fn names_round_trip_through_the_field() {
    let names = ["é 気", "a+b", "100%", "plain", "tab\there", "\"q\\"];
    let c = VariationConfig::ignoring(names).ignoring_key_order();
    let value = c.to_header_value().unwrap().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(HeaderName::NO_VARY_SEARCH, value);
    assert_eq!(VariationConfig::from_headers(&headers), c);
    let c = VariationConfig::only(["x", "é"]);
    assert_eq!(
        c.to_header_value().unwrap().unwrap(),
        "except=(\"x\" \"%C3%A9\")"
    );
    let c = VariationConfig::only(Vec::<String>::new());
    assert_eq!(c.to_header_value().unwrap().unwrap(), "except=()");
}

#[test]
fn the_default_compares_queries_exactly() {
    let c = VariationConfig::default();
    assert!(c.equivalent(
        &uri("https://example.com/a?x=1"),
        &uri("https://example.com/a?x=1")
    ));
    // §6 step 2: these are not equivalent under the default config.
    assert!(!c.equivalent(
        &uri("https://example.com/a"),
        &uri("https://example.com/a?")
    ));
    assert!(!c.equivalent(
        &uri("https://example.com/foo?a=b&&&c"),
        &uri("https://example.com/foo?a=b&c=")
    ));
}

#[test]
fn table_4_equivalences() {
    let c = config("key-order");
    let pairs = [
        ("", "?"),
        ("?a=x", "?%61=%78"),
        ("?a=%C3%A9", "?a=%C3%A9"),
        ("?a=%f6", "?a=%ef%bf%bd"),
        ("?a=x&&&&", "?a=x"),
        ("?a=", "?a"),
        ("?a=%20", "?a=+"),
        ("?a=+", "?a=%20&"),
    ];
    for (first, second) in pairs {
        let a = uri(&alloc::format!("https://example.com/p{first}"));
        let b = uri(&alloc::format!("https://example.com/p{second}"));
        assert!(c.equivalent(&a, &b), "{first} {second}");
    }
    // No Unicode normalization (§6.1).
    assert!(!c.equivalent(
        &uri("https://example.com/p?a=%C3%A9"),
        &uri("https://example.com/p?a=e%CC%81")
    ));
}

#[test]
fn parameters_are_filtered_and_sorted() {
    let c = config("key-order, params=(\"utm_source\" \"utm_medium\" \"utm_campaign\")");
    assert!(c.equivalent(
        &uri("https://example.com/s?q=1&utm_source=a"),
        &uri("https://example.com/s?utm_medium=b&q=1")
    ));
    assert!(!c.equivalent(
        &uri("https://example.com/s?q=1"),
        &uri("https://example.com/s?q=2")
    ));
    // Repeated keys keep their relative order under a stable sort.
    assert!(c.equivalent(
        &uri("https://example.com/s?b=1&a=1&a=2"),
        &uri("https://example.com/s?a=1&b=1&a=2")
    ));
    assert!(!c.equivalent(
        &uri("https://example.com/s?a=1&a=2"),
        &uri("https://example.com/s?a=2&a=1")
    ));
    // Order matters without key-order.
    let c = config("params=(\"x\")");
    assert!(!c.equivalent(
        &uri("https://example.com/s?a=1&b=2"),
        &uri("https://example.com/s?b=2&a=1")
    ));
    assert!(c.equivalent(
        &uri("https://example.com/s?a=1&x=0&b=2"),
        &uri("https://example.com/s?a=1&b=2&x=9")
    ));

    let c = config("except=(\"productId\")");
    assert!(c.equivalent(
        &uri("https://example.com/p?productId=1&ref=a"),
        &uri("https://example.com/p?ref=b&productId=1")
    ));
    assert!(!c.equivalent(
        &uri("https://example.com/p?productId=1"),
        &uri("https://example.com/p?productId=2")
    ));
    // `except=()`: no parameter matters.
    let c = config("except=()");
    assert!(c.equivalent(
        &uri("https://example.com/p?x=1"),
        &uri("https://example.com/p")
    ));
}

#[test]
fn other_components_must_match() {
    let c = config("except=()");
    let base = uri("https://example.com/p?x=1");
    for other in [
        "http://example.com/p",
        "https://example.org/p",
        "https://example.com:8443/p",
        "https://example.com/q",
        "https://user@example.com/p",
    ] {
        assert!(!c.equivalent(&base, &uri(other)), "{other}");
    }
    // Normalization: case of scheme and host, default port.
    assert!(c.equivalent(&base, &uri("HTTPS://EXAMPLE.com:443/p#frag")));
}

#[test]
fn code_unit_order() {
    // U+FF61 sorts before U+10000 in UTF-8 bytes order, after in UTF-16.
    let c = config("key-order");
    let a = uri("https://example.com/?%EF%BD%A1=1&%F0%90%80%80=2");
    let b = uri("https://example.com/?%F0%90%80%80=2&%EF%BD%A1=1");
    assert!(c.equivalent(&a, &b));
    assert_eq!(
        c.simplified_query(Some("%EF%BD%A1=1&%F0%90%80%80=2"))
            .unwrap(),
        "%F0%90%80%80=2&%EF%BD%A1=1"
    );
}

#[test]
fn simplified_queries() {
    let c = config("key-order, params=(\"utm\")");
    assert_eq!(
        c.simplified_query(Some("b=2&utm=x&a=1+1")).unwrap(),
        "a=1+1&b=2"
    );
    assert_eq!(c.simplified_query(None).unwrap(), "");
    assert_eq!(c.simplified_query(Some("")).unwrap(), "");
    let d = VariationConfig::default();
    assert_eq!(d.simplified_query(Some("b&a")), Some(String::from("b&a")));
    assert_eq!(d.simplified_query(None), None);
    // Equivalent queries simplify alike.
    let pairs = [("a=%41&b", "b=&a=A&utm=1"), ("a=x&&", "a=x")];
    for (x, y) in pairs {
        assert_eq!(c.simplified_query(Some(x)), c.simplified_query(Some(y)));
    }
}

#[test]
fn params_contains() {
    assert!(Params::Wildcard.contains("any"));
    assert!(list(&["a"]).contains("a"));
    assert!(!list(&["a"]).contains("b"));
}

#[test]
fn too_many_names_give_the_default() {
    let field = |n: usize| {
        let names: Vec<String> = (0..n).map(|i| alloc::format!("\"p{i}\"")).collect();
        let mut headers = HeaderMap::new();
        let value = alloc::format!("params=({})", names.join(" "));
        headers.insert(
            HeaderName::NO_VARY_SEARCH,
            HeaderValue::from_bytes(value.as_bytes()).unwrap(),
        );
        VariationConfig::from_headers(&headers)
    };
    assert!(!field(MAX_PARAMS).is_default());
    assert!(field(MAX_PARAMS + 1).is_default());
}

#[test]
fn normalized_references_compare_alike() {
    let c = config("params=(\"utm\")");
    let (a, b) = (
        uri("https://h.example/p?q=1&utm=a"),
        uri("https://h.example/p?utm=b&q=1"),
    );
    let ka = a.normalized();
    let kb = b.normalized();
    assert_eq!(c.equivalent(&a, &b), c.equivalent_normalized(&ka, &kb));
    assert!(c.equivalent_normalized(&ka, &uri("https://h.example/p?q=1").normalized()));
    assert!(!c.equivalent_normalized(&ka, &uri("https://h.example/p?q=2").normalized()));
}
