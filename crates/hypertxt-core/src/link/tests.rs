use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use super::*;

fn rels(link: &Link) -> Vec<&str> {
    link.rel().iter().map(String::as_str).collect()
}

#[test]
fn rfc_8288_examples() {
    let links = Link::parse(
        b"<http://example.com/TheBook/chapter2>; rel=\"previous\";\r\n title=\"previous chapter\"",
    );
    // A line break is not OWS: the title is lost, as in Appendix B.
    assert_eq!(links.len(), 1);
    let links = Link::parse(
        b"<http://example.com/TheBook/chapter2>; rel=\"previous\"; title=\"previous chapter\"",
    );
    assert_eq!(links[0].target(), "http://example.com/TheBook/chapter2");
    assert_eq!(rels(&links[0]), ["previous"]);
    assert_eq!(links[0].title(), Some("previous chapter"));

    let links = Link::parse(b"</>; rel=\"http://example.net/foo\"");
    assert_eq!(rels(&links[0]), ["http://example.net/foo"]);

    let links = Link::parse(b"</terms>; rel=\"copyright\"; anchor=\"#foo\"");
    assert_eq!(links[0].anchor(), Some("#foo"));
    assert!(links[0].attributes().is_empty());

    let links = Link::parse(
        b"</TheBook/chapter2>;\trel=\"previous\"; title*=UTF-8'de'letztes%20Kapitel,\t\
          </TheBook/chapter4>; rel=\"next\"; title*=UTF-8'de'n%c3%a4chstes%20Kapitel",
    );
    assert_eq!(links.len(), 2);
    let title = links[1].attribute("title").unwrap();
    assert_eq!(
        (title.value(), title.language()),
        ("n\u{e4}chstes Kapitel", Some("de"))
    );

    let links =
        Link::parse(b"<http://example.org/>; rel=\"start http://example.net/relation/other\"");
    assert_eq!(
        rels(&links[0]),
        ["start", "http://example.net/relation/other"]
    );

    let one = Link::parse(
        b"<https://example.org/>; rel=\"start\", <https://example.org/index>; rel=\"index\"",
    );
    let two = Link::parse_lines([
        &b"<https://example.org/>; rel=\"start\""[..],
        b"<https://example.org/index>; rel=\"index\"",
    ]);
    assert_eq!(one, two);
    assert_eq!(one.len(), 2);
}

#[test]
fn first_occurrence_rules_and_star_precedence() {
    let links = Link::parse(
        b"</a>; REL=Next; rel=prev; TYPE=text/html; type=text/plain; title=\"A\"; \
          title=\"B\"; hreflang=en; hreflang=de; foo=1; foo*=UTF-8''%E2%82%AC; \
          bar*=UTF-8''%ff; bar=plain; media=screen; media=print",
    );
    let l = &links[0];
    assert_eq!(rels(l), ["next"]);
    assert_eq!(l.media_type(), Some("text/html"));
    assert_eq!(l.title(), Some("A"));
    assert_eq!(l.hreflang().collect::<Vec<_>>(), ["en", "de"]);
    assert_eq!(l.attribute("foo").unwrap().value(), "\u{20ac}");
    assert_eq!(
        l.attributes().iter().filter(|a| a.name() == "foo").count(),
        1
    );
    assert_eq!(l.attribute("bar").unwrap().value(), "plain");
    assert_eq!(l.media(), Some("screen"));

    let links = Link::parse(b"</a>; title=\"plain\"; title*=UTF-8''%C3%A9");
    assert_eq!(links[0].title(), Some("\u{e9}"));
    let links = Link::parse(b"</a>; title*=bogus; title=\"plain\"");
    assert_eq!(links[0].title(), Some("plain"));
}

#[test]
fn permissive_parsing() {
    // Unquoted values run to `;` or `,`; a valueless parameter is empty;
    // empty list elements are skipped.
    let links = Link::parse(b" , </a> ;rel = next ; crossorigin ; x=a b ,, </b>; rel=\"a\\\"b\"");
    assert_eq!(links.len(), 2);
    assert_eq!(links[0].attribute("crossorigin").unwrap().value(), "");
    assert_eq!(links[0].attribute("x").unwrap().value(), "a b");
    assert_eq!(rels(&links[1]), ["a\"b"]);
    // Parsing stops at the first malformed link-value.
    assert_eq!(Link::parse(b"</a>; rel=next, garbage, </b>").len(), 1);
    assert_eq!(Link::parse(b"</a; rel=next").len(), 0);
    assert_eq!(Link::parse(b"").len(), 0);
    assert_eq!(Link::parse(b"</a>; title=\"unterminated").len(), 1);
    // ISO-8859-1 octets.
    assert_eq!(
        Link::parse(b"</a>; title=\"\xe9\"")[0].title(),
        Some("\u{e9}")
    );
}

#[test]
fn builds_and_round_trips() {
    let link = Link::new("https://example.com/b?x=1")
        .unwrap()
        .with_rel("Next")
        .unwrap()
        .with_rel("https://example.net/rel#x")
        .unwrap()
        .with_anchor("#sec")
        .unwrap()
        .with_title("Say \"hi\"")
        .unwrap()
        .with_media_type("text/html")
        .unwrap()
        .with_attribute("hreflang", "en")
        .unwrap()
        .with_attribute("hreflang", "de")
        .unwrap();
    let text = link.to_string();
    assert_eq!(
        text,
        "<https://example.com/b?x=1>; rel=\"next https://example.net/rel#x\"; anchor=\"#sec\"; \
         title=\"Say \\\"hi\\\"\"; type=\"text/html\"; hreflang=en; hreflang=de"
    );
    assert_eq!(Link::parse(text.as_bytes()), vec![link.clone()]);

    let other = Link::new("/c")
        .unwrap()
        .with_title_in("n\u{e4}chstes", "de")
        .unwrap();
    let both = serialize(&[link.clone(), other.clone()]);
    assert_eq!(Link::parse(both.as_bytes()), vec![link, other.clone()]);
    assert_eq!(other.to_string(), "</c>; title*=UTF-8'de'n%C3%A4chstes");
    assert_eq!(
        other.to_header_value(),
        "</c>; title*=UTF-8'de'n%C3%A4chstes"
    );

    let unicode = Link::new("/d")
        .unwrap()
        .with_attribute("x", "\u{1f600}")
        .unwrap();
    assert_eq!(unicode.to_string(), "</d>; x*=UTF-8''%F0%9F%98%80");
    assert_eq!(Link::parse(unicode.to_string().as_bytes()), vec![unicode]);
}

#[test]
fn refuses_invalid_input_when_building() {
    for target in ["a b", "<x>", "/\u{e9}", "%zz", "%4", "a\"b"] {
        assert!(Link::new(target).is_err(), "{target}");
    }
    assert!(Link::new("").is_ok());
    let l = Link::new("/").unwrap();
    for rel in ["", "1a", "a b", "a,b", "a;b", "a\"b", "-x", ":x", "1http:x"] {
        assert!(l.clone().with_rel(rel).is_err(), "{rel}");
    }
    for name in ["rel", "anchor", "a*", "a'b", "a%", "a b", ""] {
        assert!(l.clone().with_attribute(name, "v").is_err(), "{name}");
    }
    assert!(l.clone().with_anchor("a b").is_err());
    assert!(l.clone().with_title_in("x", "e n").is_err());
    assert_eq!(
        l.with_rel("urn:example:x").unwrap().rel(),
        ["urn:example:x".to_string()]
    );
}

#[test]
fn reserialization_keeps_meaning() {
    for (input, expected) in [
        ("</a>; anchor*=UTF-8''https%3A%2F%2Fevil.example%2F", "</a>"),
        ("</a>; rel*=UTF-8''next", "</a>"),
        ("</a>; type*=UTF-8''a; type*=UTF-8''b", "</a>; type=a"),
        ("</a>; title**=UTF-8''x; =\x01; *=y", "</a>"),
        ("</a>; rel=\"a\x01b\"", "</a>; rel=\"a\x01b\""),
    ] {
        let links = Link::parse(input.as_bytes());
        let text = serialize(&links);
        assert_eq!(text, expected, "{input:?}");
        assert_eq!(Link::parse(text.as_bytes()), links, "{input:?}");
    }
    let links = Link::parse(b"</a>; rel=next\n, </b>");
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].to_header_value(), "</a>; rel=\"next\"");
    assert!(
        Link::new("/")
            .unwrap()
            .with_attribute("hreflang", "\u{e9}")
            .is_err()
    );
}

#[test]
fn large_adversarial_fields_parse_in_n_log_n() {
    use core::fmt::Write;
    let mut rel = String::from("</a>; rel=\"");
    let mut params = String::from("</a>");
    let mut stars = String::from("</a>");
    for i in 0..8_000 {
        let _ = write!(rel, "r{i} ");
        let _ = write!(params, "; p{i}=1; type=x");
        let _ = write!(stars, "; s{i}*=UTF-8''v; s{i}=w");
    }
    rel.push('"');
    assert_eq!(Link::parse(rel.as_bytes())[0].rel().len(), 8_000);
    assert_eq!(Link::parse(params.as_bytes())[0].attributes().len(), 8_001);
    let link = &Link::parse(stars.as_bytes())[0];
    assert_eq!(link.attributes().len(), 8_000);
    assert_eq!(link.attribute("s7999").unwrap().value(), "v");
}

#[test]
fn repeated_names_with_non_ascii_values_parse_back() {
    // Found by fuzzing: a non-ASCII value is sent as `name*`, which would
    // replace the plain values of that name when parsed again.
    let input = "</x>; rel=next; foo=\"caf\u{e9}\"; foo=plain; bar=1; foo=\"a b\"";
    let links = Link::parse(input.as_bytes());
    assert_eq!(links[0].attributes().len(), 4);
    let value = to_header_value(&links);
    assert_eq!(
        value,
        "</x>; rel=\"next\"; foo*=UTF-8''caf%C3%A9; foo*=UTF-8''plain; bar=1; foo*=UTF-8''a%20b"
    );
    assert_eq!(Link::parse(value.as_bytes()), links);
}

#[test]
fn an_undecodable_once_only_attribute_leaves_its_place() {
    // Only an attribute that is kept counts as the one `type*` allowed.
    let links = Link::parse(b"</x>; rel=next; type*=bogus; type*=UTF-8''x; type=y");
    let types: Vec<_> = links[0].attributes().iter().map(|a| a.value()).collect();
    assert_eq!(types, ["x"]);
    let links = Link::parse(b"</x>; rel=next; type*=bogus; type=y; type=z");
    let types: Vec<_> = links[0].attributes().iter().map(|a| a.value()).collect();
    assert_eq!(types, ["y"]);
}
