use alloc::vec;
use alloc::vec::Vec;

use super::*;

const FIGURE_10: &[u8] = br#"{ "linkset":
     [
       { "anchor": "https://example.org/resource1",
         "author": [
           { "href": "https://authors.example.net/johndoe",
             "type": "application/rdf+xml"
           }
         ],
         "memento": [
           { "href": "https://example.org/resource1?version=1",
             "type": "text/html",
             "datetime": "Thu, 13 Jun 2019 09:34:33 GMT"
           },
           { "href": "https://example.org/resource1?version=2",
             "type": "text/html",
             "datetime": "Sun, 21 Jul 2019 12:22:04 GMT"
           }
         ],
         "latest-version": [
           { "href": "https://example.org/resource1?version=3",
             "type": "text/html"
           }
         ]
       },
       { "anchor": "https://example.org/resource1?version=3",
         "predecessor-version": [
           { "href": "https://example.org/resource1?version=2",
             "type": "text/html"
           }
         ]
       },
       { "anchor": "https://example.org/resource1?version=2",
         "predecessor-version": [
           { "href": "https://example.org/resource1?version=1",
             "type": "text/html"
           }
         ]
       },
       { "anchor": "https://example.org/resource1#comment=1",
         "author": [
           { "href": "https://authors.example.net/alice"}
         ]
       }
     ]
   }"#;

#[test]
fn reads_the_json_example_of_section_7_2() {
    let links = parse_json(FIGURE_10).unwrap();
    assert_eq!(links.len(), 7);
    assert!(links[0].has_rel("author"));
    assert_eq!(links[0].media_type(), Some("application/rdf+xml"));
    assert_eq!(
        links[2].attribute("datetime").map(|a| a.value()),
        Some("Sun, 21 Jul 2019 12:22:04 GMT")
    );
    assert_eq!(
        links[6].anchor(),
        Some("https://example.org/resource1#comment=1")
    );
    assert_eq!(links[6].target(), "https://authors.example.net/alice");

    // The text format of §7.1 holds the same links.
    let text = to_text(&links);
    assert_eq!(parse_text(text.as_bytes()), links);
    assert_eq!(parse_json(to_json(&links).as_bytes()).unwrap(), links);
}

#[test]
fn reads_the_text_example_of_section_7_1() {
    let text = b"<https://authors.example.net/johndoe>\n\
                 ; rel=\"author\"\n\
                 ; type=\"application/rdf+xml\"\n\
                 ; anchor=\"https://example.org/resource1\",\r\n\
                 <https://example.org/resource1?version=1>\n\
                 ; rel=\"memento\"\n\
                 ; type=\"text/html\"\n\
                 ; datetime=\"Thu, 13 Jun 2019 09:34:33 GMT\"\n\
                 ; anchor=\"https://example.org/resource1\"";
    let links = parse_text(text);
    assert_eq!(links.len(), 2);
    assert_eq!(links[1].anchor(), Some("https://example.org/resource1"));
    assert_eq!(
        links[1].attribute("datetime").map(|a| a.value()),
        Some("Thu, 13 Jun 2019 09:34:33 GMT")
    );
}

#[test]
fn converts_attributes_both_ways() {
    // Figures 5 and 6.
    let json = r#"{"linkset":[{"anchor":"https://example.net/bar","next":[{"href":"https://example.com/foo","type":"text/html","hreflang":["en","de"],"title":"Next chapter","title*":[{"value":"nächstes Kapitel","language":"de"}],"foo":["foovalue"],"bar":["barone","bartwo"],"baz*":[{"value":"bazvalue","language":"en"}]}]}]}"#;
    let links = parse_json(json.as_bytes()).unwrap();
    assert_eq!(links.len(), 1);
    let l = &links[0];
    assert_eq!(l.hreflang().collect::<Vec<_>>(), ["en", "de"]);
    // `title*` takes precedence over `title` (RFC 8288 §3.4.1).
    assert_eq!(l.title(), Some("n\u{e4}chstes Kapitel"));
    let titles: Vec<_> = l
        .attributes()
        .iter()
        .filter(|a| a.name() == "title")
        .map(|a| (a.value(), a.language()))
        .collect();
    assert_eq!(titles, [("n\u{e4}chstes Kapitel", Some("de"))]);
    let text = to_text(&links);
    assert!(
        text.contains("; title*=UTF-8'de'n%C3%A4chstes%20Kapitel"),
        "{text}"
    );
    assert!(text.contains("; bar=barone; bar=bartwo; baz*=UTF-8'en'bazvalue"));
    let written = to_json(&links);
    assert_eq!(written, json.replace(r#""title":"Next chapter","#, ""));
    assert_eq!(parse_json(written.as_bytes()).unwrap(), links);
    assert_eq!(parse_text(text.as_bytes()), links);

    // The order of `title` and `title*` does not matter, and an empty
    // language is no language.
    let reversed = br#"{"linkset":[{"next":[{"href":"/x","title*":[{"value":"B","language":""}],"title":"A"}]}]}"#;
    let l = &parse_json(reversed).unwrap()[0];
    assert_eq!(l.title(), Some("B"));
    assert_eq!(l.attribute("title").and_then(|a| a.language()), None);

    // `media*` and `type*` replace the plain form too, and only their
    // first value counts, so the links read back from text (found by
    // review).
    let json = br#"{"linkset":[{"next":[{"href":"/a","type":"a","type*":[{"value":"b"},{"value":"c"}],"media*":[{"value":"m"},{"value":"n","language":"en"}],"media":"p"}]}]}"#;
    let links = parse_json(json).unwrap();
    let values: Vec<_> = links[0]
        .attributes()
        .iter()
        .map(|a| (a.name(), a.value()))
        .collect();
    assert_eq!(values, [("type", "b"), ("media", "m")]);
    assert_eq!(parse_text(to_text(&links).as_bytes()), links);

    // Attribute names are case-insensitive, so `TITLE`, `Type` and
    // `Media*` are the once-only attributes too (found by fuzzing).
    let json = br#"{"linkset":[{"next":[{"href":"/a","title":"a","TITLE":"b","Type":"t","Media*":[{"value":"m"},{"value":"n"}],"X":["x"]}]}]}"#;
    let links = parse_json(json).unwrap();
    let values: Vec<_> = links[0]
        .attributes()
        .iter()
        .map(|a| (a.name(), a.value()))
        .collect();
    assert_eq!(
        values,
        [("title", "a"), ("type", "t"), ("media", "m"), ("x", "x")]
    );
    assert_eq!(parse_text(to_text(&links).as_bytes()), links);
    // `href` names the target with case; `HREF` is an attribute.
    let json = br#"{"linkset":[{"next":[{"href":"/a","HREF":"h"}]}]}"#;
    let links = parse_json(json).unwrap();
    assert_eq!(links[0].attribute("href").map(|a| a.value()), Some("h"));
    assert_eq!(parse_text(to_text(&links).as_bytes()), links);
    // As in lowercase, a once-only attribute must be a string.
    let json = br#"{"linkset":[{"next":[{"href":"/a","Title":["a"]}]}]}"#;
    assert_eq!(parse_json(json), Ok(Vec::new()));
}

#[test]
fn groups_by_anchor_and_relation_type() {
    let a = Link::new("/a").unwrap().with_rel("item").unwrap();
    let b = Link::new("/b")
        .unwrap()
        .with_rel("item")
        .unwrap()
        .with_rel("next")
        .unwrap();
    let c = Link::new("/c")
        .unwrap()
        .with_rel("item")
        .unwrap()
        .with_anchor("https://x.example/")
        .unwrap();
    let no_rel = Link::new("/d").unwrap();
    assert_eq!(
        to_json(&[a, b, c, no_rel]),
        r#"{"linkset":[{"item":[{"href":"/a"},{"href":"/b"}],"next":[{"href":"/b"}]},{"anchor":"https://x.example/","item":[{"href":"/c"}]}]}"#
    );
    assert_eq!(to_json(&[]), r#"{"linkset":[]}"#);
    let href = Link::new("/e")
        .unwrap()
        .with_rel("item")
        .unwrap()
        .with_attribute("href", "x");
    assert_eq!(
        to_json(&[href.unwrap()]),
        r#"{"linkset":[{"item":[{"href":"/e"}]}]}"#
    );
}

#[test]
fn skips_what_breaks_the_rules() {
    let json = br#"{"linkset":[
        1,
        {"anchor": 5, "item": [{"href": "/lost"}]},
        {"item": {"href": "/single-object"}},
        {"item": "https://x.example/bare", "status": "active", "next": 7, "prev": [7]},
        {"Bad Rel": [{"href": "/x"}], "next": [
            {"type": "text/html"},
            {"href": 3},
            {"href": "/sp ace"},
            {"href": "/a", "title": ["x"]},
            {"href": "/b", "foo": 1},
            {"href": "/c", "foo*": ["not-object"]},
            {"href": "/d", "hreflang": ["not a tag!"]},
            {"href": "/e", "rel": ["x"]},
            {"href": "/f", "foo*": [{"value": "v", "language": 1}]},
            {"href": "/ok", "foo*": [{"value": "v"}]},
            {"href": "/str", "foo": "one value"},
            {"href": "/str2", "foo*": "not-array"},
            {"href": ""}
        ]}
    ], "extra": true}"#;
    let links = parse_json(json).unwrap();
    let targets: Vec<_> = links.iter().map(Link::target).collect();
    assert_eq!(
        targets,
        [
            "/single-object",
            "https://x.example/bare",
            "/ok",
            "/str",
            ""
        ]
    );
    assert_eq!(links[2].attribute("foo").map(|a| a.value()), Some("v"));
    for bad in [&b"[]"[..], b"{}", b"{\"linkset\": {}}", b"{\"linkset\": [}"] {
        assert!(parse_json(bad).is_err());
    }
}

#[test]
fn bounds_what_shared_anchors_copy() {
    let anchor = "a".repeat(16 * 1024);
    let targets = vec!["{\"href\":\"\"}"; 20_000].join(",");
    let doc =
        alloc::format!(r#"{{"linkset":[{{"anchor":"https://x/{anchor}","item":[{targets}]}}]}}"#);
    assert_eq!(parse_json(doc.as_bytes()), Err(ParseError::TooLarge));
    let few = alloc::format!(
        r#"{{"linkset":[{{"anchor":"https://x/{anchor}","item":[{{"href":""}},{{"href":""}}]}}]}}"#
    );
    assert_eq!(parse_json(few.as_bytes()).unwrap().len(), 2);
}

#[test]
fn writes_only_what_reads_back() {
    // A relation type named `anchor` would replace the context's anchor.
    let text = b"<https://x/>; rel=\"anchor next\"; anchor=\"https://ctx/\"";
    let json = to_json(&parse_text(text));
    assert_eq!(
        json,
        r#"{"linkset":[{"anchor":"https://ctx/","next":[{"href":"https://x/"}]}]}"#
    );
    let mixed = br#"{"linkset":[{"anchor":"https://ctx/","Anchor":[{"href":"/a"}],"next":[{"href":"/b"}]}]}"#;
    assert_eq!(parse_json(mixed).unwrap().len(), 1);

    // Links and attributes `parse_json` would refuse are left out.
    let fields: [&[u8]; 6] = [
        b"<https://x/ y>; rel=next",
        b"<https://x/>; rel=next; anchor=\"has space\"",
        "<https://x/\u{ffff}>; rel=next".as_bytes(),
        b"<https://x/>; rel=next; hreflang=x_y; foo@bar=1; title*=UTF-8''%EF%BF%BE",
        b"<https://x/>; rel=\"next a\\\"b\"",
        b"<https://y/>; rel=next; type=a; type=b",
    ];
    let links: Vec<Link> = fields.iter().flat_map(|f| parse_text(f)).collect();
    let json = to_json(&links);
    let back = parse_json(json.as_bytes()).unwrap();
    let targets: Vec<_> = back.iter().map(Link::target).collect();
    assert_eq!(
        targets,
        ["https://x/", "https://x/", "https://y/"],
        "{json}"
    );
    assert_eq!(back[0].attributes().len(), 0, "{json}");
    assert_eq!(back[1].rel(), ["next"]);
    assert_eq!(back[2].media_type(), Some("a"));
}
