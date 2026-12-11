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
    assert_eq!(l.title(), Some("Next chapter"));
    let titles: Vec<_> = l
        .attributes()
        .iter()
        .filter(|a| a.name() == "title")
        .map(|a| (a.value(), a.language()))
        .collect();
    assert_eq!(
        titles,
        [
            ("Next chapter", None),
            ("n\u{e4}chstes Kapitel", Some("de"))
        ]
    );
    let text = to_text(&links);
    assert!(
        text.contains("; title*=UTF-8'de'n%C3%A4chstes%20Kapitel"),
        "{text}"
    );
    assert!(text.contains("; bar=barone; bar=bartwo; baz*=UTF-8'en'bazvalue"));
    assert_eq!(to_json(&links), json);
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
        {"item": "/bare-uri", "next": 7, "prev": [7]},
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
    assert_eq!(targets, ["/single-object", "/bare-uri", "/ok", "/str", ""]);
    assert_eq!(links[2].attribute("foo").map(|a| a.value()), Some("v"));
    for bad in [&b"[]"[..], b"{}", b"{\"linkset\": {}}", b"{\"linkset\": [}"] {
        assert!(parse_json(bad).is_err());
    }
}
