use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::*;

fn ok(input: &str) -> Element {
    match parse(input.as_bytes(), &Limits::DEFAULT) {
        Ok(element) => element,
        Err(error) => panic!("{input:?}: {error}"),
    }
}

fn err(input: &str) -> XmlErrorKind {
    match parse(input.as_bytes(), &Limits::DEFAULT) {
        Ok(element) => panic!("{input:?} parsed as {element:?}"),
        Err(error) => error.kind(),
    }
}

#[test]
fn rfc4918_propfind_example() {
    // RFC 4918 §9.1.3.
    let doc = ok("<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n\
         <D:propfind xmlns:D=\"DAV:\">\n\
         \x20 <D:prop xmlns:R=\"http://ns.example.com/boxschema/\">\n\
         \x20   <R:bigbox/> <R:author/> <R:DingALing/> <R:Random/>\n\
         \x20 </D:prop>\n\
         </D:propfind>");
    assert!(doc.name.is_dav("propfind"));
    let prop = doc.dav_child("prop").unwrap();
    let names: Vec<String> = prop.elements().map(|e| e.name.to_string()).collect();
    assert_eq!(
        names,
        [
            "{http://ns.example.com/boxschema/}bigbox",
            "{http://ns.example.com/boxschema/}author",
            "{http://ns.example.com/boxschema/}DingALing",
            "{http://ns.example.com/boxschema/}Random",
        ]
    );
    assert!(prop.has_no_text());
}

#[test]
fn default_namespace_and_prefixes_resolve_alike() {
    let a = ok("<D:prop xmlns:D='DAV:'><D:getetag/></D:prop>");
    let b = ok("<prop xmlns=\"DAV:\"><getetag/></prop>");
    assert_eq!(a, b);
    // Unprefixed attributes are in no namespace; the default namespace can
    // be undeclared.
    let c = ok("<a xmlns='urn:x' k='v'><b xmlns=''/></a>");
    assert_eq!(c.name, Name::new("urn:x", "a"));
    assert_eq!(c.attribute(&Name::local("k")), Some("v"));
    assert_eq!(c.elements().next().unwrap().name, Name::local("b"));
    // Inner declarations shadow outer ones and end with their element.
    let d = ok("<p:a xmlns:p='urn:1'><p:b xmlns:p='urn:2'/><p:c/></p:a>");
    let inner: Vec<&Name> = d.elements().map(|e| &e.name).collect();
    assert_eq!(inner, [&Name::new("urn:2", "b"), &Name::new("urn:1", "c")]);
    // `xml` is always bound.
    let e = ok("<a xml:lang='en'/>");
    assert_eq!(e.attribute(&Name::new(XML_NAMESPACE, "lang")), Some("en"));
}

#[test]
fn text_references_cdata_and_line_ends() {
    let doc = ok("<a>x &lt;&gt;&amp;&apos;&quot; &#65;&#x42;<![CDATA[<&]]>\r\ny\rz</a>");
    assert_eq!(doc.text(), "x <>&'\" AB<&\ny\nz");
    assert_eq!(doc.children.len(), 1, "adjacent text merges");
    let attr = ok("<a k=\"1\t2\r\n3&#10;4 &lt;\"/>");
    assert_eq!(attr.attribute(&Name::local("k")), Some("1 2 3\n4 <"));
    // A byte order mark and comments and processing instructions around.
    let doc = ok("\u{FEFF}<!-- c --><?pi x?><a><!--in--><?p?>t</a><!--after-->\n");
    assert_eq!(doc.text(), "t");
}

#[test]
fn refuses_doctypes_and_entities() {
    // The classic entity expansion attack and an external entity.
    let lol = "<?xml version='1.0'?><!DOCTYPE lolz [<!ENTITY lol 'lol'>\
               <!ENTITY lol2 '&lol;&lol;'>]><a>&lol2;</a>";
    assert_eq!(err(lol), XmlErrorKind::Doctype);
    let xxe = "<!DOCTYPE a [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><a>&x;</a>";
    assert_eq!(err(xxe), XmlErrorKind::Doctype);
    assert_eq!(err("<a>&x;</a>"), XmlErrorKind::UnknownEntity);
    assert_eq!(err("<a k='&x;'/>"), XmlErrorKind::UnknownEntity);
    assert_eq!(err("<a><!DOCTYPE a></a>"), XmlErrorKind::Syntax);
}

#[test]
fn refuses_other_encodings_and_bad_characters() {
    assert_eq!(
        err("<?xml version='1.0' encoding='ISO-8859-1'?><a/>"),
        XmlErrorKind::Encoding
    );
    ok("<?xml version='1.0' encoding='UTF-8'?><a/>");
    ok("<?xml version='1.0' encoding='us-ascii' standalone='yes'?><a/>");
    assert_eq!(
        parse(b"<a>\xff</a>", &Limits::DEFAULT).unwrap_err(),
        XmlError::new(XmlErrorKind::Encoding, 3)
    );
    assert_eq!(err("<a>\u{1}</a>"), XmlErrorKind::InvalidChar);
    assert_eq!(err("<a>&#0;</a>"), XmlErrorKind::InvalidChar);
    assert_eq!(err("<a>&#xD800;</a>"), XmlErrorKind::InvalidChar);
    assert_eq!(err("<a>&#x110000;</a>"), XmlErrorKind::InvalidChar);
    assert_eq!(err("<a>&#99999999999;</a>"), XmlErrorKind::InvalidChar);
    assert_eq!(err("<a>&#x1000000000;</a>"), XmlErrorKind::InvalidChar);
    assert_eq!(err("<a>&#x;</a>"), XmlErrorKind::Syntax);
    assert_eq!(err("<a>&#-1;</a>"), XmlErrorKind::Syntax);
    assert_eq!(err("<a>\u{FFFE}</a>"), XmlErrorKind::InvalidChar);
}

#[test]
fn refuses_malformed_documents() {
    for (input, kind) in [
        ("", XmlErrorKind::UnexpectedEnd),
        ("  ", XmlErrorKind::UnexpectedEnd),
        ("text", XmlErrorKind::Syntax),
        ("<a>", XmlErrorKind::UnexpectedEnd),
        ("<a", XmlErrorKind::UnexpectedEnd),
        ("<a></b>", XmlErrorKind::MismatchedTag),
        ("<a><b></a></b>", XmlErrorKind::MismatchedTag),
        ("<a/><b/>", XmlErrorKind::TrailingContent),
        ("<a/>x", XmlErrorKind::TrailingContent),
        ("<a k='1' k='2'/>", XmlErrorKind::DuplicateAttribute),
        (
            "<a xmlns:p='u' xmlns:q='u' p:k='1' q:k='2'/>",
            XmlErrorKind::DuplicateAttribute,
        ),
        ("<a k='1'k='2'/>", XmlErrorKind::Syntax),
        ("<a k=1/>", XmlErrorKind::Syntax),
        ("<a k='<'/>", XmlErrorKind::Syntax),
        ("<a>]]></a>", XmlErrorKind::Syntax),
        ("<a><!-- -- --></a>", XmlErrorKind::Syntax),
        ("<a><!-- x</a>", XmlErrorKind::UnexpectedEnd),
        ("<a><![CDATA[x</a>", XmlErrorKind::UnexpectedEnd),
        ("<a><?xml x?></a>", XmlErrorKind::Syntax),
        ("<?xml?><a/>", XmlErrorKind::Syntax),
        ("<?xml encoding='utf-8'?><a/>", XmlErrorKind::Syntax),
        ("<a>&amp</a>", XmlErrorKind::UnexpectedEnd),
        ("<1a/>", XmlErrorKind::Syntax),
        ("<p:a/>", XmlErrorKind::Namespace),
        ("<a p:k='v'/>", XmlErrorKind::Namespace),
        ("<a:b:c xmlns:a='u'/>", XmlErrorKind::Namespace),
        ("<a xmlns:p=''/>", XmlErrorKind::Namespace),
        ("<a xmlns:xmlns='u'/>", XmlErrorKind::Namespace),
        ("<a xmlns:xml='u'/>", XmlErrorKind::Namespace),
        (
            "<a xmlns:p='http://www.w3.org/XML/1998/namespace'/>",
            XmlErrorKind::Namespace,
        ),
        ("<a/><!DOCTYPE a>", XmlErrorKind::TrailingContent),
    ] {
        assert_eq!(err(input), kind, "{input:?}");
    }
}

#[test]
fn limits() {
    let limits = Limits {
        max_depth: 3,
        max_elements: 5,
        max_attributes: 2,
        max_namespaces: 2,
        max_namespace_len: 3,
    };
    assert!(parse(b"<a><b><c/></b></a>", &limits).is_ok());
    let deep = parse(b"<a><b><c><d/></c></b></a>", &limits).unwrap_err();
    assert_eq!(deep.kind(), XmlErrorKind::Limit);
    let many = parse(b"<a><b/><b/><b/><b/><b/></a>", &limits).unwrap_err();
    assert_eq!(many.kind(), XmlErrorKind::Limit);
    let attrs = parse(b"<a x='1' y='2' z='3'/>", &limits).unwrap_err();
    assert_eq!(attrs.kind(), XmlErrorKind::Limit);
    // Declarations count apart from attributes.
    assert!(parse(b"<a xmlns='u' xmlns:p='v' x='1' y='2'/>", &limits).is_ok());
    let decls = parse(b"<a xmlns='u' xmlns:p='v' xmlns:q='w'/>", &limits);
    assert_eq!(decls.unwrap_err().kind(), XmlErrorKind::Limit);
    let distinct = parse(
        b"<a xmlns:p='u'><b xmlns:p='v'/><c xmlns:p='w'/></a>",
        &limits,
    );
    assert_eq!(distinct.unwrap_err().kind(), XmlErrorKind::Limit);
    assert!(
        parse(
            b"<a xmlns:p='u'><b xmlns:p='v'/><c xmlns:p='u'/></a>",
            &limits
        )
        .is_ok()
    );
    // Hostile nesting is refused without exhausting the stack.
    let mut nested = "<a>".repeat(1_000_000);
    nested.push_str(&"</a>".repeat(1_000_000));
    assert_eq!(
        parse(nested.as_bytes(), &Limits::DEFAULT)
            .unwrap_err()
            .kind(),
        XmlErrorKind::Limit
    );
}

#[test]
fn writes_and_reads_back() {
    let element = Element::new(Name::dav("multistatus")).with_child(
        Element::new(Name::dav("response"))
            .with_child(Element::new(Name::dav("href")).with_text("/a b?<&>"))
            .with_child(
                Element::new(Name::new("urn:x", "custom"))
                    .with_attribute(Name::local("k"), "\"q\"\t\n\r&<")
                    .with_attribute(Name::new(XML_NAMESPACE, "lang"), "en")
                    .with_child(Element::new(Name::new("urn:y", "inner")))
                    .with_child(Element::new(Name::local("bare")).with_text("t\r")),
            )
            .with_child(Element::new(Name::new("urn:x", "again"))),
    );
    let document = element.to_document().unwrap();
    assert!(document.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus"));
    assert!(document.contains("xmlns:D=\"DAV:\""));
    assert_eq!(ok(&document), element);
    // Names in no namespace are written without a prefix, and the
    // characters XML cannot carry are replaced.
    let odd = Element::new(Name::local("a")).with_text("x\u{0}y");
    assert_eq!(odd.to_xml().unwrap(), "<a>x\u{FFFD}y</a>");
    assert_eq!(ok(&odd.to_xml().unwrap()).text(), "x\u{FFFD}y");
}

#[test]
fn deep_trees_write_without_recursion() {
    let mut element = Element::new(Name::local("leaf"));
    for _ in 0..100_000 {
        element = Element::new(Name::dav("n")).with_child(element);
    }
    let xml = element.to_xml().unwrap();
    assert!(xml.starts_with("<D:n xmlns:D=\"DAV:\"><D:n><D:n>"));
    assert!(xml.ends_with("</D:n></D:n>"));
    // Dropping it does not recurse either.
    drop(element);
}

#[test]
fn refuses_to_write_invalid_names() {
    for (name, attribute) in [
        (Name::local("a\"><x"), false),
        (Name::local(""), false),
        (Name::local("p:x"), false),
        (Name::new("", "x"), false),
        (Name::new("http://www.w3.org/2000/xmlns/", "x"), false),
        (Name::local("xmlns"), true),
    ] {
        let element = if attribute {
            Element::new(Name::local("a")).with_attribute(name.clone(), "urn:evil")
        } else {
            Element::new(Name::local("a")).with_child(Element::new(name.clone()))
        };
        assert_eq!(element.to_xml(), Err(InvalidName(name)));
    }
    // An element may be named xmlns, and names may be in the xml namespace.
    let fine = Element::new(Name::local("xmlns"))
        .with_attribute(Name::new(XML_NAMESPACE, "space"), "preserve");
    assert_eq!(fine.to_xml().unwrap(), "<xmlns xml:space=\"preserve\"/>");
}

#[test]
fn namespace_names_are_shared() {
    // A long namespace name used by many elements is stored once.
    let uri = "u".repeat(2048);
    let doc = format!("<p:r xmlns:p='{uri}'>{}</p:r>", "<p:x/>".repeat(1000));
    let root = ok(&doc);
    let first = root
        .elements()
        .next()
        .unwrap()
        .name
        .namespace
        .as_ref()
        .unwrap();
    let root_ns = root.name.namespace.as_ref().unwrap();
    assert_eq!(first.as_str().as_ptr(), root_ns.as_str().as_ptr());
    assert_eq!(root.elements().count(), 1000);
}

#[test]
fn many_namespaces_write_quickly() {
    let mut root = Element::new(Name::local("r"));
    for i in 0..1000 {
        root.children.push(Node::Element(Element::new(Name::new(
            format!("urn:{i}"),
            "x",
        ))));
    }
    let xml = root.to_xml().unwrap();
    // Every namespace is declared once, on the root.
    assert!(xml.starts_with("<r xmlns:ns0=\"urn:0\" xmlns:ns1=\"urn:1\""));
    assert!(xml.ends_with("<ns999:x/></r>"));
    assert_eq!(ok(&xml), root);
}

#[test]
fn long_namespace_names_cost_their_length_once() {
    // Many names in one long namespace, declared again and again with
    // other prefixes: parsing and writing stay proportional to the input.
    let uri = "u".repeat(2048);
    let mut doc = format!("<p:r xmlns:p='{uri}'>");
    for i in 0..200 {
        doc.push_str(&format!("<q{i}:x xmlns:q{i}='{uri}' q{i}:a='1' p:b='2'/>"));
    }
    doc.push_str(&"<p:y/>".repeat(20_000));
    doc.push_str("</p:r>");
    let root = ok(&doc);
    let xml = root.to_document().unwrap();
    // The namespace name is written once.
    assert_eq!(xml.matches(&uri).count(), 1);
    assert!(xml.len() < 2 * doc.len());
    assert_eq!(ok(&xml), root);
    // Two prefixes of one namespace still name one attribute.
    let dup = format!("<p:r xmlns:p='{uri}' xmlns:q='{uri}' p:a='1' q:a='2'/>");
    assert_eq!(err(&dup), XmlErrorKind::DuplicateAttribute);
}

#[test]
fn refuses_to_write_trees_that_would_read_back_otherwise() {
    let dup = Element::new(Name::local("a"))
        .with_attribute(Name::local("k"), "1")
        .with_attribute(Name::local("k"), "2");
    assert_eq!(dup.to_xml(), Err(InvalidName(Name::local("k"))));
    // Equal namespaces in distinct strings are one namespace.
    let dup = Element::new(Name::local("a"))
        .with_attribute(Name::new("urn:x", "k"), "1")
        .with_attribute(Name::new(alloc::string::String::from("urn:x"), "k"), "2");
    assert!(dup.to_xml().is_err());
    let bad = Element::new(Name::new("urn:\u{0}", "a"));
    assert!(bad.to_xml().is_err());
    // xml:k and k are different attributes.
    let fine = Element::new(Name::local("a"))
        .with_attribute(Name::local("lang"), "1")
        .with_attribute(Name::new(XML_NAMESPACE, "lang"), "2");
    assert_eq!(ok(&fine.to_xml().unwrap()), fine);
}

#[test]
fn truncated_markup() {
    for input in ["<a><!-", "<a><![CDA", "<!-", "<!DOC"] {
        assert_eq!(err(input), XmlErrorKind::UnexpectedEnd, "{input:?}");
    }
    assert_eq!(err("<a><!x></a>"), XmlErrorKind::Syntax);
}

#[test]
fn xml_declaration_details() {
    ok("<?xml version='1.10'?><a/>");
    ok("<?xml version='1.0' standalone='no'?><a/>");
    ok("<?xmlfoo bar?><a/>");
    ok("<a>&#0000000065;&#x0000000041;</a>");
    for (input, kind) in [
        ("<?xml version='1.x<&'?><a/>", XmlErrorKind::Syntax),
        ("<?xml version='1.'?><a/>", XmlErrorKind::Syntax),
        (
            "<?xml version='1.0' version='1.0'?><a/>",
            XmlErrorKind::Syntax,
        ),
        (
            "<?xml version='1.0' standalone='yes' encoding='utf-8'?><a/>",
            XmlErrorKind::Syntax,
        ),
        (
            "<?xml version='1.0' encoding='%'?><a/>",
            XmlErrorKind::Syntax,
        ),
        ("<?xml", XmlErrorKind::UnexpectedEnd),
        ("<?xml ", XmlErrorKind::UnexpectedEnd),
        ("<?xml version='1.0'", XmlErrorKind::UnexpectedEnd),
        ("<a/><?p", XmlErrorKind::UnexpectedEnd),
    ] {
        assert_eq!(err(input), kind, "{input:?}");
    }
}

#[test]
fn error_display() {
    let error = parse(b"<a>", &Limits::DEFAULT).unwrap_err();
    assert_eq!(error.to_string(), "unexpected end of document at byte 3");
    assert_eq!(format!("{}", Name::dav("x")), "{DAV:}x");
}
