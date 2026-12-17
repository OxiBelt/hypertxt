use alloc::string::String;
use alloc::vec::Vec;

use super::eval::{like_for_tests as like, rfc3339};
use super::*;
use crate::StatusCode;
use crate::webdav::Depth;

const LIMITS: Limits = Limits::DEFAULT;

/// RFC 5323 §2.4.1, with an `xml:lang` on the language test.
const QUERY: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
    <d:searchrequest xmlns:d=\"DAV:\">\
      <d:basicsearch>\
        <d:select><d:prop><d:getcontentlength/></d:prop></d:select>\
        <d:from><d:scope><d:href>/container1/</d:href><d:depth>infinity</d:depth></d:scope></d:from>\
        <d:where><d:gt><d:prop><d:getcontentlength/></d:prop><d:literal>10000</d:literal></d:gt></d:where>\
        <d:orderby><d:order><d:prop><d:getcontentlength/></d:prop><d:ascending/></d:order></d:orderby>\
      </d:basicsearch>\
    </d:searchrequest>";

struct Resource {
    name: &'static str,
    properties: Vec<Element>,
    collection: bool,
}

impl Resource {
    fn new(name: &'static str, properties: &[(&'static str, &str)]) -> Self {
        Self {
            name,
            properties: properties
                .iter()
                .map(|(local, value)| Element::new(Name::dav(local)).with_text(*value))
                .collect(),
            collection: false,
        }
    }
}

impl Candidate for Resource {
    fn property(&self, name: &Name) -> Option<alloc::borrow::Cow<'_, Element>> {
        self.properties
            .iter()
            .find(|p| p.name == *name)
            .map(alloc::borrow::Cow::Borrowed)
    }

    fn is_collection(&self) -> bool {
        self.collection
    }
}

fn condition(xml: &str) -> BasicSearch {
    let body = alloc::format!(
        "<d:basicsearch xmlns:d=\"DAV:\"><d:select><d:allprop/></d:select>\
         <d:from><d:scope><d:href>/</d:href><d:depth>1</d:depth></d:scope></d:from>\
         <d:where>{xml}</d:where></d:basicsearch>"
    );
    BasicSearch::from_element(&xml::parse(body.as_bytes(), &LIMITS).unwrap()).unwrap()
}

#[test]
fn rfc_query() {
    let request = SearchRequest::parse(QUERY.as_bytes(), &LIMITS).unwrap();
    let SearchRequest::Search(grammar) = &request else {
        panic!("not a search");
    };
    assert_eq!(grammar.name, BASICSEARCH);
    let query = BasicSearch::from_element(grammar).unwrap();
    assert_eq!(
        query.select,
        Select::Prop(alloc::vec![Name::dav("getcontentlength")])
    );
    assert_eq!(
        query.from,
        [Scope {
            href: String::from("/container1/"),
            depth: Depth::Infinity,
            include_versions: false,
        }]
    );
    assert_eq!(
        query.condition,
        Some(Expr::Compare {
            op: Compare::Gt,
            property: Name::dav("getcontentlength"),
            literal: Literal::Text(String::from("10000")),
            caseless: None,
        })
    );
    assert_eq!(query.order_by.len(), 1);
    assert!(!query.order_by[0].descending);
    assert_eq!(query.limit, None);
    assert_eq!(query.check(), Ok(()));
    // Round trip.
    let xml = SearchRequest::Search(query.to_element())
        .to_element()
        .to_document()
        .unwrap();
    let again = SearchRequest::parse(xml.as_bytes(), &LIMITS).unwrap();
    assert_eq!(BasicSearch::from_element(again.grammar()).unwrap(), query);

    let mut resources = alloc::vec![
        Resource::new("big", &[("getcontentlength", "20000")]),
        Resource::new("none", &[]),
        Resource::new("small", &[("getcontentlength", "9")]),
        Resource::new("bigger", &[("getcontentlength", " 300000 ")]),
        Resource::new("bad", &[("getcontentlength", "x")]),
    ];
    let truths: Vec<Truth> = resources
        .iter()
        .map(|r| query.evaluate(r).unwrap())
        .collect();
    assert_eq!(
        truths,
        [
            Truth::True,
            Truth::Unknown,
            Truth::False,
            Truth::True,
            Truth::Unknown
        ]
    );
    query.sort(&mut resources);
    let order: Vec<&str> = resources.iter().map(|r| r.name).collect();
    // NULL first, values that cannot be compared last.
    assert_eq!(order, ["none", "small", "big", "bigger", "bad"]);
}

#[test]
fn bodies() {
    // Exactly one grammar.
    for body in [
        "<d:searchrequest xmlns:d=\"DAV:\"/>",
        "<d:searchrequest xmlns:d=\"DAV:\"><d:basicsearch/><d:basicsearch/></d:searchrequest>",
        "<d:propfind xmlns:d=\"DAV:\"><d:basicsearch/></d:propfind>",
    ] {
        assert!(
            SearchRequest::parse(body.as_bytes(), &LIMITS).is_err(),
            "{body}"
        );
    }
    let body =
        "<d:query-schema-discovery xmlns:d=\"DAV:\"><d:basicsearch/></d:query-schema-discovery>";
    let request = SearchRequest::parse(body.as_bytes(), &LIMITS).unwrap();
    assert!(matches!(request, SearchRequest::QuerySchemaDiscovery(ref g) if g.name == BASICSEARCH));
    // The basicsearch of a discovery request names only its scopes.
    let body = "<d:basicsearch xmlns:d=\"DAV:\"><d:from><d:scope><d:href>/a/</d:href>\
        <d:depth>1</d:depth></d:scope></d:from></d:basicsearch>";
    let element = xml::parse(body.as_bytes(), &LIMITS).unwrap();
    assert!(BasicSearch::from_element(&element).is_err());
    assert_eq!(
        BasicSearch::discovery_scopes(&element).unwrap()[0].href,
        "/a/"
    );
    // A query that is not well formed.
    for xml in [
        "<d:basicsearch xmlns:d=\"DAV:\"><d:select><d:allprop/></d:select><d:from/></d:basicsearch>",
        "<d:basicsearch xmlns:d=\"DAV:\"><d:from><d:scope><d:href>/</d:href>\
         <d:depth>1</d:depth></d:scope></d:from></d:basicsearch>",
        "<d:basicsearch xmlns:d=\"DAV:\"><d:select><d:allprop/></d:select><d:from><d:scope>\
         <d:href>/</d:href><d:depth>2</d:depth></d:scope></d:from></d:basicsearch>",
        "<d:basicsearch xmlns:d=\"DAV:\"><d:select><d:allprop/></d:select><d:from><d:scope>\
         <d:href>/</d:href><d:depth>0</d:depth></d:scope></d:from>\
         <d:limit><d:nresults>-1</d:nresults></d:limit></d:basicsearch>",
        "<d:basicsearch xmlns:d=\"DAV:\"><d:select><d:allprop/><d:prop/></d:select><d:from>\
         <d:scope><d:href>/</d:href><d:depth>1</d:depth></d:scope></d:from></d:basicsearch>",
    ] {
        let element = xml::parse(xml.as_bytes(), &LIMITS).unwrap();
        assert!(BasicSearch::from_element(&element).is_err(), "{xml}");
    }
    for bad in [
        "<d:and/>",
        "<d:eq><d:prop><d:a/><d:b/></d:prop><d:literal>x</d:literal></d:eq>",
        "<d:eq><d:prop><d:a/></d:prop></d:eq>",
        "<d:like caseless=\"maybe\"><d:prop><d:a/></d:prop><d:literal>x</d:literal></d:like>",
        "<d:like><d:prop><d:a/></d:prop><d:literal>a\\b</d:literal></d:like>",
        "<d:like><d:prop><d:a/></d:prop><d:literal>a\\</d:literal></d:like>",
        "<d:eq><d:prop><d:a/></d:prop><d:literal>a<d:b/>c</d:literal></d:eq>",
        "<d:not><d:is-collection/><d:is-collection/></d:not>",
    ] {
        let body = alloc::format!(
            "<d:basicsearch xmlns:d=\"DAV:\"><d:select><d:allprop/></d:select>\
             <d:from><d:scope><d:href>/</d:href><d:depth>1</d:depth></d:scope></d:from>\
             <d:where>{bad}</d:where></d:basicsearch>"
        );
        let element = xml::parse(body.as_bytes(), &LIMITS).unwrap();
        assert!(BasicSearch::from_element(&element).is_err(), "{bad}");
    }
    // Nesting is bounded.
    let deep = alloc::format!(
        "{}<d:is-collection/>{}",
        "<d:not>".repeat(70),
        "</d:not>".repeat(70)
    );
    let body = alloc::format!(
        "<d:basicsearch xmlns:d=\"DAV:\"><d:select><d:allprop/></d:select>\
         <d:from><d:scope><d:href>/</d:href><d:depth>1</d:depth></d:scope></d:from>\
         <d:where>{deep}</d:where></d:basicsearch>"
    );
    if let Ok(element) = xml::parse(body.as_bytes(), &LIMITS) {
        assert!(BasicSearch::from_element(&element).is_err());
    }
    // Every operator survives a round trip.
    let query = condition(
        "<d:or><d:and><d:is-collection/><d:is-defined><d:prop><d:a/></d:prop></d:is-defined></d:and>\
         <d:not><d:language-defined><d:prop><d:a/></d:prop></d:language-defined></d:not>\
         <d:language-matches><d:prop><d:a/></d:prop><d:literal>en</d:literal></d:language-matches>\
         <d:like caseless=\"yes\"><d:prop><d:a/></d:prop><d:literal>%a_</d:literal></d:like>\
         <d:lte caseless=\"no\"><d:prop><d:a/></d:prop><d:literal>b</d:literal></d:lte>\
         <d:contains>red car</d:contains></d:or>",
    );
    let element = xml::parse(
        query.to_element().to_document().unwrap().as_bytes(),
        &LIMITS,
    )
    .unwrap();
    assert_eq!(BasicSearch::from_element(&element).unwrap(), query);
}

#[test]
fn dasl_and_grammar_set() {
    assert_eq!(
        parse_dasl(b"<DAV:basicsearch>, <http://foo.bar.com/syntax1>").unwrap(),
        ["DAV:basicsearch", "http://foo.bar.com/syntax1"]
    );
    assert!(parse_dasl(b"").is_err());
    assert!(parse_dasl(b"basicsearch").is_err());
    assert_eq!(
        dasl_value(&[BASICSEARCH_URI, "http://example.com/g"]),
        "<DAV:basicsearch>, <http://example.com/g>"
    );
    // RFC 5323 §3.3.
    let body = "<d:supported-query-grammar-set xmlns:d=\"DAV:\">\
        <d:supported-query-grammar><d:grammar><d:basicsearch/></d:grammar></d:supported-query-grammar>\
        </d:supported-query-grammar-set>";
    let set =
        SupportedQueryGrammarSet::from_element(&xml::parse(body.as_bytes(), &LIMITS).unwrap())
            .unwrap();
    assert_eq!(set.0, [BASICSEARCH]);
    let xml = set.to_element().to_document().unwrap();
    let again =
        SupportedQueryGrammarSet::from_element(&xml::parse(xml.as_bytes(), &LIMITS).unwrap());
    assert_eq!(again, Ok(set));
}

#[test]
fn three_valued_logic() {
    let a = Resource::new("a", &[("displayname", "Report")]);
    let truth = |xml: &str| condition(xml).evaluate(&a).unwrap();
    let defined = "<d:eq><d:prop><d:displayname/></d:prop><d:literal>Report</d:literal></d:eq>";
    let null = "<d:eq><d:prop><d:getetag/></d:prop><d:literal>x</d:literal></d:eq>";
    let false_ = "<d:is-collection/>";
    assert_eq!(truth(defined), Truth::True);
    assert_eq!(truth(null), Truth::Unknown);
    assert_eq!(
        truth(&alloc::format!("<d:not>{null}</d:not>")),
        Truth::Unknown
    );
    assert_eq!(
        truth(&alloc::format!("<d:and>{defined}{null}</d:and>")),
        Truth::Unknown
    );
    assert_eq!(
        truth(&alloc::format!("<d:and>{false_}{null}</d:and>")),
        Truth::False
    );
    assert_eq!(
        truth(&alloc::format!("<d:or>{defined}{null}</d:or>")),
        Truth::True
    );
    assert_eq!(
        truth(&alloc::format!("<d:or>{false_}{null}</d:or>")),
        Truth::Unknown
    );
    assert_eq!(
        truth("<d:is-defined><d:prop><d:getetag/></d:prop></d:is-defined>"),
        Truth::False
    );
    // Caseless text comparison.
    assert_eq!(
        truth(
            "<d:eq caseless=\"yes\"><d:prop><d:displayname/></d:prop><d:literal>REPORT</d:literal></d:eq>"
        ),
        Truth::True
    );
    assert_eq!(
        truth("<d:lt><d:prop><d:displayname/></d:prop><d:literal>S</d:literal></d:lt>"),
        Truth::True
    );
    // No condition: everything matches.
    let mut query = condition(defined);
    query.condition = None;
    assert_eq!(query.evaluate(&a), Ok(Truth::True));
}

#[test]
fn unsupported() {
    let a = Resource::new("a", &[]);
    let typed = condition(
        "<d:eq xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" \
         xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\
         <d:prop><d:getcontentlength/></d:prop>\
         <d:typed-literal xsi:type=\"xs:integer\">1</d:typed-literal></d:eq>",
    );
    let Some(Expr::Compare { literal, .. }) = &typed.condition else {
        panic!("not a comparison");
    };
    assert_eq!(
        *literal,
        Literal::Typed(String::from("1"), Some(String::from("xs:integer")))
    );
    assert_eq!(typed.check(), Err(Unsupported(Name::dav("typed-literal"))));
    assert!(typed.evaluate(&a).is_err());
    let unknown = condition("<x:near xmlns:x=\"urn:x\"/>");
    assert_eq!(
        unknown.check(),
        Err(Unsupported(Name::new("urn:x", "near")))
    );
    let contains = condition("<d:contains>x</d:contains>");
    assert_eq!(contains.check(), Ok(()));
    assert_eq!(
        contains.evaluate(&a),
        Err(Unsupported(Name::dav("contains")))
    );
}

#[test]
fn dates_and_languages() {
    assert_eq!(rfc3339("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(rfc3339("1997-12-01T17:42:21-08:00"), Some(881_026_941));
    assert_eq!(rfc3339("1997-12-02T01:42:21.5z"), Some(881_026_941));
    for bad in [
        "1997-02-29T00:00:00Z",
        "1997-12-01 17:42:21Z",
        "1997-12-01T17:42:21",
        "x",
    ] {
        assert_eq!(rfc3339(bad), None, "{bad}");
    }
    let mut a = Resource::new(
        "a",
        &[
            ("creationdate", "1997-12-01T17:42:21-08:00"),
            ("getlastmodified", "Tue, 02 Dec 1997 01:42:22 GMT"),
        ],
    );
    let truth = |a: &Resource, xml: &str| condition(xml).evaluate(a).unwrap();
    assert_eq!(
        truth(
            &a,
            "<d:eq><d:prop><d:creationdate/></d:prop><d:literal>1997-12-02T01:42:21Z</d:literal></d:eq>"
        ),
        Truth::True
    );
    assert_eq!(
        truth(
            &a,
            "<d:gt><d:prop><d:getlastmodified/></d:prop><d:literal>1997-12-02T01:42:21Z</d:literal></d:gt>"
        ),
        Truth::True
    );
    assert_eq!(
        truth(
            &a,
            "<d:gt><d:prop><d:getlastmodified/></d:prop><d:literal>yesterday</d:literal></d:gt>"
        ),
        Truth::Unknown
    );
    a.properties.push(
        Element::new(Name::dav("displayname"))
            .with_text("Farbe")
            .with_attribute(Name::new(xml::XML_NAMESPACE, "lang"), "de-CH"),
    );
    let lang = |wanted: &str| {
        alloc::format!(
            "<d:language-matches><d:prop><d:displayname/></d:prop>\
             <d:literal>{wanted}</d:literal></d:language-matches>"
        )
    };
    assert_eq!(truth(&a, &lang("de")), Truth::True);
    assert_eq!(truth(&a, &lang("DE-ch")), Truth::True);
    assert_eq!(truth(&a, &lang("d")), Truth::False);
    assert_eq!(truth(&a, &lang("en")), Truth::False);
    // A defined property without a language does not match (§5.12.2).
    let no_lang = "<d:not><d:language-matches><d:prop><d:creationdate/></d:prop>\
        <d:literal>en</d:literal></d:language-matches></d:not>";
    assert_eq!(truth(&a, no_lang), Truth::True);
    assert_eq!(
        truth(
            &a,
            "<d:language-defined><d:prop><d:creationdate/></d:prop></d:language-defined>"
        ),
        Truth::False
    );
    assert_eq!(
        truth(
            &a,
            "<d:language-defined><d:prop><d:getetag/></d:prop></d:language-defined>"
        ),
        Truth::Unknown
    );
}

#[test]
fn like_patterns() {
    assert_eq!(like("image/gif", "image/%", false), Some(true));
    assert_eq!(like("text/plain", "image/%", false), Some(false));
    assert_eq!(like("abc", "a_c", false), Some(true));
    assert_eq!(like("ac", "a_c", false), Some(false));
    assert_eq!(like("", "%", false), Some(true));
    assert_eq!(like("", "_", false), Some(false));
    assert_eq!(like("100%", "100\\%", false), Some(true));
    assert_eq!(like("1000", "100\\%", false), Some(false));
    assert_eq!(like("a_b", "a\\_b", false), Some(true));
    assert_eq!(like("axb", "a\\_b", false), Some(false));
    assert_eq!(like("a\\b", "a\\\\b", false), Some(true));
    assert_eq!(like("x", "\\x", false), None);
    assert_eq!(like("x", "\\", false), None);
    assert_eq!(like("Hello World", "%WORLD", true), Some(true));
    assert_eq!(like("Hello World", "%WORLD", false), Some(false));
    assert_eq!(like("mississippi", "%iss%ppi", false), Some(true));
    assert_eq!(like("mississippi", "%iss%ppx", false), Some(false));
    // Caseless matching folds text and pattern the same way as `eq`.
    assert_eq!(like("\u{130}", "i", true), Some(false));
    assert_eq!(like("\u{130}", "i_", true), Some(true));
    // The worst case of the longest pattern stays linear in the text.
    let text = "a".repeat(100_000);
    let pattern = alloc::format!("%{}b", "a".repeat(MAX_LIKE_PATTERN - 2));
    assert_eq!(like(&text, &pattern, false), Some(false));
    let long = alloc::format!("{pattern}b");
    assert_eq!(like(&text, &long, false), None);
    let query = condition(&alloc::format!(
        "<d:like><d:prop><d:a/></d:prop><d:literal>{long}</d:literal></d:like>"
    ));
    assert_eq!(query.check(), Err(Unsupported(Name::dav("like"))));
    let a = Resource::new("a", &[("a", "x")]);
    assert_eq!(query.evaluate(&a), Err(Unsupported(Name::dav("like"))));
}

#[test]
fn query_schema() {
    // RFC 5323 §5.19.9, shortened.
    let body = "<d:multistatus xmlns:d=\"DAV:\" xmlns:xs=\"http://www.w3.org/2001/XMLSchema\">\
      <d:response><d:href>http://example.org/somefolder</d:href>\
        <d:status>HTTP/1.1 200 OK</d:status>\
        <d:query-schema><d:basicsearchschema>\
          <d:properties>\
            <d:propdesc><d:prop><d:getcontentlength/></d:prop>\
              <d:datatype><xs:nonNegativeInteger/></d:datatype>\
              <d:searchable/><d:selectable/><d:sortable/></d:propdesc>\
            <d:propdesc><d:prop><d:getcontenttype/><d:displayname/></d:prop>\
              <d:searchable/><d:selectable/><d:sortable/><d:caseless/></d:propdesc>\
            <d:propdesc><d:any-other-property/><d:selectable/></d:propdesc>\
          </d:properties>\
          <d:operators>\
            <d:opdesc allow-pcdata=\"yes\"><d:like/><d:operand-property/><d:operand-literal/></d:opdesc>\
            <d:opdesc><d:is-collection/></d:opdesc>\
            <d:opdesc><d:eq/><d:operand-property/><d:operand-typed-literal/></d:opdesc>\
          </d:operators>\
        </d:basicsearchschema></d:query-schema>\
      </d:response></d:multistatus>";
    let answer = QuerySchema::parse(body.as_bytes(), &LIMITS).unwrap();
    assert_eq!(answer.href, "http://example.org/somefolder");
    assert_eq!(answer.status, StatusCode::OK);
    let schema = BasicSearchSchema::from_element(answer.schema.as_ref().unwrap()).unwrap();
    assert_eq!(schema.properties.len(), 3);
    let length = schema.describe(&Name::dav("getcontentlength")).unwrap();
    assert_eq!(
        length.datatype,
        Some(Name::new(
            "http://www.w3.org/2001/XMLSchema",
            "nonNegativeInteger"
        ))
    );
    assert!(length.searchable && length.sortable && !length.caseless);
    assert!(schema.describe(&Name::dav("displayname")).unwrap().caseless);
    let other = schema.describe(&Name::dav("getetag")).unwrap();
    assert!(other.properties.is_empty() && other.selectable && !other.searchable);
    let like = schema.operator(&Name::dav("like")).unwrap();
    assert!(like.allow_pcdata);
    assert_eq!(like.operands, [Operand::Property, Operand::Literal]);
    assert_eq!(
        schema.operator(&Name::dav("eq")).unwrap().operands,
        [Operand::Property, Operand::TypedLiteral]
    );
    assert!(schema.operator(&Name::dav("contains")).is_none());
    // Round trip.
    let xml = query_schema_response("/somefolder", schema.to_element())
        .to_document()
        .unwrap();
    let again = QuerySchema::parse(xml.as_bytes(), &LIMITS).unwrap();
    assert_eq!(again.href, "/somefolder");
    assert_eq!(
        BasicSearchSchema::from_element(again.schema.as_ref().unwrap()),
        Ok(schema)
    );
    // Bad descriptions.
    for bad in [
        "<d:propdesc><d:prop/></d:propdesc>",
        "<d:propdesc><d:searchable/></d:propdesc>",
        "<d:propdesc><d:prop><d:a/></d:prop><d:any-other-property/></d:propdesc>",
        "<d:opdesc/>",
        "<d:opdesc><d:eq/><d:operand-x/></d:opdesc>",
        "<d:opdesc allow-pcdata=\"true\"><d:eq/></d:opdesc>",
    ] {
        let (properties, operators) = if bad.starts_with("<d:propdesc") {
            (bad, "")
        } else {
            ("", bad)
        };
        let body = alloc::format!(
            "<d:basicsearchschema xmlns:d=\"DAV:\"><d:properties>{properties}</d:properties>\
             <d:operators>{operators}</d:operators></d:basicsearchschema>"
        );
        let element = xml::parse(body.as_bytes(), &LIMITS).unwrap();
        assert!(BasicSearchSchema::from_element(&element).is_err(), "{bad}");
    }
}
