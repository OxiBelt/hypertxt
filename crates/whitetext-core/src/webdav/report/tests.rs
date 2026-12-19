use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::webdav::MultiStatus;

const LIMITS: Limits = Limits::DEFAULT;

#[test]
fn supported_report_set_round_trip() {
    let body = "<D:supported-report-set xmlns:D='DAV:' xmlns:C='urn:x'>\
        <D:supported-report><D:report><D:expand-property/></D:report></D:supported-report>\
        <D:supported-report><D:report><C:custom/></D:report></D:supported-report>\
        <D:supported-report/><D:other/></D:supported-report-set>";
    let element = xml::parse(body.as_bytes(), &LIMITS).unwrap();
    let set = SupportedReportSet::from_element(&element).unwrap();
    assert_eq!(
        set,
        SupportedReportSet(vec![EXPAND_PROPERTY, Name::new("urn:x", "custom")])
    );
    assert!(set.contains(&EXPAND_PROPERTY));
    assert!(!set.contains(&Name::dav("version-tree")));
    let xml = set.to_element().to_xml().unwrap();
    let again = xml::parse(xml.as_bytes(), &LIMITS).unwrap();
    assert_eq!(SupportedReportSet::from_element(&again), Ok(set));
    let wrong = xml::parse(b"<prop xmlns='DAV:'/>", &LIMITS).unwrap();
    assert!(SupportedReportSet::from_element(&wrong).is_err());
}

#[test]
fn report_type_is_the_root() {
    let root = parse_request(b"<D:version-tree xmlns:D='DAV:'/>", &LIMITS).unwrap();
    assert!(root.name.is_dav("version-tree"));
    assert!(parse_request(b"", &LIMITS).is_err());
    assert!(parse_request(b"<a", &LIMITS).is_err());
}

const RFC_EXAMPLE: &str = "<?xml version='1.0' encoding='utf-8' ?>\
    <D:expand-property xmlns:D='DAV:'>\
      <D:property name='version-history'>\
        <D:property name='version-set'>\
          <D:property name='creator-displayname'/>\
          <D:property name='activity-set'/>\
        </D:property>\
      </D:property>\
    </D:expand-property>";

#[test]
fn expand_property_parses_the_rfc_example() {
    let request = ExpandProperty::parse(RFC_EXAMPLE.as_bytes(), &LIMITS).unwrap();
    assert_eq!(
        request,
        ExpandProperty(vec![ExpandItem::expanding(
            Name::dav("version-history"),
            vec![ExpandItem::expanding(
                Name::dav("version-set"),
                vec![
                    ExpandItem::new(Name::dav("creator-displayname")),
                    ExpandItem::new(Name::dav("activity-set")),
                ],
            )],
        )])
    );
    assert_eq!(request.names(), vec![Name::dav("version-history")]);
    let xml = request.to_element().to_document().unwrap();
    assert_eq!(ExpandProperty::parse(xml.as_bytes(), &LIMITS), Ok(request));
}

#[test]
fn expand_property_namespaces_and_errors() {
    let body = "<expand-property xmlns='DAV:'>\
        <property name='x' namespace='urn:y'/><property name='getetag'/></expand-property>";
    let request = ExpandProperty::parse(body.as_bytes(), &LIMITS).unwrap();
    assert_eq!(
        request.names(),
        vec![Name::new("urn:y", "x"), Name::dav("getetag")]
    );
    let xml = request.to_element().to_xml().unwrap();
    assert_eq!(ExpandProperty::parse(xml.as_bytes(), &LIMITS), Ok(request));
    for bad in [
        "<expand-property xmlns='DAV:'><property/></expand-property>",
        "<expand-property xmlns='DAV:'><property name=''/></expand-property>",
        "<expand-property xmlns='DAV:'><property name='a:b'/></expand-property>",
        "<expand-property xmlns='DAV:'><property name='1a'/></expand-property>",
        "<version-tree xmlns='DAV:'/>",
    ] {
        assert!(
            ExpandProperty::parse(bad.as_bytes(), &LIMITS).is_err(),
            "{bad}"
        );
    }
    // An empty namespace is no namespace, and it survives a round trip.
    let none = ExpandProperty(vec![ExpandItem::new(Name::local("x"))]);
    let xml = none.to_element().to_xml().unwrap();
    assert_eq!(ExpandProperty::parse(xml.as_bytes(), &LIMITS), Ok(none));
    // A repeated property is asked for once; the first entry wins.
    let repeated = "<expand-property xmlns='DAV:'><property name='a'><property name='b'/>\
        </property><property name='a'/><property name='c'/></expand-property>";
    assert_eq!(
        ExpandProperty::parse(repeated.as_bytes(), &LIMITS),
        Ok(ExpandProperty(vec![
            ExpandItem::expanding(Name::dav("a"), vec![ExpandItem::new(Name::dav("b"))]),
            ExpandItem::new(Name::dav("c")),
        ]))
    );
    let mut small = LIMITS;
    small.max_namespace_len = 4;
    let long = "<expand-property xmlns='DAV:'><property name='a' namespace='urn:long'/>\
        </expand-property>";
    assert!(ExpandProperty::parse(long.as_bytes(), &small).is_err());
}

/// Resources whose `DAV:link` points at other resources, and a text
/// `DAV:displayname`.
struct Graph(Vec<(&'static str, Vec<&'static str>)>);

impl PropertySource for Graph {
    fn properties(&mut self, href: &str, names: &[Name]) -> Option<Vec<PropStat>> {
        let (_, links) = self.0.iter().find(|(h, _)| *h == href)?;
        let mut found = Vec::new();
        let mut missing = Vec::new();
        for name in names {
            if name.is_dav("link") {
                let mut value = Element::new(name.clone());
                for link in links {
                    value = value.with_child(href_element(link));
                }
                found.push(value);
            } else if name.is_dav("displayname") {
                found.push(Element::new(name.clone()).with_text(href));
            } else {
                missing.push(Element::new(name.clone()));
            }
        }
        let mut propstats = vec![PropStat::new(found, StatusCode::OK)];
        if !missing.is_empty() {
            propstats.push(PropStat::new(missing, StatusCode::NOT_FOUND));
        }
        Some(propstats)
    }
}

fn href_element(uri: &str) -> Element {
    Element::new(Name::dav("href")).with_text(String::from(uri))
}

#[test]
fn expansion_replaces_hrefs_with_responses() {
    let mut graph = Graph(vec![("/a", vec!["/b", "/gone"]), ("/b", vec!["/a"])]);
    let request = ExpandProperty(vec![
        ExpandItem::expanding(
            Name::dav("link"),
            vec![ExpandItem::new(Name::dav("displayname"))],
        ),
        ExpandItem::new(Name::dav("other")),
    ]);
    let response = request.expand("/a", &mut graph, 20).unwrap();
    let body = MultiStatus {
        responses: vec![response],
        description: None,
    }
    .to_element()
    .unwrap()
    .to_document()
    .unwrap();
    let parsed = MultiStatus::parse(body.as_bytes(), &LIMITS).unwrap();
    let Outcome::PropStat(propstats) = &parsed.responses[0].outcome else {
        panic!("no propstat");
    };
    assert_eq!(propstats[0].status, StatusCode::OK);
    assert_eq!(propstats[1].status, StatusCode::NOT_FOUND);
    let link = &propstats[0].properties[0];
    let nested: Vec<Response> = link
        .elements()
        .map(|e| Response::from_element(e).unwrap())
        .collect();
    assert_eq!(nested[0].hrefs, vec![String::from("/b")]);
    let Outcome::PropStat(inner) = &nested[0].outcome else {
        panic!("no inner propstat");
    };
    assert_eq!(inner[0].properties[0].text(), "/b");
    assert_eq!(nested[1].hrefs, vec![String::from("/gone")]);
    assert_eq!(nested[1].outcome, Outcome::Status(StatusCode::NOT_FOUND));
}

#[test]
fn cycles_are_bounded() {
    let mut graph = Graph(vec![("/a", vec!["/b"]), ("/b", vec!["/a"])]);
    // Depth 40 through a two-resource cycle.
    let mut item = ExpandItem::new(Name::dav("displayname"));
    for _ in 0..40 {
        item = ExpandItem::expanding(Name::dav("link"), vec![item]);
    }
    let request = ExpandProperty(vec![item]);
    // Each of the 41 resources costs one plus its one property.
    assert_eq!(
        request.expand("/a", &mut graph, 81),
        Err(ExpandError::TooLarge)
    );
    assert!(request.expand("/a", &mut graph, 82).is_ok());
    assert_eq!(
        ExpandProperty::default().expand("/a", &mut graph, 0),
        Err(ExpandError::TooLarge)
    );
    let empty = ExpandProperty::default()
        .expand("/a", &mut graph, 1)
        .unwrap();
    assert_eq!(
        empty.outcome,
        Outcome::PropStat(vec![PropStat::new(vec![], StatusCode::OK)])
    );
}

/// Reports every requested property, and `extra` more `DAV:getetag`s.
struct Echo {
    extra: usize,
}

impl PropertySource for Echo {
    fn properties(&mut self, _: &str, names: &[Name]) -> Option<Vec<PropStat>> {
        let mut found: Vec<Element> = names.iter().map(|n| Element::new(n.clone())).collect();
        found.extend((0..self.extra).map(|_| Element::new(Name::dav("getetag"))));
        Some(vec![PropStat::new(found, StatusCode::OK)])
    }
}

#[test]
fn many_properties_are_matched_quickly() {
    // Many requested items and many reported properties: matching them
    // by a scan would take time quadratic in the request.
    const N: usize = 20_000;
    let mut body = String::from("<expand-property xmlns='DAV:'>");
    for i in 0..N {
        body.push_str(&alloc::format!(
            "<property name='u{i}'><property name='x'/></property>"
        ));
    }
    for _ in 0..N {
        body.push_str("<property name='getetag'><property name='x'/></property>");
    }
    body.push_str("</expand-property>");
    let request = ExpandProperty::parse(body.as_bytes(), &LIMITS).unwrap();
    assert_eq!(request.0.len(), N + 1);
    let response = request.expand("/a", &mut Echo { extra: N }, N + 2).unwrap();
    let Outcome::PropStat(propstats) = response.outcome else {
        panic!("no propstat");
    };
    assert_eq!(propstats[0].properties.len(), 2 * N + 1);
}
