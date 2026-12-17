use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use super::*;

const LIMITS: Limits = Limits::DEFAULT;

fn ordering(uri: &str, members: &[&str]) -> Ordering {
    Ordering {
        ordering_type: String::from(uri),
        members: members.iter().map(|m| String::from(*m)).collect(),
    }
}

#[test]
fn fields() {
    assert_eq!(
        parse_ordering_type(b" http://example.org/orderings/compass.html "),
        Ok(String::from("http://example.org/orderings/compass.html"))
    );
    assert_eq!(parse_ordering_type(b"DAV:custom").as_deref(), Ok(CUSTOM));
    assert!(is_ordered(CUSTOM) && !is_ordered(UNORDERED));
    // URI schemes compare without regard to case.
    assert!(!is_ordered("dav:unordered") && is_ordered("DAV:Unordered"));
    assert_eq!(
        parse_ordering_type(b"dav:unordered").as_deref(),
        Ok(UNORDERED)
    );
    assert!(same_ordering_type("HTTP://x/o", "http://x/o"));
    assert!(!same_ordering_type("http://x/O", "http://x/o"));
    // Percent-encodings in segments are normalized to uppercase.
    assert_eq!(
        Position::parse(b"before a%2fb%c3%A9"),
        Ok(Position::Before(String::from("a%2Fb%C3%A9")))
    );
    assert_eq!(normalize_segment("caf%c3%a9-%zz%a"), "caf%C3%A9-%zz%A");
    for bad in [&b""[..], b"/relative", b"no scheme", b"http://x/#frag"] {
        assert!(parse_ordering_type(bad).is_err(), "{bad:?}");
    }
    for (value, position) in [
        (&b"first"[..], Position::First),
        (b" LAST ", Position::Last),
        (
            b"after requirements.html",
            Position::After(String::from("requirements.html")),
        ),
        (b"Before \t a%20b", Position::Before(String::from("a%20b"))),
    ] {
        assert_eq!(Position::parse(value), Ok(position.clone()));
        assert_eq!(
            Position::parse(position.to_value().as_bytes()),
            Ok(position)
        );
    }
    for bad in [
        &b"middle"[..],
        b"after",
        b"after ",
        b"after a/b",
        b"after ..",
        b"beside x",
        b"after a b",
    ] {
        assert!(Position::parse(bad).is_err(), "{bad:?}");
    }
    assert_eq!(ORDERED_COLLECTIONS.to_string(), "ordered-collections");
}

#[test]
fn rfc_orderpatch() {
    // RFC 3648 §7.1.
    let body = "<?xml version=\"1.0\" ?>\
        <d:orderpatch xmlns:d=\"DAV:\">\
           <d:ordering-type><d:href>http://example.org/inorder.ord</d:href></d:ordering-type>\
           <d:order-member><d:segment>two.html</d:segment>\
             <d:position><d:first/></d:position></d:order-member>\
           <d:order-member><d:segment>one.html</d:segment>\
             <d:position><d:first/></d:position></d:order-member>\
           <d:order-member><d:segment>three.html</d:segment>\
             <d:position><d:last/></d:position></d:order-member>\
           <d:order-member><d:segment>four.html</d:segment>\
             <d:position><d:last/></d:position></d:order-member>\
        </d:orderpatch>";
    let patch = OrderPatch::parse(body.as_bytes(), &LIMITS).unwrap();
    assert_eq!(
        patch.ordering_type.as_deref(),
        Some("http://example.org/inorder.ord")
    );
    assert_eq!(patch.members.len(), 4);
    let xml = patch.to_element().to_document().unwrap();
    assert_eq!(
        OrderPatch::parse(xml.as_bytes(), &LIMITS).as_ref(),
        Ok(&patch)
    );
    let mut order = ordering(CUSTOM, &["three.html", "four.html", "one.html", "two.html"]);
    order.apply(&patch).unwrap();
    assert_eq!(order.ordering_type, "http://example.org/inorder.ord");
    assert_eq!(
        order.members,
        ["one.html", "two.html", "three.html", "four.html"]
    );
}

#[test]
fn rfc_orderpatch_failure() {
    // RFC 3648 §7.2: nothing changes.
    let members = [
        "nunavut.map",
        "nunavut.img",
        "baffin.map",
        "baffin.desc",
        "baffin.img",
        "iqaluit.map",
        "nunavut.desc",
        "iqaluit.img",
        "iqaluit.desc",
    ];
    let mut order = ordering(CUSTOM, &members);
    let patch = OrderPatch {
        ordering_type: None,
        members: vec![
            OrderMember {
                segment: String::from("nunavut.desc"),
                position: Position::After(String::from("nunavut.map")),
            },
            OrderMember {
                segment: String::from("iqaluit.map"),
                position: Position::After(String::from("pangnirtung.img")),
            },
        ],
    };
    assert_eq!(
        order.apply(&patch),
        Err(vec![(
            Some(String::from("iqaluit.map")),
            PositionError::SegmentMustIdentifyMember
        )])
    );
    assert_eq!(order, ordering(CUSTOM, &members));
    // Without the bad instruction it applies.
    let mut good = patch.clone();
    good.members.pop();
    order.apply(&good).unwrap();
    assert_eq!(
        &order.members[..3],
        ["nunavut.map", "nunavut.desc", "nunavut.img"]
    );
}

#[test]
fn positions() {
    let mut order = ordering(CUSTOM, &["a", "b", "c"]);
    order.add("d", None).unwrap();
    order.add("b", None).unwrap();
    assert_eq!(order.members, ["a", "b", "c", "d"]);
    order.add("e", Some(&Position::First)).unwrap();
    order
        .add("c", Some(&Position::Before(String::from("a"))))
        .unwrap();
    order
        .add("a", Some(&Position::After(String::from("d"))))
        .unwrap();
    assert_eq!(order.members, ["e", "c", "b", "d", "a"]);
    order.add("e", Some(&Position::Last)).unwrap();
    assert_eq!(order.members, ["c", "b", "d", "a", "e"]);
    let before = order.clone();
    // Itself, or no member: refused (§6.1).
    for position in [
        Position::After(String::from("e")),
        Position::Before(String::from("zz")),
    ] {
        assert_eq!(
            order.add("e", Some(&position)),
            Err(PositionError::SegmentMustIdentifyMember)
        );
    }
    assert_eq!(
        order.add("x", Some(&Position::After(String::from("x")))),
        Err(PositionError::SegmentMustIdentifyMember)
    );
    assert_eq!(order, before);
    order.remove("d");
    assert_eq!(order.members, ["c", "b", "a", "e"]);
    let mut unordered = Ordering::unordered();
    assert_eq!(
        unordered.add("a", Some(&Position::First)),
        Err(PositionError::CollectionMustBeOrdered)
    );
    unordered.add("a", None).unwrap();
    assert!(!unordered.is_ordered());
}

#[test]
fn patch_rules() {
    // Moves in a collection that ends up unordered fail.
    let mut order = ordering(CUSTOM, &["a", "b"]);
    let patch = OrderPatch {
        ordering_type: Some(String::from(UNORDERED)),
        members: vec![OrderMember {
            segment: String::from("a"),
            position: Position::Last,
        }],
    };
    assert_eq!(
        order.apply(&patch),
        Err(vec![(None, PositionError::CollectionMustBeOrdered)])
    );
    // Moving a non-member fails.
    let patch = OrderPatch {
        ordering_type: None,
        members: vec![OrderMember {
            segment: String::from("z"),
            position: Position::First,
        }],
    };
    assert_eq!(
        order.apply(&patch),
        Err(vec![(Some(String::from("z")), PositionError::NotAMember)])
    );
    // A new ordering type puts the moved members first.
    let mut order = ordering(UNORDERED, &["a", "b", "c", "d"]);
    let patch = OrderPatch {
        ordering_type: Some(String::from(CUSTOM)),
        members: vec![OrderMember {
            segment: String::from("c"),
            position: Position::Last,
        }],
    };
    order.apply(&patch).unwrap();
    assert_eq!(order.members, ["c", "a", "b", "d"]);
    // Same type: unmentioned members keep their places.
    let patch = OrderPatch {
        ordering_type: Some(String::from(CUSTOM)),
        members: vec![OrderMember {
            segment: String::from("c"),
            position: Position::Last,
        }],
    };
    order.apply(&patch).unwrap();
    assert_eq!(order.members, ["a", "b", "d", "c"]);
    // A new ordering type keeps a relative move: the anchor counts as
    // positioned by the client too.
    let mut order = ordering(CUSTOM, &["a", "b", "c", "d"]);
    let patch = OrderPatch {
        ordering_type: Some(String::from("urn:x:new")),
        members: vec![OrderMember {
            segment: String::from("a"),
            position: Position::After(String::from("c")),
        }],
    };
    order.apply(&patch).unwrap();
    assert_eq!(order.members, ["c", "a", "b", "d"]);
    assert_eq!(order.ordering_type, "urn:x:new");
    // A type that differs only in the case of its scheme is no change.
    let patch = OrderPatch {
        ordering_type: Some(String::from("URN:x:new")),
        members: vec![OrderMember {
            segment: String::from("d"),
            position: Position::Before(String::from("b")),
        }],
    };
    order.apply(&patch).unwrap();
    assert_eq!(order.members, ["c", "a", "d", "b"]);
    // Moving a member before itself fails, and the order is unchanged.
    let patch = OrderPatch {
        ordering_type: None,
        members: vec![
            OrderMember {
                segment: String::from("b"),
                position: Position::First,
            },
            OrderMember {
                segment: String::from("a"),
                position: Position::Before(String::from("a")),
            },
        ],
    };
    assert_eq!(
        order.apply(&patch),
        Err(vec![(
            Some(String::from("a")),
            PositionError::SegmentMustIdentifyMember
        )])
    );
    assert_eq!(order.members, ["c", "a", "d", "b"]);
}

#[test]
fn large_collections_stay_fast() {
    // Linear scans per move or per item would make these quadratic.
    const N: usize = 25_000;
    let names: Vec<String> = (0..N).map(|i| alloc::format!("m{i}")).collect();
    let mut order = Ordering {
        ordering_type: String::from(CUSTOM),
        members: names.clone(),
    };
    let patch = OrderPatch {
        ordering_type: Some(String::from("urn:x:other")),
        members: names[..N - 1000]
            .iter()
            .map(|segment| OrderMember {
                segment: segment.clone(),
                position: Position::First,
            })
            .collect(),
    };
    order.apply(&patch).unwrap();
    assert_eq!(order.members.len(), N);
    assert_eq!(order.members[0], names[N - 1001]);
    assert_eq!(order.members[N - 1000], names[N - 1000]);
    let mut listing: Vec<&str> = names.iter().map(String::as_str).collect();
    order.sort_by_order(&mut listing, |item| item);
    assert_eq!(listing[0], names[N - 1001]);
    let mut actual = names.clone();
    actual.push(String::from("new"));
    order.sync(&actual);
    assert_eq!(order.members.len(), N + 1);
}

#[test]
fn sync_and_sort() {
    let mut order = ordering(CUSTOM, &["c", "gone", "a"]);
    order.sync(&["a", "b", "c"]);
    assert_eq!(order.members, ["c", "a", "b"]);
    let mut listing: Vec<(&str, u8)> = vec![("a", 1), ("x", 2), ("b", 3), ("c", 4), ("y", 5)];
    order.sort_by_order(&mut listing, |item| item.0);
    assert_eq!(listing, [("c", 4), ("a", 1), ("b", 3), ("x", 2), ("y", 5)]);
}

#[test]
fn bodies() {
    let element = ordering_type_element(CUSTOM);
    assert_eq!(ordering_type(&element).as_deref(), Ok(CUSTOM));
    for (body, ok) in [
        ("<orderpatch xmlns='DAV:'/>", true),
        (
            "<orderpatch xmlns='DAV:'><order-member><segment>a</segment></order-member></orderpatch>",
            false,
        ),
        (
            "<orderpatch xmlns='DAV:'><order-member><segment>a</segment>\
             <position><first/><last/></position></order-member></orderpatch>",
            false,
        ),
        (
            "<orderpatch xmlns='DAV:'><order-member><segment>a/b</segment>\
             <position><first/></position></order-member></orderpatch>",
            false,
        ),
        (
            "<orderpatch xmlns='DAV:'><order-member><segment>a</segment>\
             <position><before><segment>b</segment></before></position></order-member>\
             </orderpatch>",
            true,
        ),
        (
            "<orderpatch xmlns='DAV:'><ordering-type><href/></ordering-type></orderpatch>",
            false,
        ),
        (
            "<orderpatch xmlns='DAV:'><ordering-type><href>not a uri</href>\
             </ordering-type></orderpatch>",
            false,
        ),
        (
            "<orderpatch xmlns='DAV:'><ordering-type><href>/relative</href>\
             </ordering-type></orderpatch>",
            false,
        ),
        (
            "<orderpatch xmlns='DAV:'><ordering-type><href>DAV:custom</href></ordering-type>\
             <ordering-type><href>DAV:custom</href></ordering-type></orderpatch>",
            false,
        ),
    ] {
        assert_eq!(
            OrderPatch::parse(body.as_bytes(), &LIMITS).is_ok(),
            ok,
            "{body}"
        );
    }
    for position in [
        Position::First,
        Position::Last,
        Position::Before(String::from("x")),
        Position::After(String::from("y")),
    ] {
        assert_eq!(Position::from_element(&position.to_element()), Ok(position));
    }
}
