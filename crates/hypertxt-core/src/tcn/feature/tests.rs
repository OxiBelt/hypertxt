use super::*;

fn tag(text: &str) -> FeatureTag {
    FeatureTag::new(text).unwrap()
}

fn value(text: &str) -> TagValue {
    TagValue::new(text)
}

fn written(predicate: &Predicate) -> String {
    alloc::format!("{predicate}")
}

/// The feature set of the RFC 2295 §6.3 example.
fn example_set() -> FeatureSet {
    let mut set = FeatureSet::new();
    set.insert(tag("blex"));
    set.insert_value(tag("colordepth"), value("5"));
    set.insert_value(tag("UA-media"), value("stationary"));
    set.insert_value(tag("paper"), value("A4"));
    set.insert_value(tag("paper"), value("A3"));
    set.insert_value(tag("x-version"), value("104"));
    set.insert_value(tag("x-version"), value("200"));
    set
}

#[test]
fn evaluates_the_rfc_example() {
    let set = example_set();
    for text in [
        "blex",
        "colordepth=[4-]",
        "colordepth!=6",
        "colordepth",
        "!screenwidth",
        "UA-media=stationary",
        "UA-media!=screen",
        "paper=A4",
        "paper!=A0",
        "colordepth=[ 4 - 6 ]",
        "x-version=[100-300]",
        "x-version=[200-300]",
    ] {
        let predicate = Predicate::parse(text.as_bytes()).unwrap();
        assert!(predicate.evaluate(&set), "{text}");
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
        "x-version=99",
        "UA-media=screen",
        "paper=A0",
        "paper=a4",
        "x-version=[100-199]",
        "wuxta",
        "paper=[0-]",
    ] {
        let predicate = Predicate::parse(text.as_bytes()).unwrap();
        assert!(!predicate.evaluate(&set), "{text}");
    }
}

#[test]
fn parses_predicates() {
    let cases = [
        ("blex", Predicate::Present(tag("blex"))),
        ("!BLEX", Predicate::Absent(tag("blex"))),
        ("\"blex\"", Predicate::Present(tag("blex"))),
        ("paper=a4", Predicate::Equals(tag("paper"), value("a4"))),
        ("paper=\"a4\"", Predicate::Equals(tag("paper"), value("a4"))),
        ("paper=a%34", Predicate::Equals(tag("paper"), value("a4"))),
        ("blex!=54", Predicate::NotEquals(tag("blex"), value("54"))),
        (
            "dpi=[300-599]",
            Predicate::Range(tag("dpi"), Some(300), Some(599)),
        ),
        ("c=[24-]", Predicate::Range(tag("c"), Some(24), None)),
        ("c=[-]", Predicate::Range(tag("c"), None, None)),
        // A token tag may end in `!` when no `=` follows.
        ("wow!", Predicate::Present(tag("wow!"))),
        ("\"a b\"=\"%\"", Predicate::Equals(tag("a b"), value("%"))),
    ];
    for (text, expected) in cases {
        assert_eq!(
            Predicate::parse(text.as_bytes()),
            Ok(expected.clone()),
            "{text}"
        );
        let again = written(&expected);
        assert_eq!(Predicate::parse(again.as_bytes()), Ok(expected), "{again}");
    }
    assert_eq!(
        written(&Predicate::Equals(tag("x"), value("a b%{"))),
        "x=a%20b%25%7B"
    );
    assert_eq!(written(&Predicate::Present(tag("wow!"))), "\"wow!\"");
    assert_eq!(written(&Predicate::Absent(tag("*"))), "!\"*\"");
    assert_eq!(written(&Predicate::Equals(tag("x"), value(""))), "x=\"\"");
    for bad in [
        &b""[..],
        b"!",
        b"a=",
        b"a!=",
        b"a=[1]",
        b"a=[1-2",
        b"a=[x-2]",
        b"a = b",
        b"a b",
        b"\"open",
        b"\"\"",
        b"a=b c",
        b"\"\xc3\xa4\"",
    ] {
        assert_eq!(
            Predicate::parse(bad),
            Err(InvalidTcn),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn reads_numbers() {
    assert_eq!(value("0042").number(), Some(42));
    assert_eq!(value("99999999999999999999999").number(), Some(u64::MAX));
    assert_eq!(value("").number(), None);
    assert_eq!(value("4a").number(), None);
    let mut set = FeatureSet::new();
    set.insert_value(tag("n"), value("x"));
    assert!(!Predicate::parse(b"n=[-]").unwrap().evaluate(&set));
    set.insert_value(tag("n"), value("7"));
    assert!(Predicate::parse(b"n=[-]").unwrap().evaluate(&set));
    assert!(!Predicate::parse(b"n=[8-]").unwrap().evaluate(&set));
    assert!(Predicate::parse(b"n=[-7]").unwrap().evaluate(&set));
}

#[test]
fn computes_feature_quality() {
    let set = example_set();
    // §6.4 examples.
    let list = FeatureList::parse(b"!textonly [blebber !wolx] colordepth=3;+0.7").unwrap();
    assert_eq!(list.elements().len(), 3);
    assert!(list.elements()[1].is_bag());
    // true (1) * bag true via !wolx (1) * false (default degradation
    // with an improvement given: 1).
    assert!((list.quality(&set) - 1.0).abs() < 1e-9);
    let list = FeatureList::parse(b"!blink;-0.5 background;+1.5 [blebber !wolx];+1.4-0.8").unwrap();
    // 1 * 1 (background absent: default 1 with +1.5) * 1.4.
    assert!((list.quality(&set) - 1.4).abs() < 1e-9);
    let list = FeatureList::parse(b"blebber colordepth=5;+2 paper;").unwrap();
    // blebber false: 0.
    assert!(list.quality(&set).abs() < 1e-9);
    let list = FeatureList::parse(b"colordepth=5;+999.999 blex;-0").unwrap();
    assert!((list.quality(&set) - 999.999).abs() < 1e-9);
    // Large products stay finite, and a 0 factor still makes 0.
    let mut text = "blex;+999.999 ".repeat(150);
    let large = FeatureList::parse(text.as_bytes()).unwrap();
    assert_eq!(large.quality(&set), f64::MAX);
    text.push_str("wuxta;+1-0");
    let zero = FeatureList::parse(text.as_bytes()).unwrap();
    assert_eq!(zero.quality(&set), 0.0);
}

#[test]
fn writes_feature_lists() {
    for (text, expected) in [
        (&b"a"[..], "a"),
        (b"a;+1", "a;+1"),
        (b"a;+1-0", "a"),
        (b"a;+2-0", "a;+2-0"),
        (b"a;-0.50", "a;-0.5"),
        (b"a;+1.5", "a;+1.5"),
        (b"a;+001.250-2", "a;+1.25-2"),
        (b"a;", "a"),
        (b"  [a  b!=c]\t d=[1-]  ", "[a b!=c] d=[1-]"),
    ] {
        let list = FeatureList::parse(text).expect(expected);
        let out = alloc::format!("{list}");
        assert_eq!(out, expected);
        assert_eq!(FeatureList::parse(out.as_bytes()).unwrap(), list);
    }
    let element = FeatureElement::bag(alloc::vec![Predicate::Present(tag("x"))])
        .unwrap()
        .with_factors(1000, 1000)
        .unwrap();
    assert_eq!(
        (element.true_improvement(), element.false_degradation()),
        (1000, 1000)
    );
    assert_eq!(
        FeatureElement::new(Predicate::Present(tag("x"))).with_factors(1_000_000, 0),
        Err(InvalidTcn)
    );
    assert_eq!(FeatureElement::bag(Vec::new()), Err(InvalidTcn));
    assert_eq!(FeatureList::new(Vec::new()), Err(InvalidTcn));
    for bad in [
        &b""[..],
        b" ",
        b"[]",
        b"[a",
        b"a]",
        b"[a][b]",
        b"a;+",
        b"a;+1000",
        b"a;+1.0000",
        b"a;-x",
        b"a;+1;+1",
        b"a b=",
        b"[ab=c]d",
        b"a,b",
    ] {
        assert_eq!(
            FeatureList::parse(bad),
            Err(InvalidTcn),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn keeps_feature_sets() {
    let mut set = FeatureSet::new();
    assert!(!set.contains(&tag("a")));
    set.insert(tag("A"));
    set.insert_value(tag("a"), value("1"));
    set.insert_value(tag("a"), value("1"));
    assert!(set.contains(&tag("a")));
    assert_eq!(set.values(&tag("a")), [value("1")]);
    assert!(set.values(&tag("b")).is_empty());
    assert_eq!(FeatureTag::new(""), Err(InvalidTcn));
    assert_eq!(FeatureTag::new("a\r"), Err(InvalidTcn));
    assert_eq!(tag("Tables").as_str(), "tables");
    assert_eq!(value("x").as_bytes(), b"x");
}
