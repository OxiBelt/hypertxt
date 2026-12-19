use alloc::string::String;
use alloc::vec;

use super::*;

#[test]
fn rfc_examples() {
    // RFC 7240 §2: three equivalent forms of `foo` with a `bar` parameter.
    for value in [&b"foo; bar"[..], b"foo; bar=\"\"", b"foo=\"\"; bar"] {
        let prefer = Prefer::parse([value]);
        let foo = prefer.get("FOO").unwrap();
        assert_eq!(foo.value, None, "{value:?}");
        assert_eq!(foo.parameters, vec![(String::from("bar"), None)]);
        assert_eq!(foo.parameter("Bar"), Some(None));
    }
    // §2: several lines are one list.
    let lines = [&b"respond-async, wait=100"[..], b"handling=lenient"];
    let prefer = Prefer::parse(lines);
    assert!(prefer.respond_async());
    assert_eq!(prefer.wait(), Some(100));
    assert_eq!(prefer.handling(), Some(Handling::Lenient));
    assert_eq!(prefer.return_(), None);
    // §2.1, example 3.
    let prefer = Prefer::parse([&b"return=minimal; foo=\"some parameter\""[..]]);
    assert_eq!(prefer.return_(), Some(Return::Minimal));
    let ret = prefer.get(RETURN).unwrap();
    assert_eq!(ret.value_str(), Some("minimal"));
    assert_eq!(ret.parameter("foo"), Some(Some(&b"some parameter"[..])));
    // Names are case-insensitive, values are not.
    let prefer = Prefer::parse([&b"Return=Minimal, Lenient"[..]]);
    assert_eq!(prefer.return_(), None);
    assert!(prefer.has("lenient"));
}

#[test]
fn first_wins_and_garbage_is_skipped() {
    let prefer = Prefer::parse([
        &b"return=minimal, return=representation"[..],
        b"bad element here, =x, wait=abc, handling = strict ;; ; x = \"y\"",
        b"\"quoted\", ok",
    ]);
    assert_eq!(prefer.return_(), Some(Return::Minimal));
    assert_eq!(prefer.wait(), None);
    assert_eq!(prefer.handling(), Some(Handling::Strict));
    assert_eq!(
        prefer.get("handling").unwrap().parameter("x"),
        Some(Some(&b"y"[..]))
    );
    assert!(prefer.has("ok") && !prefer.has("bad"));
    let names: Vec<&str> = prefer.0.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["return", "wait", "handling", "ok"]);
    assert_eq!(
        Prefer::parse([&b"wait=99999999999999999999999"[..]]).wait(),
        Some(u64::MAX)
    );
    assert_eq!(Prefer::parse([&b"unterminated=\"x"[..]]), Prefer::default());
}

#[test]
fn preference_count_is_bounded() {
    let mut value = Vec::new();
    for i in 0..200 {
        value.extend_from_slice(alloc::format!("p{i}, ").as_bytes());
    }
    assert_eq!(Prefer::parse([value.as_slice()]).0.len(), MAX_PREFERENCES);
}

#[test]
fn writing() {
    let prefer = Prefer(vec![
        Preference::with_value(RETURN, "minimal"),
        Preference {
            parameters: vec![
                (String::from("a"), None),
                (String::from("b"), Some(b"two words".to_vec())),
            ],
            ..Preference::new("X-Ext")
        },
        Preference::with_value(WAIT, ""),
    ]);
    let value = prefer.to_value().unwrap();
    assert_eq!(value, b"return=minimal, x-ext; a; b=\"two words\", wait");
    assert_eq!(Prefer::parse([value.as_slice()]), prefer);
    let bad = Prefer(vec![Preference::with_value("x", "\u{7}")]);
    assert!(bad.to_value().is_err());
    assert!(Prefer(vec![Preference::new("a b")]).to_value().is_err());
    assert!(Prefer::default().to_value().is_err());
    // A name set in uppercase through the field is written in lowercase.
    let upper = Preference {
        name: String::from("Return"),
        ..Preference::with_value(RETURN, "minimal")
    };
    assert_eq!(Prefer(vec![upper]).to_value().unwrap(), b"return=minimal");
}

#[test]
fn parameters_are_bounded() {
    let mut line = String::from("a");
    for _ in 0..MAX_PARAMETERS {
        line.push_str("; p");
    }
    assert_eq!(
        Preference::parse(line.as_bytes()).unwrap().parameters.len(),
        MAX_PARAMETERS
    );
    line.push_str("; p");
    assert!(Preference::parse(line.as_bytes()).is_err());
    line.push_str(", b");
    assert_eq!(
        Prefer::parse([line.as_bytes()]),
        Prefer(vec![Preference::new("b")])
    );
}

#[test]
fn preference_applied() {
    let value = applied_value(&[("return", Some("minimal")), ("depth-noroot", None)]).unwrap();
    assert_eq!(value, b"return=minimal, depth-noroot");
    assert_eq!(
        parse_applied([value.as_slice()]).unwrap(),
        vec![
            (String::from("return"), Some(b"minimal".to_vec())),
            (String::from("depth-noroot"), None),
        ]
    );
    assert!(parse_applied([&b"return=minimal; x"[..]]).is_err());
    assert!(applied_value(&[]).is_err());
    assert!(parse_applied([&b"=x"[..]]).is_err());
    assert_eq!(parse_applied([&b" , "[..]]).unwrap(), vec![]);
}
