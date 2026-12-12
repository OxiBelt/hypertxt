use alloc::string::String;
use alloc::vec;

use super::*;

fn parse(s: &str) -> Value {
    Value::parse(s.as_bytes()).unwrap()
}

#[test]
fn parses_every_type() {
    let v = parse(
        r#" { "n": null, "t": true, "f": false, "i": -12, "d": 1.5e3,
              "s": "a\"\\\/\b\f\n\r\t\u00e9\ud83d\ude00", "a": [1, [], {}],
              "o": {"x": "y"} } "#,
    );
    let o = v.as_object().unwrap();
    assert_eq!(o.len(), 8);
    assert!(o.get("n").unwrap().is_null());
    assert_eq!(o.get("t").and_then(Value::as_bool), Some(true));
    assert_eq!(o.get("f").and_then(Value::as_bool), Some(false));
    assert_eq!(o.get("i").and_then(Value::as_i64), Some(-12));
    assert_eq!(o.get("i").and_then(Value::as_u64), None);
    assert_eq!(o.get("d").and_then(Value::as_i64), None);
    assert_eq!(o.get("d").and_then(Value::as_f64), Some(1500.0));
    assert_eq!(
        o.get("s").and_then(Value::as_str),
        Some("a\"\\/\u{8}\u{c}\n\r\t\u{e9}\u{1F600}")
    );
    assert_eq!(
        o.get("a").and_then(Value::as_array).map(<[_]>::len),
        Some(3)
    );
    assert_eq!(
        o.get("o")
            .and_then(Value::as_object)
            .and_then(|o| o.get("x")),
        Some(&Value::from("y"))
    );
    let names: Vec<&str> = o.iter().map(|(k, _)| k).collect();
    assert_eq!(names, ["n", "t", "f", "i", "d", "s", "a", "o"]);
}

#[test]
fn parses_scalars_at_top_level_and_a_bom() {
    assert_eq!(parse("0"), Value::from(0i64));
    assert_eq!(parse(" \"x\" "), Value::from("x"));
    assert_eq!(parse("null"), Value::Null);
    assert_eq!(
        Value::parse(b"\xEF\xBB\xBF[]").unwrap(),
        Value::Array(vec![])
    );
    let big = parse("123456789012345678901234567890");
    assert_eq!(
        big.as_number().unwrap().as_str(),
        "123456789012345678901234567890"
    );
    assert_eq!(big.as_u64(), None);
    assert_eq!(parse("18446744073709551615").as_u64(), Some(u64::MAX));
}

#[test]
fn refuses_invalid_text() {
    for bad in [
        "",
        " ",
        "{",
        "[",
        "]",
        "[1,]",
        "[,1]",
        "{\"a\":1,}",
        "{\"a\" 1}",
        "{a:1}",
        "{1:1}",
        "01",
        "-",
        "1.",
        ".5",
        "1e",
        "1e+",
        "+1",
        "0x1",
        "NaN",
        "Infinity",
        "tru",
        "nul",
        "\"abc",
        "\"\\x\"",
        "\"\\u12\"",
        "\"\\u12G4\"",
        "\"a\tb\"",
        "\"\\ud800\"",
        "\"\\udc00\"",
        "\"\\ud800\\u0041\"",
        "\"\\ud800x\"",
        "1 2",
        "[] []",
        "'a'",
        "[1]x",
        "{\"a\":1,\"a\":2}",
        "\u{feff}\u{feff}1",
    ] {
        assert!(Value::parse(bad.as_bytes()).is_err(), "{bad:?}");
    }
    let e = Value::parse(b"[1, 2,").unwrap_err();
    assert_eq!(e.offset(), 6);
    let e = Value::parse(b"{\"a\": 1, \"a\": 2}").unwrap_err();
    assert_eq!((e.offset(), e.reason()), (9, "duplicate member name"));
    for nonchar in [
        "\u{fdd0}",
        "\u{fdef}",
        "\u{fffe}",
        "\u{ffff}",
        "\u{10ffff}",
        "\u{1fffe}",
    ] {
        let raw = alloc::format!("[\"a{nonchar}\"]");
        assert_eq!(
            Value::parse(raw.as_bytes()).unwrap_err().reason(),
            "noncharacter in string"
        );
        let escaped = Value::from(nonchar)
            .to_json()
            .replace(nonchar, &escape_utf16(nonchar));
        assert!(Value::parse(escaped.as_bytes()).is_err(), "{escaped}");
        let name = alloc::format!("{{\"{nonchar}\":1}}");
        assert!(Value::parse(name.as_bytes()).is_err());
    }
    assert!(Value::parse("\"\u{fdcf}\u{fdf0}\u{fffd}\"".as_bytes()).is_ok());
    let e = Value::parse(b"\"\xff\"").unwrap_err();
    assert_eq!((e.offset(), e.reason()), (1, "not UTF-8"));
}

fn escape_utf16(s: &str) -> String {
    s.encode_utf16()
        .map(|u| alloc::format!("\\u{u:04x}"))
        .collect()
}

#[test]
fn limits_nesting() {
    let ok = alloc::format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
    assert!(Value::parse(ok.as_bytes()).is_ok());
    let deep = alloc::format!("{}{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
    assert_eq!(
        Value::parse(deep.as_bytes()).unwrap_err().reason(),
        "nested too deeply"
    );
    let objects = "{\"a\":".repeat(MAX_DEPTH + 1);
    assert!(Value::parse(objects.as_bytes()).is_err());
    assert!(Value::parse("[".repeat(1_000_000).as_bytes()).is_err());
}

#[test]
fn serializes_compactly_and_round_trips() {
    let text = r#"{"a":[1,-0.5,1E400,true,null],"b":"\"\\\u0001\u001f\n\r\t\b\f/é","c":{}}"#;
    let v = parse(text);
    let out = v.to_json();
    assert_eq!(
        out,
        r#"{"a":[1,-0.5,1E400,true,null],"b":"\"\\\u0001\u001f\n\r\t\b\f/é","c":{}}"#
    );
    assert_eq!(parse(&out), v);
    assert_eq!(alloc::format!("{v}"), out);
}

#[test]
fn builds_objects() {
    let mut o: Object = [
        ("type", Value::from("about:blank")),
        ("status", Value::from(404u64)),
    ]
    .into_iter()
    .collect();
    assert_eq!(o.insert("status", 410u64), Some(Value::from(404u64)));
    o.insert("title", "Gone");
    assert!(o.contains_key("title"));
    assert_eq!(o.remove("type"), Some(Value::from("about:blank")));
    assert_eq!(o.remove("type"), None);
    assert_eq!(o.get("title"), Some(&Value::from("Gone")));
    if let Some(v) = o.get_mut("status") {
        *v = Value::from(500u64);
    }
    assert_eq!(Value::from(o).to_json(), r#"{"status":500,"title":"Gone"}"#);

    // Past the size from which objects keep an index, and back.
    let mut big: Object = (0..20u64).map(|i| (alloc::format!("k{i}"), i)).collect();
    assert_eq!(big.get("k19").and_then(Value::as_u64), Some(19));
    for i in (0..20).step_by(2) {
        assert!(big.remove(&alloc::format!("k{i}")).is_some());
    }
    assert_eq!(big.len(), 10);
    assert_eq!(big.get("k19").and_then(Value::as_u64), Some(19));
    assert_eq!(big.get("k1").and_then(Value::as_u64), Some(1));
    assert_eq!(big.insert("k1", 100u64), Some(Value::from(1u64)));
    assert!(!big.contains_key("k0"));
}

#[test]
fn values_are_small() {
    assert!(size_of::<Value>() <= 32);
}

#[test]
fn numbers_from_floats() {
    assert_eq!(Number::from_f64(1.5).unwrap().as_str(), "1.5");
    assert_eq!(Number::from_f64(-0.0).unwrap().as_str(), "0");
    assert_eq!(Number::from_f64(1e21).unwrap().as_str(), "1e21");
    assert_eq!(Number::from_f64(123456.0).unwrap().as_str(), "123456");
    assert_eq!(Number::from_f64(-1.5e-8).unwrap().as_str(), "-1.5e-8");
    assert_eq!(Number::from_f64(1e-7).unwrap().as_str(), "0.0000001");
    let max = Number::from_f64(f64::MAX).unwrap();
    assert!(max.as_str().len() < 30);
    assert_eq!(parse(max.as_str()).as_f64(), Some(f64::MAX));
    assert_eq!(Number::from_f64(f64::NAN), None);
    assert_eq!(Number::from_f64(f64::INFINITY), None);
    let tiny = Number::from_f64(5e-324).unwrap();
    assert_eq!(tiny.as_f64(), 5e-324);
    let v = parse(&Value::from(Number::from_f64(1e300).unwrap()).to_json());
    assert_eq!(v.as_f64(), Some(1e300));
}

#[test]
fn many_members_parse_in_n_log_n_time() {
    let mut s = String::from("{");
    for i in 0..50_000 {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&alloc::format!("\"k{i}\":{i}"));
    }
    s.push('}');
    let v = parse(&s);
    assert_eq!(
        v.as_object().unwrap().get("k49999").and_then(Value::as_u64),
        Some(49_999)
    );
}
