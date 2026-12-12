use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use super::*;

fn key(s: &str) -> Key {
    Key::new(s).unwrap()
}

fn token(s: &str) -> Token {
    Token::new(s).unwrap()
}

#[test]
fn parses_and_serializes_each_bare_item_type() {
    let cases: [(&str, BareItem); 9] = [
        ("42", BareItem::Integer(42)),
        ("-0", BareItem::Integer(0)),
        (
            "4.5",
            BareItem::Decimal(Decimal::from_thousandths(4500).unwrap()),
        ),
        ("\"a \\\"b\\\\\"", BareItem::String("a \"b\\".to_string())),
        ("foo/bar:baz", BareItem::Token(token("foo/bar:baz"))),
        (":aGVsbG8=:", BareItem::ByteSequence(b"hello".to_vec())),
        ("?0", BareItem::Boolean(false)),
        ("@1659578233", BareItem::Date(1_659_578_233)),
        (
            "%\"f%c3%bc%25\"",
            BareItem::DisplayString("f\u{fc}%".to_string()),
        ),
    ];
    for (text, expected) in cases {
        let item = Item::parse(text.as_bytes()).unwrap();
        assert_eq!(item.bare_item, expected, "{text}");
        assert!(item.params.is_empty());
    }
    assert_eq!(Item::new(BareItem::Integer(-0)).serialize().unwrap(), "0");
    assert_eq!(
        Item::parse(b"\"a \\\"b\\\\\"")
            .unwrap()
            .serialize()
            .unwrap(),
        "\"a \\\"b\\\\\""
    );
}

#[test]
fn numbers_at_and_beyond_the_limits() {
    assert_eq!(
        Item::parse(b"-999999999999999").unwrap().bare_item,
        BareItem::Integer(-MAX_INTEGER)
    );
    assert!(Item::parse(b"1000000000000000").is_err());
    assert_eq!(
        Item::parse(b"999999999999.999").unwrap().bare_item,
        BareItem::Decimal(Decimal::from_thousandths(MAX_DECIMAL_THOUSANDTHS).unwrap())
    );
    for bad in ["1234567890123.0", "1.2345", "1.", "-", "--1", "-a", "@1.5"] {
        assert!(Item::parse(bad.as_bytes()).is_err(), "{bad}");
    }
    assert!(
        Item::new(BareItem::Integer(MAX_INTEGER + 1))
            .serialize()
            .is_err()
    );
    assert!(Item::new(BareItem::Date(i64::MIN)).serialize().is_err());
    assert_eq!(Decimal::from_thousandths(MAX_DECIMAL_THOUSANDTHS + 1), None);
    assert_eq!(Decimal::from_integer(i64::MAX), None);
    for (t, text) in [
        (1500, "1.5"),
        (-50, "-0.05"),
        (0, "0.0"),
        (7, "0.007"),
        (120_000, "120.0"),
    ] {
        assert_eq!(Decimal::from_thousandths(t).unwrap().to_string(), text);
    }
}

#[test]
fn dictionary_keeps_first_position_of_duplicate_keys() {
    let dict = Dictionary::parse(b"a=1, b;x=?0, a=(1 2);q, c=?1;z").unwrap();
    let keys: Vec<&str> = dict.keys().map(Key::as_str).collect();
    assert_eq!(keys, ["a", "b", "c"]);
    let a = dict.get("a").unwrap().as_inner_list().unwrap();
    assert_eq!(a.items.len(), 2);
    assert_eq!(a.params.get("q"), Some(&BareItem::Boolean(true)));
    let b = dict.get("b").unwrap().as_item().unwrap();
    assert_eq!(b.bare_item, BareItem::Boolean(true));
    assert_eq!(b.params.get("x"), Some(&BareItem::Boolean(false)));
    assert_eq!(dict.serialize().unwrap(), "a=(1 2);q, b;x=?0, c;z");
}

#[test]
fn several_field_lines_are_combined() {
    let list = List::parse_lines([&b"a, b"[..], b"c"]).unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(List::parse_lines(Vec::<&[u8]>::new()).unwrap(), List::new());
    assert!(Item::parse_lines([&b"1"[..], b"2"]).is_err());
    assert!(List::parse_lines([&b"a"[..], b""]).is_err());
}

#[test]
fn rejects_malformed_input() {
    for bad in [
        "a,",
        "a,,b",
        "(a",
        "(a,b)",
        "a;",
        "a;A",
        "\"x",
        "\"\\x\"",
        "\"\x7f\"",
        ":YQ",
        ":Y=Q:",
        ":Y!Q:",
        "?2",
        "%\"%C3%BC\"",
        "%\"%c3\"",
        "%\"\x01\"",
        "%\"",
        "\u{e9}",
        "a b",
        "\ta",
    ] {
        assert!(List::parse(bad.as_bytes()).is_err(), "{bad:?}");
    }
    let err = List::parse(b"a, b c").unwrap_err();
    assert_eq!(err.offset(), 5);
}

#[test]
fn whitespace_rules() {
    assert_eq!(List::parse(b"  a ,\tb  ").unwrap().len(), 2);
    assert_eq!(List::parse(b"( a  b )").unwrap().len(), 1);
    assert!(Item::parse(b"a ;b").is_err());
    assert!(Item::parse(b"a; b").is_ok());
}

#[test]
fn lenient_byte_sequences() {
    for (text, bytes) in [
        (":aGVsbG8:", &b"hello"[..]),
        (":aGVsbG8==:", b"hello"),
        (":iZ==:", b"\x89"),
    ] {
        assert_eq!(
            Item::parse(text.as_bytes()).unwrap().bare_item,
            BareItem::ByteSequence(bytes.to_vec()),
            "{text}"
        );
    }
    let all: Vec<u8> = (0..=255).collect();
    let text = Item::new(BareItem::ByteSequence(all.clone()))
        .serialize()
        .unwrap();
    assert_eq!(
        Item::parse(text.as_bytes()).unwrap().bare_item,
        BareItem::ByteSequence(all)
    );
}

#[test]
fn builds_and_serializes() {
    let list: List = vec![
        ListEntry::from(
            Item::new(token("text/html"))
                .with_param(key("q"), Decimal::from_thousandths(900).unwrap()),
        ),
        ListEntry::from(InnerList::new(vec![Item::new(1), Item::new(true)])),
    ]
    .into_iter()
    .collect();
    assert_eq!(list.serialize().unwrap(), "text/html;q=0.9, (1 ?1)");
    assert_eq!(list.to_header_value().unwrap(), "text/html;q=0.9, (1 ?1)");
    assert!(List::new().to_header_value().is_err());
    assert_eq!(List::new().serialize().unwrap(), "");
    assert!(
        Item::new(BareItem::String("caf\u{e9}".to_string()))
            .serialize()
            .is_err()
    );
    assert_eq!(
        Item::new(BareItem::DisplayString("\"%\u{1f600}".to_string()))
            .serialize()
            .unwrap(),
        "%\"%22%25%f0%9f%98%80\""
    );
    assert!(Key::new("Ab").is_err());
    assert!(Key::new("").is_err());
    assert!(Token::new("1a").is_err());
    assert!(Token::new("a b").is_err());
}

#[test]
fn parameters_map_operations() {
    let mut params = Parameters::new();
    assert_eq!(params.insert(key("a"), 1), None);
    assert_eq!(params.insert(key("b"), 2), None);
    assert_eq!(params.insert(key("a"), 3), Some(BareItem::Integer(1)));
    assert_eq!(
        params.get_index(0),
        Some((&key("a"), &BareItem::Integer(3)))
    );
    assert_eq!(params.remove("a"), Some(BareItem::Integer(3)));
    assert_eq!(params.serialize().unwrap(), ";b=2");
}

#[test]
fn many_keys_parse_quickly_and_keep_duplicate_semantics() {
    // 20,000 distinct keys, then a duplicate of the first one: quadratic
    // insertion took seconds on fields of this size.
    let mut field = String::new();
    for i in 0..20_000u32 {
        let key: String = i
            .to_string()
            .bytes()
            .map(|d| char::from(b'a' + (d - b'0')))
            .collect();
        field.push_str(&key);
        field.push_str("=1, ");
    }
    field.push_str("a=2");
    let dict = Dictionary::parse(field.as_bytes()).unwrap();
    assert_eq!(dict.len(), 20_000);
    assert_eq!(dict.get_index(0).map(|(k, _)| k.as_str()), Some("a"));
    assert_eq!(
        dict.get("a")
            .and_then(ListEntry::as_item)
            .map(|i| &i.bare_item),
        Some(&BareItem::Integer(2))
    );
    let item = Item::parse(b"x;b=1;a;b=2").unwrap();
    assert_eq!(item.params.serialize().unwrap(), ";b=2;a");
}
