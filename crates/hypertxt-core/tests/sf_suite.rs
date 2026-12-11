//! Runs the HTTP working group's Structured Field tests
//! (`tests/data/structured-field-tests`) against `hypertxt_core::sf`.
//!
//! Parsing tests: `raw` must parse to `expected` (or fail when `must_fail`;
//! a failure is accepted when `can_fail`), and `expected` must serialize to
//! `canonical` (or `raw`). Serialization tests: `expected` must serialize
//! to `canonical`, or fail when `must_fail`. A value that the `sf` types
//! cannot hold (an invalid key or token, a Decimal out of range) counts as
//! a serialization failure.
//!
//! The suite writes Decimals as JSON numbers whose decimal digits are the
//! value; this harness reads them as text and rounds them to thousandths
//! (half to even, RFC 9651 §4.1.5), since `sf::Decimal` holds thousandths.

// Helpers of a test harness reading trusted test files.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::fs;
use std::path::Path;

use hypertxt_core::sf::{
    BareItem, Decimal, Dictionary, InnerList, Item, Key, List, ListEntry, Parameters, Token,
};

/// A JSON value (RFC 8259), with numbers kept as their text.
#[derive(Clone, Debug)]
enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(s) => Some(s),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(a) => Some(a),
            _ => None,
        }
    }

    fn flag(&self, key: &str) -> bool {
        matches!(self.get(key), Some(Json::Bool(true)))
    }
}

/// A small JSON reader for the trusted test files.
struct Reader<'a> {
    s: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn expect(&mut self, b: u8) {
        self.ws();
        assert_eq!(
            self.s[self.i], b,
            "JSON: expected {:?} at {}",
            b as char, self.i
        );
        self.i += 1;
    }

    fn value(&mut self) -> Json {
        self.ws();
        match self.s[self.i] {
            b'{' => {
                self.i += 1;
                let mut members = Vec::new();
                self.ws();
                if self.s[self.i] == b'}' {
                    self.i += 1;
                    return Json::Object(members);
                }
                loop {
                    self.ws();
                    let key = self.string();
                    self.expect(b':');
                    members.push((key, self.value()));
                    self.ws();
                    self.i += 1;
                    if self.s[self.i - 1] == b'}' {
                        return Json::Object(members);
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s[self.i] == b']' {
                    self.i += 1;
                    return Json::Array(items);
                }
                loop {
                    items.push(self.value());
                    self.ws();
                    self.i += 1;
                    if self.s[self.i - 1] == b']' {
                        return Json::Array(items);
                    }
                }
            }
            b'"' => Json::String(self.string()),
            b't' => {
                self.i += 4;
                Json::Bool(true)
            }
            b'f' => {
                self.i += 5;
                Json::Bool(false)
            }
            b'n' => {
                self.i += 4;
                Json::Null
            }
            _ => {
                let start = self.i;
                while self.i < self.s.len()
                    && matches!(
                        self.s[self.i],
                        b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                    )
                {
                    self.i += 1;
                }
                Json::Number(String::from_utf8(self.s[start..self.i].to_vec()).unwrap())
            }
        }
    }

    fn string(&mut self) -> String {
        assert_eq!(self.s[self.i], b'"');
        self.i += 1;
        let mut units: Vec<u16> = Vec::new();
        let mut out = String::new();
        loop {
            let b = self.s[self.i];
            if b != b'\\' || self.s[self.i + 1] != b'u' {
                out.push_str(&String::from_utf16(&units).unwrap());
                units.clear();
            }
            match b {
                b'"' => {
                    self.i += 1;
                    return out;
                }
                b'\\' => {
                    let e = self.s[self.i + 1];
                    self.i += 2;
                    match e {
                        b'u' => {
                            let hex = std::str::from_utf8(&self.s[self.i..self.i + 4]).unwrap();
                            units.push(u16::from_str_radix(hex, 16).unwrap());
                            self.i += 4;
                        }
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        other => out.push(other as char),
                    }
                }
                _ => {
                    let len = match b {
                        0x00..=0x7f => 1,
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        _ => 4,
                    };
                    out.push_str(std::str::from_utf8(&self.s[self.i..self.i + len]).unwrap());
                    self.i += len;
                }
            }
        }
    }
}

fn base32_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u64, 0);
    for c in s.bytes().filter(|&c| c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => panic!("base32: {c}"),
        };
        acc = acc << 5 | u64::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// A JSON number as a Decimal: its decimal digits rounded to thousandths,
/// half to even.
fn decimal(text: &str) -> Option<Decimal> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (int, frac) = digits.split_once('.').unwrap_or((digits, ""));
    let mut frac = frac.to_string();
    while frac.len() < 4 {
        frac.push('0');
    }
    let int: i64 = int.parse().ok()?;
    let mut thousandths = int.checked_mul(1000)? + frac[..3].parse::<i64>().unwrap();
    let rest = &frac[3..];
    let half = format!("5{}", "0".repeat(rest.len() - 1));
    if *rest > *half.as_str() || (rest == half && thousandths % 2 == 1) {
        thousandths += 1;
    }
    Decimal::from_thousandths(if negative { -thousandths } else { thousandths })
}

/// `None` when the `sf` types cannot hold the value.
fn bare_item(json: &Json) -> Option<BareItem> {
    Some(match json {
        Json::Bool(b) => BareItem::Boolean(*b),
        Json::String(s) => BareItem::String(s.clone()),
        Json::Number(n) if n.contains('.') => BareItem::Decimal(decimal(n)?),
        Json::Number(n) => BareItem::Integer(n.parse().ok()?),
        Json::Object(_) => {
            let value = json.get("value").unwrap();
            match json.get("__type").and_then(Json::as_str).unwrap() {
                "token" => BareItem::Token(Token::new(value.as_str().unwrap()).ok()?),
                "binary" => BareItem::ByteSequence(base32_decode(value.as_str().unwrap())),
                "date" => match value {
                    Json::Number(n) => BareItem::Date(n.parse().ok()?),
                    _ => return None,
                },
                "displaystring" => BareItem::DisplayString(value.as_str().unwrap().to_string()),
                other => panic!("unknown __type {other}"),
            }
        }
        _ => panic!("unexpected bare item {json:?}"),
    })
}

fn params(json: &Json) -> Option<Parameters> {
    let mut params = Parameters::new();
    for pair in json.as_array().unwrap() {
        let pair = pair.as_array().unwrap();
        params.insert(
            Key::new(pair[0].as_str().unwrap()).ok()?,
            bare_item(&pair[1])?,
        );
    }
    Some(params)
}

fn item(json: &Json) -> Option<Item> {
    let pair = json.as_array().unwrap();
    Some(Item {
        bare_item: bare_item(&pair[0])?,
        params: params(&pair[1])?,
    })
}

fn entry(json: &Json) -> Option<ListEntry> {
    let pair = json.as_array().unwrap();
    match &pair[0] {
        Json::Array(items) => Some(ListEntry::InnerList(InnerList {
            items: items.iter().map(item).collect::<Option<_>>()?,
            params: params(&pair[1])?,
        })),
        _ => item(json).map(ListEntry::Item),
    }
}

/// A parsed or expected field value.
#[derive(Debug, PartialEq)]
enum Field {
    Item(Item),
    List(List),
    Dictionary(Dictionary),
}

impl Field {
    fn from_json(kind: &str, json: &Json) -> Option<Field> {
        Some(match kind {
            "item" => Field::Item(item(json)?),
            "list" => Field::List(List(
                json.as_array()
                    .unwrap()
                    .iter()
                    .map(entry)
                    .collect::<Option<_>>()?,
            )),
            "dictionary" => {
                let mut dict = Dictionary::new();
                for pair in json.as_array().unwrap() {
                    let pair = pair.as_array().unwrap();
                    dict.insert(Key::new(pair[0].as_str().unwrap()).ok()?, entry(&pair[1])?);
                }
                Field::Dictionary(dict)
            }
            other => panic!("unknown header_type {other}"),
        })
    }

    fn parse(kind: &str, lines: &[&[u8]]) -> Result<Field, hypertxt_core::sf::ParseError> {
        Ok(match kind {
            "item" => Field::Item(Item::parse_lines(lines)?),
            "list" => Field::List(List::parse_lines(lines)?),
            _ => Field::Dictionary(Dictionary::parse_lines(lines)?),
        })
    }

    /// The canonical form as the suite writes it: no element for an empty
    /// List or Dictionary.
    fn serialize(&self) -> Result<Vec<String>, hypertxt_core::sf::SerializeError> {
        let s = match self {
            Field::Item(i) => i.serialize()?,
            Field::List(l) => l.serialize()?,
            Field::Dictionary(d) => d.serialize()?,
        };
        Ok(if s.is_empty() { vec![] } else { vec![s] })
    }
}

fn strings(json: &Json) -> Vec<String> {
    json.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

fn run_file(path: &Path) -> usize {
    let text = fs::read(path).unwrap();
    let tests = Reader { s: &text, i: 0 }.value();
    let mut count = 0;
    for test in tests.as_array().unwrap() {
        let name = format!(
            "{}: {}",
            path.display(),
            test.get("name").and_then(Json::as_str).unwrap()
        );
        let kind = test.get("header_type").and_then(Json::as_str).unwrap();
        let must_fail = test.flag("must_fail");
        let can_fail = test.flag("can_fail");
        if let Some(raw) = test.get("raw") {
            let raw = strings(raw);
            let lines: Vec<&[u8]> = raw.iter().map(|s| s.as_bytes()).collect();
            match Field::parse(kind, &lines) {
                Err(_) if must_fail => {}
                Err(e) if can_fail => eprintln!("{name}: allowed failure: {e}"),
                Err(e) => panic!("{name}: {e}"),
                Ok(parsed) => {
                    assert!(!must_fail, "{name}: parsed {parsed:?}");
                    let expected = Field::from_json(kind, test.get("expected").unwrap()).unwrap();
                    assert_eq!(parsed, expected, "{name}");
                    let canonical = test.get("canonical").map(strings).unwrap_or(raw);
                    assert_eq!(parsed.serialize().unwrap(), canonical, "{name}");
                }
            }
        } else {
            let field = Field::from_json(kind, test.get("expected").unwrap());
            match field.map(|f| f.serialize()) {
                None | Some(Err(_)) => assert!(must_fail, "{name}: failed to serialize"),
                Some(Ok(s)) => {
                    assert!(!must_fail, "{name}: serialized to {s:?}");
                    assert_eq!(s, strings(test.get("canonical").unwrap()), "{name}");
                }
            }
        }
        count += 1;
    }
    count
}

#[test]
fn structured_field_tests() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/structured-field-tests");
    let mut files: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .chain(fs::read_dir(dir.join("serialisation-tests")).unwrap())
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    let total: usize = files.iter().map(|p| run_file(p)).sum();
    assert_eq!(files.len(), 24);
    assert!(total > 2000, "{total} tests");
}
