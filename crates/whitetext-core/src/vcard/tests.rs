use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use super::fixtures::*;
use super::*;

fn parse(text: &str) -> Result<VCard, ParseError> {
    VCard::parse(text.as_bytes(), &Limits::DEFAULT)
}

fn kind(text: &str) -> ParseErrorKind {
    parse(text).unwrap_err().kind()
}

/// Writes `card` and reads it back.
fn round_trip(card: &VCard) {
    let text = card.to_text().unwrap();
    assert!(text.split("\r\n").all(|line| line.len() <= 75), "{text}");
    assert_eq!(parse(&text).as_ref(), Ok(card));
}

#[test]
fn rfc_6350_example() {
    let card = parse(RFC_6350_AUTHOR).unwrap();
    assert_eq!(card.version(), Some(Version::V4));
    assert_eq!(card.version_value(), Some("4.0"));
    assert_eq!(card.properties.len(), 17);
    assert_eq!(card.property("FN").unwrap().text(), "Simon Perreault");
    let n = card.property("n").unwrap().structured();
    assert_eq!(
        n,
        [
            vec!["Perreault"],
            vec!["Simon"],
            vec![""],
            vec![""],
            vec!["ing. jr", "M.Sc."],
        ]
    );
    let adr = card.property("ADR").unwrap();
    assert!(adr.has_type("WORK"));
    assert_eq!(
        adr.structured().concat(),
        [
            "",
            "Suite D2-630",
            "2875 Laurier",
            "Quebec",
            "QC",
            "G1V 2M2",
            "Canada"
        ]
    );
    let tels: Vec<_> = card.properties_named("TEL").collect();
    assert_eq!(tels.len(), 2);
    assert!(tels[0].has_type("voice") && !tels[0].has_type("cell"));
    assert_eq!(tels[0].parameter("type").unwrap().values, ["work,voice"]);
    assert_eq!(tels[0].parameter_value("PREF"), Some("1"));
    assert_eq!(tels[0].value, "tel:+1-418-656-9254;ext=102");
    assert!(tels[1].has_type("video"));
    assert_eq!(
        card.property("KEY").unwrap().value,
        "http://www.viagenie.ca/simon.perreault/simon.asc"
    );
    round_trip(&card);
}

#[test]
fn rfc_2426_examples() {
    let cards = VCard::parse_all(RFC_2426_AUTHORS.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(cards.len(), 2);
    assert!(cards.iter().all(|c| c.version() == Some(Version::V3)));
    let adr = cards[0].property("ADR").unwrap();
    assert!(adr.has_type("postal") && adr.has_type("PARCEL"));
    assert_eq!(
        adr.value,
        ";;6544 Battleford Drive;Raleigh;NC;27613-3502;U.S.A."
    );
    let email = cards[0].property("EMAIL").unwrap();
    assert!(email.has_type("pref") && email.has_type("internet"));
    assert_eq!(
        cards[1].property("ADR").unwrap().structured()[5],
        [" 94043"]
    );
    // A stream of two is not one vCard.
    assert_eq!(kind(RFC_2426_AUTHORS), ParseErrorKind::Structure);
    for card in &cards {
        round_trip(card);
    }
    let put = parse(RFC_6352_PUT).unwrap();
    assert_eq!(put.property("UID").unwrap().value, "1234-5678-9000-1");
    assert_eq!(put.property("NOTE").unwrap().text(), "Example VCard.");
    round_trip(&put);
}

#[test]
fn groups() {
    let text = "BEGIN:VCARD\nVERSION:4.0\nFN:A\nitem1.EMAIL;TYPE=work:a@example.com\n\
        item1.X-ABLabel:Work\nX-ABC-1.TEL:1\nEMAIL:b@example.com\nEND:VCARD\n";
    let card = parse(text).unwrap();
    let email = card.property("EMAIL").unwrap();
    assert_eq!(email.group.as_deref(), Some("item1"));
    assert!(email.is_named("email") && email.is_named("ITEM1.EMAIL"));
    assert!(!email.is_named("item2.EMAIL") && !email.is_named("TEL"));
    assert_eq!(card.properties_named("EMAIL").count(), 2);
    assert_eq!(card.properties_named("item1.EMAIL").count(), 1);
    assert_eq!(card.properties_named("X-ABC.TEL").count(), 0);
    assert_eq!(card.properties_named("x-abc-1.tel").count(), 1);
    assert_eq!(card.property("X-ABLABEL").unwrap().text(), "Work");
    round_trip(&card);
    assert!(
        card.to_text()
            .unwrap()
            .contains("\r\nitem1.EMAIL;TYPE=work:")
    );
    // A group before BEGIN and END (RFC 2426 §4) is ignored.
    let grouped = "g.BEGIN:VCARD\nVERSION:3.0\nFN:A\ng.END:VCARD\n";
    assert_eq!(parse(grouped).unwrap().properties.len(), 2);
}

#[test]
fn text_values() {
    let text = "a\\b;c,d\r\ne\nf";
    let escaped = escape_text(text);
    assert_eq!(escaped, "a\\\\b\\;c\\,d\\ne\\nf");
    assert_eq!(unescape_text(&escaped), "a\\b;c,d\ne\nf");
    let property = Property::text_property("note", text);
    assert_eq!(property.name, "NOTE");
    assert_eq!(property.text(), "a\\b;c,d\ne\nf");
    let nickname = Property::new("NICKNAME", "Jim,Jimmie,J\\,R");
    assert_eq!(nickname.list(), ["Jim", "Jimmie", "J,R"]);
    assert_eq!(split_structured("a\\;b;c\\\\;"), ["a\\;b", "c\\\\", ""]);
    let n = structured_value(&[
        &["Stevenson"],
        &["John"],
        &["Philip", "Paul"],
        &["Dr."],
        &["Jr.", "M.D."],
    ]);
    assert_eq!(n, "Stevenson;John;Philip,Paul;Dr.;Jr.,M.D.");
    let odd = structured_value(&[&["a;b"], &["c,d"], &[]]);
    assert_eq!(
        Property::new("N", odd).structured(),
        [vec!["a;b"], vec!["c,d"], vec![""]]
    );
    // Non-ASCII is kept and never split inside a character.
    let name = "Ünïcödé;名前,テスト";
    assert_eq!(split_structured(name), ["Ünïcödé", "名前,テスト"]);
    assert_eq!(split_list("名前,テスト"), ["名前", "テスト"]);
}

#[test]
fn built_vcards_and_parameters() {
    let card = VCard::new(Version::V4)
        .with_property(Property::text_property("FN", "Jane Doe"))
        .with_property(
            Property::new("EMAIL", "jane@example.com")
                .with_group("home")
                .with_parameter(Parameter::new("type", "INTERNET"))
                .with_parameter(Parameter {
                    name: String::from("X-LABEL"),
                    values: vec![String::from("a\"b;c"), String::from("^")],
                }),
        )
        .with_property(Property::text_property("NOTE", &"x".repeat(300)));
    let text = card.to_text().unwrap();
    assert!(text.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Jane Doe\r\n"));
    assert!(text.contains("home.EMAIL;TYPE=INTERNET;X-LABEL=\"a^'b;c\",^^:"));
    assert!(text.ends_with("END:VCARD\r\n"));
    round_trip(&card);
    for bad in [
        Property::new("BEGIN", "VCARD"),
        Property::new("X_Y", "1"),
        Property::new("", "1"),
        Property::new("FN", "1").with_group("a.b"),
        Property::new("FN", "1").with_parameter(Parameter::new("A B", "1")),
    ] {
        let card = VCard::new(Version::V4).with_property(bad);
        assert_eq!(card.to_text(), Err(InvalidName));
    }
    assert_eq!(Version::from_value(" 3.0"), Some(Version::V3));
    assert_eq!(Version::from_value("2.1"), None);
    assert_eq!(Version::V4.to_string(), "4.0");
}

#[test]
fn versions_and_parameter_escapes() {
    // RFC 6868 escapes are decoded in vCard 4.0 only, wherever VERSION is.
    let v4 = parse("BEGIN:VCARD\nNOTE;X=a^nb^'c^^:x\nVERSION:4.0\nEND:VCARD\n").unwrap();
    assert_eq!(v4.properties[0].parameters[0].value(), "a\nb\"c^");
    round_trip(&v4);
    for version in ["3.0", "2.1", "5.0"] {
        let text =
            alloc::format!("BEGIN:VCARD\nNOTE;X=a^nb^'c^^:x\nVERSION:{version}\nEND:VCARD\n");
        let card = parse(&text).unwrap();
        assert_eq!(card.properties[0].parameters[0].value(), "a^nb^'c^^");
        assert!(card.to_text().unwrap().contains("NOTE;X=a^nb^'c^^:x\r\n"));
        round_trip(&card);
    }
    // vCard 3.0 cannot write line breaks and double quotes in parameter
    // values; they are left out.
    let quoted = VCard::new(Version::V3)
        .with_property(Property::new("NOTE", "x").with_parameter(Parameter::new("X", "a\"b\nc;^")));
    assert!(quoted.to_text().unwrap().contains("NOTE;X=\"abc;^\":x\r\n"));
    // Only a VERSION without a group counts.
    let grouped = "BEGIN:VCARD\nx.VERSION:4.0\nVERSION:3.0\nEND:VCARD\n";
    let card = parse(grouped).unwrap();
    assert_eq!(
        (card.version(), card.version_value()),
        (Some(Version::V3), Some("3.0"))
    );
    let only_grouped = "BEGIN:VCARD\nx.VERSION:4.0\nFN:a\nEND:VCARD\n";
    assert_eq!(kind(only_grouped), ParseErrorKind::Structure);
    // Other versions parse, but are not interpreted.
    let old = parse("BEGIN:VCARD\nVERSION:2.1\nFN:a\nEND:VCARD\n").unwrap();
    assert_eq!((old.version(), old.version_value()), (None, Some("2.1")));
}

#[test]
fn control_characters_in_written_values() {
    // Line breaks are escaped and other control characters left out, so
    // a value cannot add lines.
    let card = VCard::new(Version::V4).with_property(Property::new(
        "NOTE",
        "x\r\nEND:VCARD\rBEGIN:VCARD\ny\u{1}z\tw",
    ));
    let text = card.to_text().unwrap();
    assert!(
        text.contains("NOTE:x\\nEND:VCARD\\nBEGIN:VCARD\\nyz\tw\r\n"),
        "{text}"
    );
    let back = parse(&text).unwrap();
    assert_eq!(back.properties.len(), 2);
    assert_eq!(
        back.properties[1].text(),
        "x\nEND:VCARD\nBEGIN:VCARD\nyz\tw"
    );
}

#[test]
fn refusals() {
    for (text, expected) in [
        ("", ParseErrorKind::Structure),
        ("FN:A\n", ParseErrorKind::Structure),
        ("BEGIN:VCARD\nFN:A\nEND:VCARD\n", ParseErrorKind::Structure),
        (
            "BEGIN:VCARD\nVERSION:3.0\nVERSION:4.0\nEND:VCARD\n",
            ParseErrorKind::Structure,
        ),
        (
            "BEGIN:VCARD\nVERSION:\nEND:VCARD\n",
            ParseErrorKind::Structure,
        ),
        ("BEGIN:VCARD\nVERSION:4.0\n", ParseErrorKind::Unbalanced),
        ("END:VCARD\n", ParseErrorKind::Unbalanced),
        (
            "BEGIN:VCARD\nVERSION:4.0\nEND:VCALENDAR\n",
            ParseErrorKind::Unbalanced,
        ),
        // vCard 2.1 agents nest; nothing else may be inside.
        (
            "BEGIN:VCARD\nVERSION:2.1\nAGENT:\nBEGIN:VCARD\nVERSION:2.1\nEND:VCARD\nEND:VCARD\n",
            ParseErrorKind::Structure,
        ),
        (
            "BEGIN:VCARD\nVERSION:4.0\nBEGIN:VEVENT\nEND:VEVENT\nEND:VCARD\n",
            ParseErrorKind::Structure,
        ),
        (
            "BEGIN:VCALENDAR\nEND:VCALENDAR\n",
            ParseErrorKind::Structure,
        ),
        ("BEGIN;X=1:VCARD\n", ParseErrorKind::Syntax),
        (
            "BEGIN:VCARD\nVERSION:3.0\nTEL;WORK:1\nEND:VCARD\n",
            ParseErrorKind::Syntax,
        ),
        (
            "BEGIN:VCARD\nVERSION:3.0\n.FN:1\nEND:VCARD\n",
            ParseErrorKind::Syntax,
        ),
        (
            "BEGIN:VCARD\nVERSION:3.0\nFN\nEND:VCARD\n",
            ParseErrorKind::Syntax,
        ),
        (
            "BEGIN:VCARD\nVERSION:3.0\nFN:a\u{1}\nEND:VCARD\n",
            ParseErrorKind::InvalidChar,
        ),
    ] {
        assert_eq!(kind(text), expected, "{text:?}");
    }
    assert_eq!(
        VCard::parse(b"BEGIN:VCARD\nFN:\xff\nEND:VCARD\n", &Limits::DEFAULT)
            .unwrap_err()
            .kind(),
        ParseErrorKind::Encoding
    );
    // The vCard 3.0 AGENT value stays text.
    let agent = "BEGIN:VCARD\nVERSION:3.0\nFN:A\n\
        AGENT:BEGIN:VCARD\\nFN:Joe Friday\\nTEL:+1-919-555-7878\\n\n \
        TITLE:Area Administrator\\, Assistant\\n EMAIL\\;TYPE=INTERN\\n\n \
        ET:jfriday@host.com\\nEND:VCARD\\n\nEND:VCARD\n";
    let card = parse(agent).unwrap();
    let inner = card.property("AGENT").unwrap().text();
    assert!(inner.starts_with("BEGIN:VCARD\nFN:Joe Friday\n"), "{inner}");
}

#[test]
fn hostile_inputs_finish() {
    // A long line, folded many times, with multi-byte characters.
    let mut long = String::from("BEGIN:VCARD\r\nVERSION:4.0\r\nNOTE:");
    for _ in 0..100_000 {
        long.push_str("é\r\n ");
    }
    long.push_str("x\r\nEND:VCARD\r\n");
    let card = parse(&long).unwrap();
    assert_eq!(
        card.property("NOTE").unwrap().value.chars().count(),
        100_001
    );
    // A fold inside a UTF-8 sequence is restored.
    let split = b"BEGIN:VCARD\r\nVERSION:4.0\r\nFN:\xc3\r\n \xa9\r\nEND:VCARD\r\n";
    let card = VCard::parse(split, &Limits::DEFAULT).unwrap();
    assert_eq!(card.property("FN").unwrap().value, "é");
    // Too many parameters, parameter values and lines.
    let params = alloc::format!(
        "BEGIN:VCARD\nVERSION:4.0\nFN{}:a\nEND:VCARD\n",
        ";X=1".repeat(10_000)
    );
    assert_eq!(kind(&params), ParseErrorKind::Limit);
    let values = alloc::format!(
        "BEGIN:VCARD\nVERSION:4.0\nFN;X={}:a\nEND:VCARD\n",
        "1,".repeat(10_000)
    );
    assert_eq!(kind(&values), ParseErrorKind::Limit);
    let lines = "BEGIN:VCARD\nVERSION:4.0\nFN:a\nEND:VCARD\n".repeat(30_000);
    let error = VCard::parse_all(lines.as_bytes(), &Limits::DEFAULT).unwrap_err();
    assert_eq!(error.kind(), ParseErrorKind::Limit);
    // Deep nesting is refused at the first inner BEGIN.
    let deep = "BEGIN:VCARD\n".repeat(50_000);
    let error = parse(&deep).unwrap_err();
    assert_eq!((error.kind(), error.line()), (ParseErrorKind::Structure, 2));
    // An unterminated quote, and a huge group.
    let quote = "BEGIN:VCARD\nVERSION:4.0\nFN;X=\"abc:d\nEND:VCARD\n";
    assert_eq!(kind(quote), ParseErrorKind::Syntax);
    let group = alloc::format!(
        "BEGIN:VCARD\nVERSION:4.0\n{}.FN:a\nEND:VCARD\n",
        "g".repeat(200_000)
    );
    assert_eq!(parse(&group).unwrap().properties[1].name, "FN");
}
