use super::*;
use alloc::string::ToString;
use alloc::vec;

fn elements(value: &[u8]) -> Vec<&[u8]> {
    list(value).collect()
}

#[test]
fn lists_skip_empty_elements_and_whitespace() {
    // RFC 9110 §5.6.1.2: recipients accept and ignore empty elements.
    assert_eq!(elements(b"foo,bar"), [&b"foo"[..], b"bar"]);
    assert_eq!(elements(b"foo ,bar,"), [&b"foo"[..], b"bar"]);
    assert_eq!(
        elements(b"foo , ,bar,charlie"),
        [&b"foo"[..], b"bar", b"charlie"]
    );
    assert_eq!(elements(b""), Vec::<&[u8]>::new());
    assert_eq!(elements(b","), Vec::<&[u8]>::new());
    assert_eq!(elements(b",   ,"), Vec::<&[u8]>::new());
    assert_eq!(elements(b"\tfoo\t"), [&b"foo"[..]]);
}

#[test]
fn lists_respect_quoted_strings() {
    assert_eq!(elements(br#"a="x, y", b"#), [&br#"a="x, y""#[..], b"b"]);
    // An escaped quote does not end the string.
    assert_eq!(elements(br#"a="x\", y", b"#), [&br#"a="x\", y""#[..], b"b"]);
    // An unterminated string runs to the end.
    assert_eq!(elements(br#"a="x, y"#), [&br#"a="x, y"#[..]]);
}

#[test]
fn lists_with_comments() {
    let via = b"1.0 fred, 1.1 p.example.net (Apache, like) , 2 x";
    assert_eq!(
        list_with_comments(via).collect::<Vec<_>>(),
        [
            &b"1.0 fred"[..],
            b"1.1 p.example.net (Apache, like)",
            b"2 x"
        ]
    );
    assert_eq!(list(via).count(), 4);
    // A quote inside a comment is text.
    assert_eq!(list_with_comments(br#"a (", x) , b"#).count(), 2);
    assert_eq!(list(br#"a (", x) , b"#).count(), 1);
}

#[test]
fn trims_ows() {
    assert_eq!(trim_ows(b" \t a b \t"), b"a b");
    assert_eq!(trim_ows(b"   "), b"");
    assert_eq!(trim_ows(b""), b"");
}

#[test]
fn quoted_strings() {
    let mut c = Cursor::new(br#""abc" rest"#);
    assert_eq!(c.quoted_string(), Ok(Some(Cow::Borrowed(&b"abc"[..]))));
    assert_eq!(c.rest(), b" rest");
    // Quoted pairs are unescaped into an owned copy.
    let mut c = Cursor::new(br#""a\"b\\c\d""#);
    let value = c.quoted_string().unwrap().unwrap();
    assert!(matches!(value, Cow::Owned(_)));
    assert_eq!(&*value, br#"a"b\cd"#);
    assert!(c.is_empty());
    // obs-text is allowed; tabs and spaces too.
    let mut c = Cursor::new(b"\"\xe9 \t\"");
    assert_eq!(c.quoted_string().unwrap().unwrap().as_ref(), b"\xe9 \t");
    // Not a quoted string.
    assert_eq!(Cursor::new(b"abc").quoted_string(), Ok(None));
    // Errors consume nothing.
    for bad in [
        &b"\"abc"[..],
        b"\"a\\",
        b"\"a\x01\"",
        b"\"a\\\x7f\"",
        b"\"\x7f\"",
    ] {
        let mut c = Cursor::new(bad);
        assert_eq!(c.quoted_string(), Err(InvalidField), "{bad:?}");
        assert_eq!(c.position(), 0);
    }
}

#[test]
fn comments() {
    let mut c = Cursor::new(b"(a (nested \\) one) b) rest");
    assert_eq!(c.comment(), Ok(Some(&b"(a (nested \\) one) b)"[..])));
    assert_eq!(c.rest(), b" rest");
    assert_eq!(Cursor::new(b"x").comment(), Ok(None));
    assert_eq!(Cursor::new(b"(open").comment(), Err(InvalidField));
    assert_eq!(Cursor::new(b"(a\x00)").comment(), Err(InvalidField));
    let mut deep = vec![b'('; 33];
    deep.extend([b')'; 33]);
    assert_eq!(Cursor::new(&deep).comment(), Err(InvalidField));
    let ok = &deep[1..deep.len() - 1];
    assert_eq!(Cursor::new(ok).comment(), Ok(Some(ok)));
}

#[test]
fn tokens_and_digits() {
    let mut c = Cursor::new(b"text/html");
    assert_eq!(c.token(), Some("text"));
    assert_eq!(c.token(), None);
    assert!(c.eat(b'/'));
    assert!(!c.eat(b'/'));
    assert_eq!(c.token(), Some("html"));
    assert_eq!(c.peek(), None);
    let mut c = Cursor::new(b"0123x");
    assert_eq!(c.digits(), Some(&b"0123"[..]));
    assert_eq!(c.digits(), None);
    assert_eq!(c.token_or_quoted(), Ok(Some(Cow::Borrowed(&b"x"[..]))));
}

#[test]
fn parameters() {
    let mut c = Cursor::new(br#"; Charset="UTF-8" ;;q=0.5;  a=b ;"#);
    let params = c.parameters().unwrap();
    assert!(c.is_empty());
    assert_eq!(params.len(), 3);
    assert!(params.get("CHARSET").unwrap().eq_ignore_ascii_case("utf-8"));
    assert_eq!(params.get("charset").unwrap().to_str(), Some("UTF-8"));
    assert_eq!(params.get("q").unwrap().as_bytes(), b"0.5");
    let names: Vec<&str> = params.iter().map(|(n, _)| n).collect();
    assert_eq!(names, ["charset", "q", "a"]);
    let mut out = Vec::new();
    params.write_to(&mut out).unwrap();
    assert_eq!(out, b";charset=UTF-8;q=0.5;a=b");

    // Trailing whitespace is left to the caller.
    let mut c = Cursor::new(b";a=b  ");
    assert_eq!(c.parameters().unwrap().len(), 1);
    assert_eq!(c.rest(), b"  ");
    // No parameters.
    let mut c = Cursor::new(b" , x");
    assert!(c.parameters().unwrap().is_empty());
    assert_eq!(c.position(), 0);

    // An empty parameter may be followed by anything; the caller checks it.
    let cases = [
        (&b"; , next"[..], &b", next"[..]),
        (b";a=b; ,x", b",x"),
        (b"; @", b"@"),
        (b";=b", b"=b"),
    ];
    for (text, rest) in cases {
        let mut c = Cursor::new(text);
        assert!(c.parameters().is_ok(), "{text:?}");
        assert_eq!(c.rest(), rest);
    }

    for bad in [&b";a"[..], b";a=", b";a=\"b", b"; a = b", b";a=b c;d"] {
        let mut c = Cursor::new(bad);
        let result = c.parameters();
        // `;a=b c;d` parses `;a=b` and stops before ` c`.
        if bad == b";a=b c;d" {
            assert_eq!(result.unwrap().len(), 1);
            assert_eq!(c.rest(), b" c;d");
            continue;
        }
        assert_eq!(result, Err(InvalidField), "{bad:?}");
        assert_eq!(c.position(), 0);
    }
}

#[test]
fn writes_tokens_or_quoted_strings() {
    let mut out = Vec::new();
    write_token_or_quoted(b"abc", &mut out).unwrap();
    out.push(b' ');
    write_token_or_quoted(br#"a "b"\c"#, &mut out).unwrap();
    out.push(b' ');
    write_token_or_quoted(b"", &mut out).unwrap();
    assert_eq!(out, br#"abc "a \"b\"\\c" """#);
    assert_eq!(write_quoted(b"a\nb", &mut out), Err(InvalidField));
    assert_eq!(out, br#"abc "a \"b\"\\c" """#);
    // Whatever is written parses back.
    let mut c = Cursor::new(&out[4..]);
    assert_eq!(
        c.token_or_quoted().unwrap().unwrap().as_ref(),
        br#"a "b"\c"#
    );
}

#[test]
fn weights() {
    let ok = [
        ("0", 0),
        ("0.", 0),
        ("0.5", 500),
        ("0.05", 50),
        ("0.001", 1),
        ("0.999", 999),
        ("1", 1000),
        ("1.", 1000),
        ("1.000", 1000),
    ];
    for (text, thousandths) in ok {
        let weight = Weight::parse(text.as_bytes()).unwrap();
        assert_eq!(weight.thousandths(), thousandths, "{text}");
    }
    for bad in [
        "", "2", "1.001", "0.1234", "0,5", ".5", "0.5 ", "01", "1.5", "-0",
    ] {
        assert_eq!(Weight::parse(bad.as_bytes()), Err(InvalidField), "{bad}");
    }
    for (thousandths, text) in [
        (0, "0"),
        (1000, "1"),
        (500, "0.5"),
        (50, "0.05"),
        (1, "0.001"),
        (120, "0.12"),
    ] {
        let weight = Weight::from_thousandths(thousandths).unwrap();
        assert_eq!(weight.to_string(), text);
        assert_eq!(Weight::parse(text.as_bytes()), Ok(weight));
    }
    assert_eq!(Weight::from_thousandths(1001), None);
    assert_eq!(Weight::default(), Weight::ONE);
    assert!(Weight::ZERO < Weight::ONE);

    let mut c = Cursor::new(b";q=0.3");
    assert_eq!(
        Weight::from_parameters(&c.parameters().unwrap())
            .unwrap()
            .thousandths(),
        300
    );
    let mut c = Cursor::new(b";level=1");
    assert_eq!(
        Weight::from_parameters(&c.parameters().unwrap()),
        Ok(Weight::ONE)
    );
    let mut c = Cursor::new(b";Q=2");
    assert_eq!(
        Weight::from_parameters(&c.parameters().unwrap()),
        Err(InvalidField)
    );
}

#[test]
fn character_classes() {
    assert!(is_qdtext(b'\t') && is_qdtext(b'!') && is_qdtext(0x80));
    assert!(!is_qdtext(b'"') && !is_qdtext(b'\\') && !is_qdtext(0x7f) && !is_qdtext(0));
    assert!(is_ctext(b'"') && !is_ctext(b'(') && !is_ctext(b')') && !is_ctext(b'\\'));
    assert!(is_quoted_pair_char(b'"') && !is_quoted_pair_char(b'\n'));
    assert!(is_token(b"x-y") && !is_token(b""));
}

#[test]
fn parameters_write_back_checked() {
    let value = |v: &'static [u8]| ParamValue::new(v);
    let mut out = b"x".to_vec();
    let params: Parameters<'_> = [("a b".into(), value(b"v"))].into_iter().collect();
    assert_eq!(params.write_to(&mut out), Err(InvalidField));
    let params: Parameters<'_> = [(String::new(), value(b"v"))].into_iter().collect();
    assert_eq!(params.write_to(&mut out), Err(InvalidField));
    let params: Parameters<'_> = [("a".into(), value(b"v")), ("b".into(), value(b"\x01"))]
        .into_iter()
        .collect();
    assert_eq!(params.write_to(&mut out), Err(InvalidField));
    assert_eq!(out, b"x");
    let debug = alloc::format!("{:?}", value(b"utf-8\xff"));
    assert_eq!(debug, r#""utf-8\xff""#);
}

#[test]
fn list_separators() {
    let text = b"<a,b>; rel=x , ,\t<c>";
    let mut c = Cursor::new(text);
    assert!(!c.list_separator());
    let mut c = Cursor::new(&text[12..]);
    assert!(c.list_separator());
    assert_eq!(c.rest(), b"<c>");
    let mut c = Cursor::new(b"  x");
    assert!(!c.list_separator());
    assert_eq!(c.position(), 0);
}
