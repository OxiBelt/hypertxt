//! Cases from RFC 6266 §5 and from the `tc2231` test cases for
//! `Content-Disposition` user agents (greenbytes), by their names there.

use alloc::string::ToString;

use super::*;

fn filename(input: &str) -> Option<String> {
    ContentDisposition::parse(input.as_bytes())
        .unwrap()
        .filename()
        .map(String::from)
}

#[test]
fn rfc_6266_examples() {
    let cd = ContentDisposition::parse(b"Attachment; filename=example.html").unwrap();
    assert_eq!(cd.disposition(), &DispositionType::Attachment);
    assert_eq!(cd.filename(), Some("example.html"));
    let cd = ContentDisposition::parse(b"INLINE; FILENAME= \"an example.html\"").unwrap();
    assert!(!cd.is_attachment());
    assert_eq!(cd.filename(), Some("an example.html"));
    assert_eq!(
        filename("attachment;\tfilename*= UTF-8''%e2%82%ac%20rates").as_deref(),
        Some("\u{20ac} rates")
    );
    assert_eq!(
        filename("attachment; filename=\"EURO rates\"; filename*=utf-8''%e2%82%ac%20rates")
            .as_deref(),
        Some("\u{20ac} rates")
    );
}

#[test]
fn tc2231_valid() {
    for (input, expected) in [
        ("inline; filename=\"foo.html\"", Some("foo.html")),
        (
            "inline; filename=\"Not an attachment!\"",
            Some("Not an attachment!"),
        ),
        ("attachment; filename=\"f\\oo.html\"", Some("foo.html")),
        (
            "attachment; filename=\"\\\"quoting\\\" tested.html\"",
            Some("\"quoting\" tested.html"),
        ),
        (
            "attachment; filename=\"Here's a semicolon;.html\"",
            Some("Here's a semicolon;.html"),
        ),
        (
            "attachment; foo=\"bar\"; filename=\"foo.html\"",
            Some("foo.html"),
        ),
        (
            "attachment; foo=\"\\\"\\\\\";filename=\"foo.html\"",
            Some("foo.html"),
        ),
        ("attachment; FILENAME=\"foo.html\"", Some("foo.html")),
        ("attachment; filename=foo.html", Some("foo.html")),
        (
            "attachment; filename=\"foo-%41.html\"",
            Some("foo-%41.html"),
        ),
        ("attachment; filename=\"50%.html\"", Some("50%.html")),
        (
            "attachment; filename=\"foo-\u{e4}.html\"",
            Some("foo-\u{e4}.html"),
        ),
        (
            "attachment; filename*=UTF-8''foo-%c3%a4-%e2%82%ac.html",
            Some("foo-\u{e4}-\u{20ac}.html"),
        ),
        (
            "attachment; filename*=iso-8859-1''foo-%E4.html",
            Some("foo-\u{e4}.html"),
        ),
        (
            "attachment; filename*=UTF-8''A-%2541.html",
            Some("A-%41.html"),
        ),
        (
            "attachment; filename*=UTF-8'de'foo-%c3%a4.html",
            Some("foo-\u{e4}.html"),
        ),
        ("attachment; filename*=\"UTF-8''foo-%c3%a4.html\"", None),
        (
            "attachment; filename*=UTF-8''foo-%c3%a4.html; filename=\"foo-ae.html\"",
            Some("foo-\u{e4}.html"),
        ),
        (
            "attachment; filename*=UTF-8''foo-%a4.html; filename=\"foo-ae.html\"",
            Some("foo-ae.html"),
        ),
        (
            "attachment; filename*=x-whatever''foo.html; filename=\"fallback.html\"",
            Some("fallback.html"),
        ),
        ("attachment", None),
        ("attachment; example=\"filename=example.txt\"", None),
    ] {
        assert_eq!(filename(input).as_deref(), expected, "{input}");
    }
    // ISO-8859-1 octets in a quoted string.
    let cd = ContentDisposition::parse(b"attachment; filename=\"foo-\xe4.html\"").unwrap();
    assert_eq!(cd.filename(), Some("foo-\u{e4}.html"));
    let cd = ContentDisposition::parse(b"xmixed; filename=foo.html").unwrap();
    assert_eq!(
        cd.disposition(),
        &DispositionType::from_token("XMixed").unwrap()
    );
    assert_eq!(cd.disposition().as_str(), "xmixed");
    assert!(cd.is_attachment());
}

#[test]
fn tc2231_invalid() {
    for input in [
        "\"inline\"",
        "attachment; filename=foo,bar.html",
        "attachment; filename=foo.html ;",
        "attachment; ;filename=foo",
        "attachment; filename=foo bar.html",
        "attachment; filename=\"foo.html\".txt",
        "attachment; filename=\"bar",
        "attachment; filename=foo\"bar;baz\"qux",
        "attachment; filename=foo.html, attachment; filename=bar.html",
        "filename=foo.html",
        "x=y; filename=foo.html",
        "\"foo; filename=bar;baz\"; filename=qux",
        "attachment; filename=\"foo.html\"; filename=\"bar.html\"",
        "attachment; filename=\"foo.html\"; FILENAME=\"bar.html\"",
        "attachment; filename",
        "attachment filename=bar",
        "attachment; filename=\"a\x01b\"",
        "",
    ] {
        assert!(
            ContentDisposition::parse(input.as_bytes()).is_err(),
            "{input}"
        );
    }
}

#[test]
fn safe_filename_strips_paths_controls_and_special_names() {
    let safe = |input: &str| {
        ContentDisposition::parse(input.as_bytes())
            .unwrap()
            .safe_filename()
    };
    assert_eq!(
        safe("attachment; filename=\"/etc/passwd\"").as_deref(),
        Some("passwd")
    );
    assert_eq!(
        safe("attachment; filename=\"\\\\foo.html\"").as_deref(),
        Some("foo.html")
    );
    assert_eq!(
        safe("attachment; filename=\"C:\\\\a\\\\..\\\\b.txt\"").as_deref(),
        Some("b.txt")
    );
    assert_eq!(
        safe("attachment; filename*=UTF-8''..%2F..%2Fx").as_deref(),
        Some("x")
    );
    assert_eq!(
        safe("attachment; filename*=UTF-8''%20a%00b%7F%C2%85c%09%20").as_deref(),
        Some("abc")
    );
    assert_eq!(
        safe("attachment; filename=\"C:foo\"").as_deref(),
        Some("C_foo")
    );
    assert_eq!(
        safe("attachment; filename=\"a.txt:stream|x\"").as_deref(),
        Some("a.txt_stream_x")
    );
    assert_eq!(
        safe("attachment; filename*=UTF-8''x%EF%BC%8F..%E2%88%95y").as_deref(),
        Some("x_.._y")
    );
    assert_eq!(
        safe("attachment; filename*=UTF-8''%E2%80%AEgpj.exe").as_deref(),
        Some("gpj.exe")
    );
    assert_eq!(
        safe("attachment; filename*=UTF-8''%EF%BB%BF..%E2%80%8B").as_deref(),
        None
    );
    assert_eq!(safe("attachment; filename*=UTF-8''..%00").as_deref(), None);
    assert_eq!(
        safe("attachment; filename=\"report.txt. . \"").as_deref(),
        Some("report.txt")
    );
    assert_eq!(
        safe("attachment; filename=\".hidden\"").as_deref(),
        Some(".hidden")
    );
    for special in [
        "\"\"", "\"..\"", "\"...\"", "\". .\"", "\"a/..\"", "\"~\"", "\" \"", "\"dir/\"",
    ] {
        assert_eq!(
            safe(&["attachment; filename=", special].concat()),
            None,
            "{special}"
        );
    }
}

#[test]
fn builds_and_serializes() {
    let cd = ContentDisposition::attachment().with_filename("report \"Q1\".pdf");
    assert_eq!(
        cd.to_string(),
        "attachment; filename=\"report \\\"Q1\\\".pdf\""
    );
    let cd = ContentDisposition::inline().with_filename("\u{20ac} rates");
    let text = cd.to_string();
    assert_eq!(
        text,
        "inline; filename=\"_ rates\"; filename*=UTF-8''%E2%82%AC%20rates"
    );
    let back = ContentDisposition::parse(text.as_bytes()).unwrap();
    assert_eq!(back, cd);
    assert_eq!(back.to_header_value(), text.as_str());
    let cd = cd.with_filename("plain.txt");
    assert_eq!(cd.to_string(), "inline; filename=\"plain.txt\"");
    let cd = ContentDisposition::attachment()
        .with_param("Creation-Date", "Wed, 12 Feb 1997 16:29:51 -0500")
        .unwrap()
        .with_param("title*", "\u{e9}t\u{e9}")
        .unwrap();
    assert_eq!(
        cd.to_string(),
        "attachment; creation-date=\"Wed, 12 Feb 1997 16:29:51 -0500\"; title*=UTF-8''%C3%A9t%C3%A9"
    );
    assert!(
        ContentDisposition::attachment()
            .with_param("a b", "x")
            .is_err()
    );
    assert!(
        ContentDisposition::attachment()
            .with_param("x", "\u{e9}")
            .is_err()
    );
    assert!(
        ContentDisposition::attachment()
            .with_param("x", "a\nb")
            .is_err()
    );
}
