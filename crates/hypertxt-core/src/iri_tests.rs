use alloc::string::ToString;

use super::*;

fn iri(text: &str) -> Iri {
    match Iri::parse(text.as_bytes()) {
        Ok(iri) => iri,
        Err(err) => panic!("{text:?}: {err}"),
    }
}

fn uri(text: &str) -> Reference {
    match Reference::parse(text.as_bytes()) {
        Ok(uri) => uri,
        Err(err) => panic!("{text:?}: {err}"),
    }
}

#[test]
fn maps_non_ascii_characters_to_utf8_percent_encodings() {
    // RFC 3987 §3.1, the example of step 2.
    let i = iri("http://r\u{e9}sum\u{e9}.example.org");
    assert_eq!(
        i.to_uri().to_string(),
        "http://r%C3%A9sum%C3%A9.example.org"
    );
    let i = iri("https://example.com/\u{10300}/\u{3c0}?\u{e000}#\u{1f600}");
    assert_eq!(
        i.to_uri().to_string(),
        "https://example.com/%F0%90%8C%80/%CF%80?%EE%80%80#%F0%9F%98%80"
    );
    // Encodings already present stay as written.
    assert_eq!(iri("/a%2fb%c3%a9").to_uri().to_string(), "/a%2fb%c3%a9");
}

#[test]
fn keeps_the_components_as_written() {
    let i = iri("HTTP://us\u{e9}r@h\u{f4}te.example:8080/p\u{e2}th?q\u{fc}=1#fr\u{e4}g");
    assert_eq!(i.scheme(), Some("http"));
    assert_eq!(i.userinfo(), Some("us\u{e9}r"));
    assert_eq!(i.host(), Some("h\u{f4}te.example"));
    assert_eq!(i.port(), Some("8080"));
    assert_eq!(i.port_u16(), Some(8080));
    assert_eq!(i.path(), "/p\u{e2}th");
    assert_eq!(i.query(), Some("q\u{fc}=1"));
    assert_eq!(i.fragment(), Some("fr\u{e4}g"));
    assert!(!i.is_absolute());
    assert!(!i.is_relative());
    assert_eq!(
        i.to_string(),
        "http://us\u{e9}r@h\u{f4}te.example:8080/p\u{e2}th?q\u{fc}=1#fr\u{e4}g"
    );
    assert_eq!(
        alloc::format!("{i:?}"),
        "\"http://<redacted>@h\u{f4}te.example:8080/p\u{e2}th?q\u{fc}=1#fr\u{e4}g\""
    );
    let r = iri("../\u{3c0}");
    assert!(r.is_relative());
    assert!(!r.has_authority());
    assert_eq!(iri("p").host(), None);
    let v6 = iri("http://[::1]:80/\u{3c0}");
    assert_eq!(v6.host(), Some("[::1]"));
    assert_eq!(v6.port(), Some("80"));
}

#[test]
fn refuses_what_an_iri_cannot_hold() {
    for bad in [
        // Not allowed in a URI either.
        "http://a b/",
        "http://example.com/<x>",
        "http://example.com/%zz",
        // Non-ASCII where only ASCII goes.
        "h\u{e9}ttp://example.com/",
        "http://example.com:8\u{e9}/",
        "http://[::\u{e9}]/",
        // C1 controls, noncharacters, specials, private use outside the
        // query, bidirectional formatting characters (§4.1).
        "/\u{85}",
        "/\u{fdd0}",
        "/\u{fffe}",
        "/\u{fff9}",
        "/\u{1fffe}",
        "/\u{e0001}",
        "/\u{e000}",
        "#\u{f0000}",
        "/a\u{200e}b",
        "/a\u{202e}b",
        "?a\u{202a}b",
    ] {
        assert!(Iri::parse(bad.as_bytes()).is_err(), "{bad:?}");
    }
    assert!(Iri::parse(b"/\xff").is_err());
    // Private use is allowed in the query (`iprivate`).
    assert!(Iri::parse("?\u{e000}\u{f0000}\u{10fffd}".as_bytes()).is_ok());
    // The last characters of `ucschar`.
    assert!(Iri::parse("/\u{dfffd}\u{e1000}\u{efffd}".as_bytes()).is_ok());
}

#[test]
fn converts_uris_back_to_iris() {
    // RFC 3987 §3.2, the examples.
    let i = Iri::from_uri(&uri("http://www.example.org/D%C3%BCrst"));
    assert_eq!(i.to_string(), "http://www.example.org/D\u{fc}rst");
    let i = Iri::from_uri(&uri("http://www.example.org/D%FCrst"));
    assert_eq!(i.to_string(), "http://www.example.org/D%FCrst");
    let i = Iri::from_uri(&uri("http://xn--99zt52a.example.org/%e2%80%ae"));
    assert_eq!(i.to_string(), "http://xn--99zt52a.example.org/%e2%80%ae");
    // ASCII encodings, overlong forms, surrogates and truncated
    // sequences stay encoded; private use is decoded in the query only.
    let i = Iri::from_uri(&uri(
        "/%41%2F%C0%AF%ED%A0%80%E2%98?%EE%80%80%CF%80#%EE%80%80",
    ));
    assert_eq!(
        i.to_string(),
        "/%41%2F%C0%AF%ED%A0%80%E2%98?\u{e000}\u{3c0}#%EE%80%80"
    );
    // The URI comes back up to the case of the decoded encodings.
    let u = uri("http://h%c3%b4te/%c3%a9%2f");
    let i = Iri::from_uri(&u);
    assert_eq!(i.host(), Some("h\u{f4}te"));
    assert_eq!(i.to_uri().to_string(), "http://h%C3%B4te/%C3%A9%2f");
    assert_eq!(*i.as_uri(), i.to_uri());
    assert_eq!(i, iri("http://h\u{f4}te/\u{e9}%2f"));
    assert_eq!(i.to_uri(), iri("http://h\u{f4}te/\u{e9}%2f").to_uri());
    assert!(i.is_equivalent(&Iri::from_uri(&u)));
    // The newer bidirectional controls stay encoded, though an IRI may
    // hold them.
    let i = Iri::from_uri(&uri("/%D8%9C%E2%81%A6%E2%81%A9%CF%80"));
    assert_eq!(i.path(), "/%D8%9C%E2%81%A6%E2%81%A9\u{3c0}");
    assert!(Iri::parse("/\u{61c}\u{2066}".as_bytes()).is_ok());
}

#[test]
fn round_trips_through_uris() {
    for text in [
        "http://\u{e9}x\u{e2}mple.org/\u{1f600}?\u{e000}=\u{3c0}#\u{3c0}",
        "mailto:\u{3c0}@example.com",
        "urn:x:\u{e9}",
        "//h\u{f4}st",
        "",
    ] {
        let i = iri(text);
        assert_eq!(Iri::from_uri(&i.to_uri()), i, "{text:?}");
        assert_eq!(i.to_string(), text);
    }
}

#[test]
fn resolves_like_uri_references() {
    // RFC 3986 §5.4 with non-ASCII segments.
    let base = iri("http://\u{e1}/b/c/d;p?q");
    for (reference, target) in [
        ("g:h", "g:h"),
        ("\u{3c0}", "http://\u{e1}/b/c/\u{3c0}"),
        ("./\u{3c0}/", "http://\u{e1}/b/c/\u{3c0}/"),
        ("/\u{3c0}", "http://\u{e1}/\u{3c0}"),
        ("//\u{3c0}", "http://\u{3c0}"),
        ("?\u{3c0}", "http://\u{e1}/b/c/d;p?\u{3c0}"),
        ("#\u{3c0}", "http://\u{e1}/b/c/d;p?q#\u{3c0}"),
        ("", "http://\u{e1}/b/c/d;p?q"),
        ("../../../\u{3c0}", "http://\u{e1}/\u{3c0}"),
        ("\u{3c0}/../h", "http://\u{e1}/b/c/h"),
    ] {
        let resolved = iri(reference).resolve(&base).unwrap();
        assert_eq!(resolved.to_string(), target, "{reference:?}");
        // The URI resolves to the mapping of the resolved IRI.
        assert_eq!(resolved.to_uri(), iri(target).to_uri(), "{reference:?}");
    }
    let resolved = iri("..//\u{3c0}").resolve(&iri("x:/a/b")).unwrap();
    assert_eq!(resolved.to_string(), "x:/.//\u{3c0}");
    assert_eq!(resolved.to_uri().to_string(), "x:/.//%CF%80");
    assert!(iri("a").resolve(&iri("/relative")).is_err());
}

#[test]
fn compares_through_normalized_uris() {
    assert!(
        iri("HTTP://Example.COM:80/caf\u{e9}").is_equivalent(&iri("http://example.com/caf%c3%a9"))
    );
    assert!(iri("http://example.com/%7e\u{e9}").is_equivalent(&iri("http://example.com/~%C3%A9")));
    assert!(!iri("http://example.com/\u{e9}").is_equivalent(&iri("http://example.com/e\u{301}")));
    assert_ne!(iri("/\u{e9}"), iri("/%C3%A9"));
    assert_eq!(iri("HTTP:x"), iri("http:x"));
}

#[test]
fn reports_errors() {
    assert_eq!(
        Iri::parse(b"/\xff").unwrap_err().to_string(),
        "IRI is not UTF-8"
    );
    assert_eq!(
        Iri::parse("/\u{85}".as_bytes()).unwrap_err().to_string(),
        "character not allowed in an IRI"
    );
    assert!(
        Iri::parse(b"1:x")
            .unwrap_err()
            .to_string()
            .starts_with("invalid IRI: ")
    );
    assert!("/\u{e9}".parse::<Iri>().is_ok());
    assert!(Iri::try_from("/\u{e9}").is_ok());
    assert_eq!(Iri::from(&uri("/%CF%80")).path(), "/\u{3c0}");
}
