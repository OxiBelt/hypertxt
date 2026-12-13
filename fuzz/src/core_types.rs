//! `core_types`: the parsers of `whitetext-core`.
//!
//! The whole input is given to every parser. Whatever a parser accepts must
//! read back through `as_str`, `as_bytes` or `Display` as the input (or its
//! documented normal form) and parse again to an equal value.

use whitetext_core::{
    Authority, HeaderName, HeaderValue, Method, PathAndQuery, Scheme, StatusCode, Uri,
};

/// The `core_types` fuzz target.
pub fn core_types(data: &[u8]) {
    method(data);
    status(data);
    scheme(data);
    authority(data);
    path_and_query(data);
    uri(data);
    header_name(data);
    header_value(data);
}

fn method(data: &[u8]) {
    let Ok(method) = Method::from_bytes(data) else {
        return;
    };
    // Method names are case-sensitive and kept as sent.
    assert_eq!(method.as_str().as_bytes(), data);
    assert_eq!(method.to_string(), method.as_str());
    assert_eq!(Method::from_bytes(method.as_str().as_bytes()), Ok(method));
}

fn status(data: &[u8]) {
    if let Ok(code) = StatusCode::from_bytes(data) {
        assert_eq!(&code.as_digits()[..], data);
        assert!((100..=999).contains(&code.as_u16()));
        assert_eq!(StatusCode::from_u16(code.as_u16()), Ok(code));
        assert!(
            code.to_string()
                .starts_with(core::str::from_utf8(data).unwrap())
        );
    }
    if let [a, b, ..] = *data {
        let n = u16::from_be_bytes([a, b]);
        assert_eq!(StatusCode::from_u16(n).is_ok(), (100..=999).contains(&n));
    }
}

fn scheme(data: &[u8]) {
    let Ok(scheme) = Scheme::from_bytes(data) else {
        return;
    };
    assert_eq!(scheme.as_str().as_bytes(), data.to_ascii_lowercase());
    assert_eq!(scheme.to_string(), scheme.as_str());
    assert_eq!(Scheme::from_bytes(scheme.as_str().as_bytes()), Ok(scheme));
}

fn authority(data: &[u8]) {
    let Ok(authority) = Authority::from_bytes(data) else {
        return;
    };
    let text = authority.as_str();
    assert_eq!(text.as_bytes(), data);
    assert_eq!(authority.to_string(), text);
    let host = authority.host();
    assert!(!host.is_empty());
    let after_host = text.strip_prefix(host).expect("host is a prefix");
    match authority.port() {
        // A port is written as decimal digits, possibly with leading zeros.
        Some(port) => {
            let digits = after_host.strip_prefix(':').expect("port after a colon");
            assert_eq!(digits.parse::<u16>().ok(), Some(port));
        }
        None => assert!(after_host.is_empty() || after_host == ":"),
    }
    assert_eq!(
        Authority::from_bytes(text.as_bytes()).as_ref(),
        Ok(&authority)
    );
}

fn path_and_query(data: &[u8]) {
    let Ok(path) = PathAndQuery::from_bytes(data) else {
        return;
    };
    assert_eq!(path.as_str().as_bytes(), data);
    assert_eq!(path.is_asterisk(), data == b"*");
    match path.query() {
        Some(query) => assert_eq!(format!("{}?{query}", path.path()), path.as_str()),
        None => assert_eq!(path.path(), path.as_str()),
    }
    assert_eq!(PathAndQuery::from_bytes(path.as_str().as_bytes()), Ok(path));
}

fn uri(data: &[u8]) {
    let Ok(uri) = Uri::from_bytes(data) else {
        return;
    };
    // The fragment is dropped and an absolute URI's empty path becomes `/`,
    // so the input is not always written back; what is written must parse
    // to the same URI and be written the same way again.
    let text = uri.to_string();
    let again = Uri::from_bytes(text.as_bytes()).expect("a written URI parses");
    assert_eq!(again, uri);
    assert_eq!(again.to_string(), text);
    assert_eq!(uri.scheme().is_some(), uri.authority().is_some());
    if uri.scheme().is_some() {
        assert!(uri.path_and_query().as_str().starts_with('/'));
    }
    let (scheme, authority, path) = uri.clone().into_parts();
    assert_eq!(Uri::from_parts(scheme, authority, path), uri);
}

fn header_name(data: &[u8]) {
    let folded = HeaderName::from_bytes(data);
    let strict = HeaderName::from_lowercase(data);
    // The strict parser accepts exactly the lowercase names the folding
    // parser accepts.
    assert_eq!(
        strict.is_ok(),
        folded.is_ok() && !data.iter().any(u8::is_ascii_uppercase)
    );
    let Ok(name) = folded else {
        return;
    };
    assert_eq!(name.as_str().as_bytes(), data.to_ascii_lowercase());
    assert_eq!(name.to_string(), name.as_str());
    assert_eq!(
        HeaderName::from_lowercase(name.as_str().as_bytes()),
        Ok(name)
    );
}

fn header_value(data: &[u8]) {
    let forbidden = data.iter().any(|&b| matches!(b, 0 | b'\r' | b'\n'));
    let value = HeaderValue::from_bytes(data);
    assert_eq!(value.is_ok(), !forbidden);
    let Ok(mut value) = value else {
        return;
    };
    assert_eq!(value.as_bytes(), data);
    if let Ok(text) = value.to_str() {
        assert_eq!(text.as_bytes(), data);
    }
    let copy = value.clone();
    value.set_sensitive(true);
    // The sensitive mark does not take part in comparisons.
    assert_eq!(value, copy);
    assert_eq!(value.into_bytes(), data);
}
