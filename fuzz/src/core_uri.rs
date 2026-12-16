//! `core_uri`: URI references, hosts and percent-encoding of
//! `whitetext_core::uri` (RFC 3986).
//!
//! The input is parsed whole as a reference, a host, a request target and
//! percent-encoded text; split at the first line feed (which no URI
//! holds), its two parts are a base URI and a reference to resolve
//! against it. What parses writes text that parses equal; normalization
//! is idempotent and its result parses equal; resolution against a base
//! with a scheme succeeds with a reference that has that scheme and parses
//! equal; percent-encoding round-trips through decoding for every set. Lenient
//! parsing accepts whatever strict parsing does, with the same result.

use whitetext_core::uri::{Host, Reference, Uri, percent, remove_dot_segments};

const SETS: [percent::AsciiSet; 7] = [
    percent::NON_UNRESERVED,
    percent::CONTROLS_AND_SPACE,
    percent::PATH_SEGMENT,
    percent::PATH,
    percent::QUERY,
    percent::USERINFO,
    percent::USERINFO_PART,
];

/// The `core_uri` fuzz target.
pub fn core_uri(data: &[u8]) {
    if let Ok(reference) = Reference::parse(data) {
        check(&reference);
        assert_eq!(Reference::parse_lenient(data), Ok(reference));
    }
    if let Ok(reference) = Reference::parse_lenient(data) {
        check(&reference);
    }
    if let Some(newline) = data.iter().position(|&b| b == b'\n') {
        let (base, reference) = (&data[..newline], &data[newline + 1..]);
        if let (Ok(base), Ok(reference)) = (Reference::parse(base), Reference::parse(reference)) {
            match reference.resolve(&base) {
                Ok(target) => {
                    assert_eq!(target.scheme(), reference.scheme().or(base.scheme()));
                    assert_eq!(target.fragment(), reference.fragment());
                    check(&target);
                }
                Err(_) => assert!(base.scheme().is_none()),
            }
        }
    }
    if let Ok(uri) = Uri::from_bytes(data) {
        let reference = Reference::from(&uri);
        check(&reference);
    }
    if let Ok(host) = Host::parse(data) {
        let text = host.to_string();
        assert_eq!(Host::parse(text.as_bytes()), Ok(host));
    }
    for set in &SETS {
        let encoded = percent::encode(data, set);
        assert!(
            encoded
                .bytes()
                .all(|b| b.is_ascii() && (b == b'%' || !set.contains(b)))
        );
        assert_eq!(percent::decode(encoded.as_bytes()).as_deref(), Ok(data));
    }
    if let Ok(decoded) = percent::decode(data) {
        let encoded = percent::encode(&decoded, &percent::NON_UNRESERVED);
        assert_eq!(percent::decode(encoded.as_bytes()), Ok(decoded));
    }
}

fn check(reference: &Reference) {
    let text = reference.to_string();
    assert!(text.is_ascii());
    let again = Reference::parse(text.as_bytes()).unwrap();
    assert_eq!(&again, reference);
    let _ = format!("{reference:?}");
    if reference.path().starts_with('/') {
        let path = remove_dot_segments(reference.path());
        assert_eq!(remove_dot_segments(&path), path);
    }
    let normalized = reference.normalized();
    assert_eq!(normalized.normalized(), normalized);
    let text = normalized.to_string();
    assert_eq!(Reference::parse(text.as_bytes()).unwrap(), normalized);
    if let Ok(uri) = reference.to_uri() {
        assert!(reference.userinfo().is_none() && reference.scheme().is_some());
        let text = uri.to_string();
        assert_eq!(Uri::from_bytes(text.as_bytes()).unwrap(), uri);
    }
}
