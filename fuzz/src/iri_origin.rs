//! `iri_origin`: IRI references of `hypertxt_core::iri` (RFC 3987) and
//! origins of `hypertxt_core::origin` (RFC 6454).
//!
//! The input is parsed whole as an IRI, a URI, a serialized origin and an
//! `Origin` field value; split at the first line feed, its two parts are a
//! base IRI and a reference to resolve against it. An IRI that parses
//! writes text that parses equal and maps to a URI that parses; the IRI of
//! a URI maps back to it (up to the case of hexadecimal digits) and parses
//! as an IRI; ASCII text is an IRI exactly when it is a URI; the resolved
//! IRI maps to the resolved URI. Origins serialize to text that parses to
//! the same origin and do not change when the URI is normalized, and
//! `Origin` field values write back to values that parse equal.

use hypertxt_core::iri::Iri;
use hypertxt_core::origin::{Origin, OriginList};
use hypertxt_core::uri::Reference;

/// The `iri_origin` fuzz target.
pub fn iri_origin(data: &[u8]) {
    let iri = Iri::parse(data);
    if data.is_ascii() {
        assert_eq!(iri.is_ok(), Reference::parse(data).is_ok());
    }
    if let Ok(iri) = &iri {
        check_iri(iri);
        assert!(data.is_ascii() || iri.to_uri().to_string().len() > data.len());
    }
    if let Ok(uri) = Reference::parse(data) {
        let iri = Iri::from_uri(&uri);
        // Decoded encodings come back with uppercase digits.
        assert!(
            iri.to_uri()
                .to_string()
                .eq_ignore_ascii_case(&uri.to_string())
        );
        assert_eq!(iri.to_uri().normalized(), uri.normalized());
        let again = Iri::parse(iri.to_string().as_bytes()).unwrap();
        assert_eq!(again, iri);
        assert!(again.is_equivalent(&iri));
        check_iri(&iri);
        let origin = Origin::of(&uri);
        check_origin(&origin);
        // `Reference::normalize` drops a port above 65535 for a scheme
        // without a default port, which changes an opaque origin into a
        // tuple one; only ports that fit are compared.
        if uri
            .port()
            .is_none_or(|p| p.is_empty() || p.parse::<u16>().is_ok())
        {
            let normalized = Origin::of(&uri.normalized());
            assert_eq!(normalized.is_opaque(), origin.is_opaque());
            assert!(origin.is_opaque() || normalized.same_origin(&origin));
        }
    }
    if let Some(newline) = data.iter().position(|&b| b == b'\n') {
        let (base, reference) = (&data[..newline], &data[newline + 1..]);
        if let (Ok(base), Ok(reference)) = (Iri::parse(base), Iri::parse(reference)) {
            match reference.resolve(&base) {
                Ok(target) => {
                    let uri = reference.to_uri().resolve(&base.to_uri()).unwrap();
                    assert_eq!(target.to_uri(), uri);
                    let again = Iri::parse(target.to_string().as_bytes()).unwrap();
                    assert_eq!(again, target);
                    assert_eq!(again.to_uri(), uri);
                }
                Err(_) => assert!(base.scheme().is_none()),
            }
        }
    }
    if let Ok(origin) = Origin::parse(data) {
        check_origin(&origin);
    }
    if let Ok(list) = OriginList::parse(data) {
        let value = list.to_header_value();
        let again = OriginList::parse(value.as_bytes()).unwrap();
        assert_eq!(again.is_null(), list.is_null());
        assert_eq!(again.origins().len(), list.origins().len());
        for (a, b) in again.origins().iter().zip(list.origins()) {
            assert!(a.same_origin(b));
        }
    }
}

fn check_iri(iri: &Iri) {
    let text = iri.to_string();
    let again = Iri::parse(text.as_bytes()).unwrap();
    assert_eq!(&again, iri);
    assert!(again.is_equivalent(iri));
    let _ = format!("{iri:?}");
    let uri = iri.to_uri();
    assert!(uri.to_string().is_ascii());
    assert_eq!(again.to_uri(), uri);
    let back = Iri::from_uri(&uri);
    assert!(
        back.to_uri()
            .to_string()
            .eq_ignore_ascii_case(&uri.to_string())
    );
    check_origin(&Origin::of(iri.as_uri()));
    assert_eq!(iri.scheme(), uri.scheme());
    assert_eq!(iri.port(), uri.port());
    assert_eq!(iri.has_authority(), uri.has_authority());
    assert_eq!(iri.is_absolute(), uri.is_absolute());
}

fn check_origin(origin: &Origin) {
    let text = origin.to_string();
    let value = origin.to_header_value();
    assert_eq!(value.as_bytes(), text.as_bytes());
    let again = Origin::parse(text.as_bytes()).unwrap();
    if origin.is_opaque() {
        assert!(again.is_opaque() && text == "null");
    } else {
        assert!(again.same_origin(origin));
        assert_eq!(again.to_string(), text);
    }
}
