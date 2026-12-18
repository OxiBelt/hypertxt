//! Tests of `Unencoded-Digest` with the examples of
//! draft-ietf-httpbis-unencoded-digest-05.

use whitetext_core::header::{HeaderMap, HeaderName, HeaderValue};

use super::*;

/// "An unexceptional string" and a line feed (draft §3).
#[cfg(feature = "rustcrypto")]
const UNENCODED: &[u8] = b"An unexceptional string\n";

/// The gzip coding of [`UNENCODED`] in the examples of draft §6.
#[cfg(feature = "rustcrypto")]
const GZIP: [u8; 44] = [
    0x1f, 0x8b, 0x08, 0x00, 0x79, 0x1f, 0x08, 0x64, 0x00, 0xff, 0x73, 0xcc, 0x53, 0x28, 0xcd, 0x4b,
    0xad, 0x48, 0x4e, 0x2d, 0x28, 0xc9, 0xcc, 0xcf, 0x4b, 0xcc, 0x51, 0x28, 0x2e, 0x29, 0xca, 0xcc,
    0x4b, 0xe7, 0x02, 0x00, 0x7e, 0xaf, 0x07, 0x44, 0x18, 0x00, 0x00, 0x00,
];

#[cfg(feature = "rustcrypto")]
#[allow(clippy::unwrap_used)]
fn digest(algorithms: &[Algorithm], data: &[u8]) -> alloc::string::String {
    let provider = crate::crypto::rustcrypto::provider();
    let mut hasher = DigestHasher::new(provider, algorithms).unwrap();
    hasher.update(data);
    hasher.finish().serialize().unwrap()
}

#[cfg(feature = "rustcrypto")]
#[test]
fn the_examples_of_section_3() {
    assert_eq!(
        digest(&[Algorithm::Sha512], UNENCODED),
        "sha-512=:WjyMuMD9EI/v0RoJchcevbo6lF498VyE9564OgXf+98iJptoSvb1Czo9\
         uVJu2bVU/tOv90huiMG3+YaMX1kipw==:"
    );
    assert_eq!(
        digest(&[Algorithm::Sha256, Algorithm::Sha512], UNENCODED),
        "sha-256=:5Bv3NIx05BPnh0jMph6v1RJ5Q7kl9LKMtQxmvc9+Z7Y=:, \
         sha-512=:WjyMuMD9EI/v0RoJchcevbo6lF498VyE9564OgXf+98iJptoSvb1Czo9\
         uVJu2bVU/tOv90huiMG3+YaMX1kipw==:"
    );
}

#[cfg(feature = "rustcrypto")]
#[test]
fn the_examples_of_section_6() {
    // Figure 2: Repr-Digest covers the gzip coding, Unencoded-Digest does
    // not.
    assert_eq!(
        digest(&[Algorithm::Sha256], &GZIP),
        "sha-256=:kwcdt3RBGcsLaj7QSz9AW8MuwJaLjOJqUU/jKixF2oU=:"
    );
    // Figure 4: Content-Digest covers the 10 bytes of the 206 response.
    assert_eq!(
        digest(&[Algorithm::Sha256], &GZIP[..10]),
        "sha-256=:SotB7Pa5A7iHSBdh9mg1Ev/ktAzrxU4Z8ldcCIUyfI4=:"
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::CONTENT_ENCODING,
        HeaderValue::from_static("gzip"),
    );
    headers.insert(
        UNENCODED_DIGEST,
        HeaderValue::from_static("sha-256=:5Bv3NIx05BPnh0jMph6v1RJ5Q7kl9LKMtQxmvc9+Z7Y=:"),
    );
    headers.insert(
        REPR_DIGEST,
        HeaderValue::from_static("sha-256=:kwcdt3RBGcsLaj7QSz9AW8MuwJaLjOJqUU/jKixF2oU=:"),
    );
    let provider = crate::crypto::rustcrypto::provider();
    // The recipient verifies Unencoded-Digest against the decoded bytes,
    // and Repr-Digest against the bytes received.
    for (field, data) in [
        (IntegrityField::Unencoded, UNENCODED),
        (IntegrityField::Representation, &GZIP[..]),
    ] {
        let received = field.from_headers(&headers).unwrap().unwrap();
        let mut hasher = DigestHasher::for_field(provider, &received).unwrap();
        hasher.update(data);
        let verified = received.verify(&hasher.finish()).unwrap();
        assert_eq!(verified.matched(), [Algorithm::Sha256], "{field:?}");
    }
    // Without decoding, Unencoded-Digest does not match the coded bytes.
    let received = IntegrityField::Unencoded
        .from_headers(&headers)
        .unwrap()
        .unwrap();
    let mut hasher = DigestHasher::for_field(provider, &received).unwrap();
    hasher.update(&GZIP);
    assert!(received.verify(&hasher.finish()).is_err());
}

#[test]
fn preference_examples_of_section_4() {
    let mut headers = HeaderMap::new();
    headers.insert(
        WANT_UNENCODED_DIGEST,
        HeaderValue::from_static("sha-512=3, sha-256=10, unixsum=0"),
    );
    let want = IntegrityField::Unencoded
        .preference_from_headers(&headers)
        .unwrap()
        .unwrap();
    assert_eq!(want.get(Algorithm::Sha256), Some(10));
    assert_eq!(want.get(Algorithm::Sha512), Some(3));
    assert_eq!(want.get(Algorithm::Unixsum), Some(0));
    assert_eq!(want.preferred(), Some(Algorithm::Sha256));
    assert_eq!(
        WantDigest::parse(b"sha-256=1").unwrap().preferred(),
        Some(Algorithm::Sha256)
    );
    // A preference above 10 has the whole field ignored.
    headers.insert(
        WANT_UNENCODED_DIGEST,
        HeaderValue::from_static("sha-256=11"),
    );
    assert!(
        IntegrityField::Unencoded
            .preference_from_headers(&headers)
            .unwrap()
            .is_err()
    );
}

#[test]
fn fields_and_names() {
    assert_eq!(UNENCODED_DIGEST.as_str(), "unencoded-digest");
    assert_eq!(WANT_UNENCODED_DIGEST.as_str(), "want-unencoded-digest");
    assert_eq!(IntegrityField::Content.name(), CONTENT_DIGEST);
    assert_eq!(IntegrityField::Representation.name(), REPR_DIGEST);
    assert_eq!(
        IntegrityField::Content.preference_name(),
        WANT_CONTENT_DIGEST
    );
    assert_eq!(
        IntegrityField::Representation.preference_name(),
        WANT_REPR_DIGEST
    );
    let headers = HeaderMap::new();
    for field in IntegrityField::ALL {
        assert!(field.from_headers(&headers).is_none());
        assert!(field.preference_from_headers(&headers).is_none());
    }
}

#[test]
fn several_lines_and_unknown_parameters() {
    let mut headers = HeaderMap::new();
    headers.append(
        UNENCODED_DIGEST,
        HeaderValue::from_static("sha-256=:5Bv3NIx05BPnh0jMph6v1RJ5Q7kl9LKMtQxmvc9+Z7Y=:;x=1"),
    );
    headers.append(
        UNENCODED_DIGEST,
        HeaderValue::from_static("new-algo=:AA==:"),
    );
    let field = IntegrityField::Unencoded
        .from_headers(&headers)
        .unwrap()
        .unwrap();
    assert_eq!(
        field.algorithms().collect::<alloc::vec::Vec<_>>(),
        [Algorithm::Sha256]
    );
    // A member of a registered algorithm that is not a Byte Sequence
    // invalidates the field.
    headers.append(UNENCODED_DIGEST, HeaderValue::from_static("sha-512=1"));
    assert!(
        IntegrityField::Unencoded
            .from_headers(&headers)
            .unwrap()
            .is_err()
    );
}

#[test]
fn content_codings_of_a_message() {
    let mut headers = HeaderMap::new();
    assert!(is_unencoded(&headers));
    assert!(!unencoded_digest_is_sensitive(&headers));
    headers.append(
        HeaderName::CONTENT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    assert!(is_unencoded(&headers));
    headers.append(
        HeaderName::CONTENT_ENCODING,
        HeaderValue::from_static("GZip, , br"),
    );
    assert_eq!(content_codings(&headers), ["gzip", "br"]);
    assert!(!is_unencoded(&headers));
    assert!(!unencoded_digest_is_sensitive(&headers));
    headers.append(
        HeaderName::CONTENT_ENCODING,
        HeaderValue::from_static("AES128GCM"),
    );
    assert!(unencoded_digest_is_sensitive(&headers));
}
