//! Tests of Digest Fields, with the examples of RFC 9530.

use alloc::string::ToString;
use alloc::vec::Vec;

use whitetext_core::sf::{Dictionary, Key};

use super::*;

#[test]
fn algorithm_keys_round_trip_and_are_valid_keys() {
    for &a in Algorithm::ALL {
        assert_eq!(Algorithm::from_key(a.key()), Some(a));
        assert!(Key::new(a.key()).is_ok(), "{a}");
        assert_eq!(a.to_string(), a.key());
        assert_eq!(a.is_supported(), a.hash_algorithm().is_some());
    }
    assert_eq!(Algorithm::from_key("SHA-256"), None);
    assert_eq!(Algorithm::from_key("sha-384"), None);
    assert_eq!(Algorithm::from_key("id-sha-256"), None);
}

#[test]
fn registry_statuses() {
    // RFC 9530 §7.2, Table 2.
    let active: Vec<_> = Algorithm::ALL
        .iter()
        .copied()
        .filter(|a| a.status() == Status::Active)
        .collect();
    assert_eq!(active, Algorithm::SUPPORTED);
    assert_eq!(Algorithm::Md5.status(), Status::Deprecated);
    assert_eq!(Algorithm::Crc32c.status(), Status::Deprecated);
    assert_eq!(
        Algorithm::Sha512.hash_algorithm(),
        Some(HashAlgorithm::Sha512)
    );
    assert_eq!(Algorithm::Sha.hash_algorithm(), None);
}

#[test]
fn field_names() {
    assert_eq!(CONTENT_DIGEST.as_str(), "content-digest");
    assert_eq!(REPR_DIGEST.as_str(), "repr-digest");
    assert_eq!(WANT_CONTENT_DIGEST.as_str(), "want-content-digest");
    assert_eq!(WANT_REPR_DIGEST.as_str(), "want-repr-digest");
}

#[test]
fn digest_field_parses_rfc_examples() {
    // RFC 9530 §2, joined from the RFC 8792 line wrapping.
    let field = DigestField::parse(
        b"sha-256=:d435Qo+nKZ+gLcUHn7GQtQ72hiBVAgqoLsZnZPiTGPk=:,\
          sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4yP+pgk4vf2aCs\
          yRZOtw8MjkM7iw7yZ/WkppmM44T3qg==:",
    )
    .unwrap();
    assert_eq!(
        field.algorithms().collect::<Vec<_>>(),
        [Algorithm::Sha256, Algorithm::Sha512]
    );
    assert_eq!(field.get(Algorithm::Sha256).map(<[u8]>::len), Some(32));
    assert_eq!(field.get(Algorithm::Sha512).map(<[u8]>::len), Some(64));
    assert_eq!(field.get(Algorithm::Md5), None);
    assert!(field.has_supported());
    assert_eq!(field.len(), 2);
}

#[test]
fn digest_field_ignores_unknown_keys_and_parameters() {
    let field = DigestField::parse(
        b"id-sha-256=1, x=(1 2), adler=:OZkGFw==:;p=1, sha-384=?0, \
          sha-256=:AAAA:;q",
    )
    .unwrap();
    assert_eq!(
        field.iter().collect::<Vec<_>>(),
        [
            (Algorithm::Adler, &[0x39, 0x99, 0x06, 0x17][..]),
            (Algorithm::Sha256, &[0, 0, 0][..])
        ]
    );
    assert!(field.has_supported());

    let empty = DigestField::parse(b"").unwrap();
    assert!(empty.is_empty());
    assert!(!empty.has_supported());
}

#[test]
fn digest_field_with_invalid_member_is_ignored() {
    // RFC 9651 §2.2: a member of the wrong type has the whole field
    // ignored, even next to a valid digest.
    for (value, algorithm) in [
        (&b"sha-256=1"[..], Algorithm::Sha256),
        (b"sha-512=(:AAAA:)", Algorithm::Sha512),
        (b"sha-256", Algorithm::Sha256),
        (b"md5=?1", Algorithm::Md5),
        (b"unixsum=\"GQU=\"", Algorithm::Unixsum),
        (b"sha-256=:AAAA:, crc32c=tok", Algorithm::Crc32c),
        (b"sha-512=@1, sha-256=:AAAA:", Algorithm::Sha512),
    ] {
        assert_eq!(
            DigestField::parse(value),
            Err(FieldError::InvalidMember(algorithm)),
            "{value:?}"
        );
    }
}

#[test]
fn digest_field_rejects_malformed_values() {
    for value in [
        &b"sha-256=:AAAA"[..],
        b"sha-256=:AA!A:",
        b"SHA-256=:AAAA:",
        b"sha-256=:AAAA:,",
        b"sha-256=:AAAA: sha-512=:AAAA:",
        b"sha-256=:A:",
    ] {
        assert!(
            matches!(DigestField::parse(value), Err(FieldError::Parse(_))),
            "{value:?}"
        );
    }
}

#[test]
fn digest_field_parses_several_lines() {
    let lines: [&[u8]; 3] = [
        b"sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:",
        b"unixsum=:GQU=:",
        b"sha-512=:AAAA:",
    ];
    let field = DigestField::parse_lines(lines).unwrap();
    assert_eq!(
        field.algorithms().collect::<Vec<_>>(),
        [Algorithm::Sha256, Algorithm::Unixsum, Algorithm::Sha512]
    );
    // A later duplicate key replaces the value in place (RFC 9651 §4.2.2).
    let lines: [&[u8]; 2] = [b"sha-256=:AAAA:, md5=:AAAA:", b"sha-256=:AAAAAA==:"];
    let field = DigestField::parse_lines(lines).unwrap();
    assert_eq!(field.get(Algorithm::Sha256), Some(&[0, 0, 0, 0][..]));
    assert_eq!(field.algorithms().next(), Some(Algorithm::Sha256));
    assert!(DigestField::parse_lines([&b"sha-256=:AAAA:"[..], b"="]).is_err());
}

#[test]
fn want_digest_parses_rfc_examples() {
    // RFC 9530 §4.
    let want = WantDigest::parse(b"sha-256=1").unwrap();
    assert_eq!(want.get(Algorithm::Sha256), Some(1));
    assert_eq!(want.preferred(), Some(Algorithm::Sha256));

    let want = WantDigest::parse(b"sha-512=3, sha-256=10, unixsum=0").unwrap();
    assert_eq!(
        want.iter().collect::<Vec<_>>(),
        [
            (Algorithm::Sha512, 3),
            (Algorithm::Sha256, 10),
            (Algorithm::Unixsum, 0)
        ]
    );
    assert_eq!(want.preferred(), Some(Algorithm::Sha256));
    assert_eq!(
        want.serialize().unwrap(),
        "sha-512=3, sha-256=10, unixsum=0"
    );

    // RFC 9530 Appendix C.1 and C.2: `sha` is never chosen.
    let want = WantDigest::parse(b"sha-256=3, sha=10").unwrap();
    assert_eq!(want.preferred(), Some(Algorithm::Sha256));
    let want = WantDigest::parse(b"sha=10").unwrap();
    assert_eq!(want.preferred(), None);
}

#[test]
fn want_digest_preference_rules() {
    // Ties go to the stronger algorithm, whatever the order.
    for value in [&b"sha-256=5, sha-512=5"[..], b"sha-512=5, sha-256=5"] {
        let want = WantDigest::parse(value).unwrap();
        assert_eq!(want.preferred(), Some(Algorithm::Sha512));
        assert_eq!(
            want.preferred_among(&[Algorithm::Sha256]),
            Some(Algorithm::Sha256)
        );
    }
    // 0 is "not acceptable".
    let want = WantDigest::parse(b"sha-512=0, sha-256=0, md5=10").unwrap();
    assert_eq!(want.preferred(), None);
    let want = WantDigest::parse(b"sha-512=0, sha-256=1").unwrap();
    assert_eq!(want.preferred(), Some(Algorithm::Sha256));
    assert_eq!(want.preferred_among(&[Algorithm::Sha512]), None);
    // Deprecated candidates are never chosen.
    let want = WantDigest::parse(b"md5=10, sha-256=1").unwrap();
    assert_eq!(want.preferred_among(&[Algorithm::Md5]), None);
    assert_eq!(WantDigest::new().preferred(), None);
}

#[test]
fn want_digest_ignores_unknown_keys_and_parameters() {
    let want = WantDigest::parse(b"sha-384=10, x=?1, unixcksum=7;q=1").unwrap();
    assert_eq!(want.iter().collect::<Vec<_>>(), [(Algorithm::Unixcksum, 7)]);

    let lines: [&[u8]; 2] = [b"sha-256=2", b"sha-512=1, sha-256=0"];
    let want = WantDigest::parse_lines(lines).unwrap();
    assert_eq!(want.get(Algorithm::Sha256), Some(0));
    assert_eq!(want.preferred(), Some(Algorithm::Sha512));
}

#[test]
fn want_digest_with_invalid_member_is_ignored() {
    // RFC 9651 §2.2: out-of-range or wrong-typed preferences have the
    // whole field ignored.
    for (value, algorithm) in [
        (&b"sha-512=11"[..], Algorithm::Sha512),
        (b"sha-256=10, sha-512=-1", Algorithm::Sha512),
        (b"sha-512=999999999999999", Algorithm::Sha512),
        (b"md5=1.0", Algorithm::Md5),
        (b"sha=\"1\"", Algorithm::Sha),
        (b"adler=:AA==:", Algorithm::Adler),
        (b"unixsum=(1)", Algorithm::Unixsum),
        (b"crc32c", Algorithm::Crc32c),
    ] {
        assert_eq!(
            WantDigest::parse(value),
            Err(FieldError::InvalidMember(algorithm)),
            "{value:?}"
        );
    }
    for value in [&b"sha-512=1000000000000000"[..], b"sha-512=", b"sha-512=1,"] {
        assert!(matches!(
            WantDigest::parse(value),
            Err(FieldError::Parse(_))
        ));
    }
}

#[test]
fn want_digest_builds_canonical_values() {
    let mut want = WantDigest::new();
    assert!(want.to_header_value().is_err());
    assert_eq!(want.serialize().unwrap(), "");
    assert_eq!(want.insert(Algorithm::Sha512, 3), Ok(None));
    assert_eq!(want.insert(Algorithm::Sha256, 10), Ok(None));
    assert_eq!(want.insert(Algorithm::Unixsum, 0), Ok(None));
    assert_eq!(want.insert(Algorithm::Sha512, 4), Ok(Some(3)));
    assert_eq!(
        want.insert(Algorithm::Sha256, 11),
        Err(Error::InvalidPreference(11))
    );
    assert_eq!(want.len(), 3);
    assert_eq!(
        want.to_header_value().unwrap(),
        "sha-512=4, sha-256=10, unixsum=0"
    );
    let dict: Dictionary = want.to_dictionary();
    assert_eq!(WantDigest::from_dictionary(&dict), Ok(want));
}

#[test]
fn errors_display() {
    assert_eq!(
        Error::Deprecated(Algorithm::Md5).to_string(),
        "deprecated digest algorithm md5"
    );
    assert_eq!(
        VerifyError::Mismatch(Algorithm::Sha256).to_string(),
        "sha-256 digest mismatch"
    );
    assert_eq!(
        FieldError::InvalidMember(Algorithm::Sha).to_string(),
        "invalid sha member in a digest field"
    );
}

#[cfg(feature = "rustcrypto")]
mod rustcrypto {
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::vec;

    use super::*;
    use crate::crypto::rustcrypto::provider;
    use crate::crypto::{CryptoError, CryptoProvider, HashFunction};

    /// `{"hello": "world"}` followed by an LF, the representation of most
    /// examples of RFC 9530 Appendix B.
    const HELLO_LF: &[u8] = b"{\"hello\": \"world\"}\n";

    fn digests(algorithms: &[Algorithm], data: &[u8]) -> Digests {
        Digests::compute(provider(), algorithms, data).unwrap()
    }

    fn field(value: &str) -> DigestField {
        DigestField::parse(value.as_bytes()).unwrap()
    }

    const SHA256_HELLO_LF: &str = "sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:";
    const SHA512_HELLO_LF: &str = "sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4yP+\
                                   pgk4vf2aCsyRZOtw8MjkM7iw7yZ/WkppmM44T3qg==:";

    #[test]
    fn appendix_d_sample_values() {
        let d = digests(
            &[Algorithm::Sha512, Algorithm::Sha256],
            b"{\"hello\": \"world\"}",
        );
        assert_eq!(
            d.to_header_value().unwrap(),
            "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyea\
             ldVLvRwEmTHWXvJwew==:, sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"
        );
        assert_eq!(d.len(), 2);
        assert!(!d.is_empty());
        assert_eq!(d.get(Algorithm::Sha256).map(<[u8]>::len), Some(32));
        assert_eq!(d.get(Algorithm::Md5), None);
    }

    #[test]
    fn appendix_b_full_and_empty_content() {
        // B.1: the content and the representation are the same bytes.
        let d = digests(&[Algorithm::Sha256], HELLO_LF);
        assert_eq!(d.serialize().unwrap(), SHA256_HELLO_LF);
        // §2: the sha-512 example.
        let d = digests(&[Algorithm::Sha512], HELLO_LF);
        assert_eq!(d.serialize().unwrap(), SHA512_HELLO_LF);
        // B.2: the content of a response to HEAD is empty.
        let d = digests(&[Algorithm::Sha256, Algorithm::Sha512], b"");
        assert_eq!(
            d.serialize().unwrap(),
            "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:, \
             sha-512=:z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGl\
             ODJ6+SfaPg==:"
        );
        // B.3: the content of a 206 is the range "world"} and an LF.
        let d = digests(&[Algorithm::Sha256], b"\"world\"}\n");
        assert_eq!(
            d.serialize().unwrap(),
            "sha-256=:jjcgBDWNAtbYUXI37CVG3gRuGOAjaaDRGpIUFsdyepQ=:"
        );
        // B.7: the representation enclosed in a POST request.
        let d = digests(&[Algorithm::Sha256], b"{\"title\": \"New Title\"}\n");
        assert_eq!(
            d.serialize().unwrap(),
            "sha-256=:mEkdbO7Srd9LIOegftO0aBX+VPTVz7/CSHes2Z27gc4=:"
        );
    }

    #[test]
    fn appendix_b11_chunked_content_hashed_incrementally() {
        // The decoded chunks of B.11; the field there has an extra `=`,
        // which RFC 9651 §4.2.7 parsers accept.
        let received = field("sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg==:");
        let mut hasher = DigestHasher::for_field(provider(), &received).unwrap();
        assert_eq!(hasher.algorithms().collect::<Vec<_>>(), [Algorithm::Sha256]);
        for chunk in [&b"{\"hello\""[..], b": \"world", b"\"}\n"] {
            hasher.update(chunk);
        }
        let verified = received.verify(&hasher.finish()).unwrap();
        assert_eq!(verified.matched(), [Algorithm::Sha256]);
        assert!(verified.unchecked().is_empty());
    }

    #[test]
    fn verifies_several_algorithms() {
        let received = field(&format!("{SHA512_HELLO_LF}, md5=:AAAA:, {SHA256_HELLO_LF}"));
        let mut hasher = DigestHasher::for_field(provider(), &received).unwrap();
        assert_eq!(
            hasher.algorithms().collect::<Vec<_>>(),
            [Algorithm::Sha512, Algorithm::Sha256]
        );
        hasher.update(HELLO_LF);
        let verified = received.verify(&hasher.finish()).unwrap();
        assert_eq!(verified.matched(), [Algorithm::Sha512, Algorithm::Sha256]);

        // Computing one of them leaves the other unchecked.
        let verified = received
            .verify(&digests(&[Algorithm::Sha256], HELLO_LF))
            .unwrap();
        assert_eq!(verified.matched(), [Algorithm::Sha256]);
        assert_eq!(verified.unchecked(), [Algorithm::Sha512]);
    }

    #[test]
    fn mismatch_in_any_supported_algorithm_fails() {
        let both = digests(Algorithm::SUPPORTED, HELLO_LF);
        // The sha-512 digest is of other content.
        let received = field(&format!(
            "{SHA256_HELLO_LF}, sha-512=:z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+\
             DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==:"
        ));
        assert_eq!(
            received.verify(&both),
            Err(VerifyError::Mismatch(Algorithm::Sha512))
        );
        // The combined example of RFC 9530 §2 pairs B.1's sha-512 with a
        // sha-256 that is not the digest of B.1's bytes (nor of the
        // encoded bytes B.4 prints), so it cannot verify.
        let received = field(&format!(
            "sha-256=:d435Qo+nKZ+gLcUHn7GQtQ72hiBVAgqoLsZnZPiTGPk=:, {SHA512_HELLO_LF}"
        ));
        assert_eq!(
            received.verify(&both),
            Err(VerifyError::Mismatch(Algorithm::Sha256))
        );
        assert_eq!(
            field(SHA256_HELLO_LF).verify(&digests(&[Algorithm::Sha256], b"other")),
            Err(VerifyError::Mismatch(Algorithm::Sha256))
        );
    }

    #[test]
    fn wrong_lengths_fail_verification() {
        let both = digests(Algorithm::SUPPORTED, HELLO_LF);
        // The sha-512 digest sent as sha-256, then truncated and empty.
        let sha512 = both.get(Algorithm::Sha512).unwrap().to_vec();
        let sha256 = both.get(Algorithm::Sha256).unwrap().to_vec();
        for bytes in [
            sha512,
            sha256[..31].to_vec(),
            [&sha256[..], &[0]].concat(),
            vec![],
        ] {
            let mut dict = Dictionary::new();
            dict.insert(
                Key::new("sha-256").unwrap(),
                whitetext_core::sf::BareItem::ByteSequence(bytes),
            );
            let received = DigestField::from_dictionary(&dict).unwrap();
            assert_eq!(
                received.verify(&both),
                Err(VerifyError::Mismatch(Algorithm::Sha256))
            );
        }
        assert_eq!(
            field("sha-512=::").verify(&both),
            Err(VerifyError::Mismatch(Algorithm::Sha512))
        );
    }

    #[test]
    fn deprecated_algorithms_are_never_accepted() {
        // RFC 9530 Appendix D values of {"hello": "world"}.
        let received = field(
            "md5=:Sd/dVLAcvNLSq16eXua5uQ==:, sha=:07CavjDP4u3/TungoUHJO/Wzr4c=:, \
             unixsum=:GQU=:, unixcksum=:7zsHAA==:, adler=:OZkGFw==:, crc32c=:Q3lHIA==:",
        );
        assert_eq!(received.len(), 6);
        assert!(!received.has_supported());
        let computed = digests(Algorithm::SUPPORTED, b"{\"hello\": \"world\"}");
        assert_eq!(
            received.verify(&computed),
            Err(VerifyError::NoSupportedDigest)
        );
        assert_eq!(
            DigestHasher::for_field(provider(), &received).err(),
            Some(Error::NoAlgorithm)
        );
        for a in Algorithm::ALL.iter().copied().filter(|a| !a.is_supported()) {
            assert_eq!(
                DigestHasher::new(provider(), &[Algorithm::Sha256, a]).err(),
                Some(Error::Deprecated(a))
            );
        }
        // A correct deprecated digest does not save a wrong supported one.
        let received = field("md5=:Sd/dVLAcvNLSq16eXua5uQ==:, sha-256=:AAAA:");
        assert_eq!(
            received.verify(&computed),
            Err(VerifyError::Mismatch(Algorithm::Sha256))
        );
        assert_eq!(
            field("").verify(&computed),
            Err(VerifyError::NoSupportedDigest)
        );
        assert_eq!(
            field("x=:AAAA:").verify(&computed),
            Err(VerifyError::NoSupportedDigest)
        );
    }

    #[test]
    fn uncomputed_algorithms() {
        let received = field(SHA512_HELLO_LF);
        assert_eq!(
            received.verify(&digests(&[Algorithm::Sha256], HELLO_LF)),
            Err(VerifyError::NotComputed)
        );
    }

    #[test]
    fn hasher_setup() {
        assert_eq!(
            DigestHasher::new(provider(), &[]).err(),
            Some(Error::NoAlgorithm)
        );
        let hasher =
            DigestHasher::new(provider(), &[Algorithm::Sha256, Algorithm::Sha256]).unwrap();
        assert_eq!(hasher.algorithms().len(), 1);
        assert_eq!(
            format!("{hasher:?}"),
            "DigestHasher { algorithms: [Sha256], .. }"
        );
        let d = hasher.finish();
        assert_eq!(
            format!("{d:?}"),
            format!("{{Sha256: {:?}}}", d.get(Algorithm::Sha256).unwrap())
        );
        let dict = d.to_dictionary();
        assert_eq!(
            DigestField::from_dictionary(&dict)
                .unwrap()
                .verify(&d)
                .map(|v| v.matched().to_vec()),
            Ok(vec![Algorithm::Sha256])
        );
    }

    #[test]
    fn provider_without_a_hash() {
        let sha256: &'static dyn HashFunction = provider().hash(HashAlgorithm::Sha256).unwrap();
        let hashes: &'static [&'static dyn HashFunction] = Box::leak(Box::new([sha256]));
        let partial = CryptoProvider {
            hashes,
            aeads: &[],
            signatures: &[],
            kam_groups: &[],
            random: provider().random,
        };
        assert_eq!(
            DigestHasher::new(&partial, &[Algorithm::Sha512]).err(),
            Some(Error::Crypto(CryptoError::Unsupported))
        );
        assert_eq!(
            DigestHasher::for_field(&partial, &field(SHA512_HELLO_LF)).err(),
            Some(Error::Crypto(CryptoError::Unsupported))
        );
        // The provider's algorithms of the field are computed.
        let received = field(&format!("{SHA512_HELLO_LF}, {SHA256_HELLO_LF}"));
        let mut hasher = DigestHasher::for_field(&partial, &received).unwrap();
        hasher.update(HELLO_LF);
        let verified = received.verify(&hasher.finish()).unwrap();
        assert_eq!(verified.matched(), [Algorithm::Sha256]);
        assert_eq!(verified.unchecked(), [Algorithm::Sha512]);
    }

    #[test]
    fn want_digest_drives_the_choice() {
        let want = WantDigest::parse(b"sha-512=3, sha-256=10, unixsum=0").unwrap();
        let algorithm = want.preferred().unwrap();
        let d = digests(&[algorithm], HELLO_LF);
        assert_eq!(d.serialize().unwrap(), SHA256_HELLO_LF);
    }
}

#[cfg(feature = "rustcrypto")]
mod review_follow_up {
    use super::*;
    use crate::crypto::rustcrypto::provider;

    #[test]
    fn supported_by_computes_every_supported_algorithm() {
        let mut hasher = DigestHasher::supported_by(provider()).unwrap();
        assert_eq!(
            hasher.algorithms().collect::<Vec<_>>(),
            Algorithm::SUPPORTED
        );
        hasher.update(b"{\"hello\": \"world\"}");
        let digests = hasher.finish();
        let field =
            DigestField::parse(b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:").unwrap();
        let verified = field.verify(&digests).unwrap();
        assert_eq!(verified.matched(), &[Algorithm::Sha256]);
        assert!(verified.is_complete());
    }

    #[test]
    fn from_known_builds_and_checks_digests() {
        let sha256 = Digests::compute(provider(), &[Algorithm::Sha256], b"x").unwrap();
        let digest = sha256.get(Algorithm::Sha256).unwrap();
        let known = Digests::from_known(&[(Algorithm::Sha256, digest)]).unwrap();
        assert_eq!(known.serialize().unwrap(), sha256.serialize().unwrap());
        assert_eq!(
            Digests::from_known(&[(Algorithm::Sha512, digest)]).unwrap_err(),
            Error::InvalidDigest(Algorithm::Sha512)
        );
        assert_eq!(
            Digests::from_known(&[(Algorithm::Md5, &[0; 16])]).unwrap_err(),
            Error::Deprecated(Algorithm::Md5)
        );
        assert_eq!(Digests::from_known(&[]).unwrap_err(), Error::NoAlgorithm);
    }

    #[test]
    fn verification_reports_unchecked_algorithms() {
        let sha256 = Digests::compute(provider(), &[Algorithm::Sha256], b"").unwrap();
        let field = DigestField::parse(
            b"sha-512=:z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==:, \
              sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
        )
        .unwrap();
        let verified = field.verify(&sha256).unwrap();
        assert_eq!(verified.unchecked(), &[Algorithm::Sha512]);
        assert!(!verified.is_complete());
    }
}
