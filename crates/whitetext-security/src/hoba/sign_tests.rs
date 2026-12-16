//! HOBA signing and verification with the RustCrypto provider: RFC 7486
//! Appendix B, a deterministic vector with an RFC 9421 test key, and the
//! failures of verification.

#![cfg(feature = "rustcrypto")]

use alloc::boxed::Box;
use alloc::format;

use whitetext_core::auth::Credentials;
use whitetext_core::encoding::{BASE64, BASE64URL_NOPAD};

use super::*;
use crate::crypto::rustcrypto::provider;
use crate::crypto::{PrivateKeyFormat, PublicKeyFormat, SigningKey, VerifyingKey};
use crate::test_keys::{
    TEST_KEY_ED25519_PRIVATE, TEST_KEY_ED25519_PUBLIC, TEST_KEY_RSA_PSS_PRIVATE,
    TEST_KEY_RSA_PSS_PUBLIC, b64,
};

/// The lifetime the tests give a challenge with `max-age=0`.
const SINGLE_USE_LIFETIME: u64 = 60;

/// A challenge equal to `challenge`, as a server that keeps challenges
/// in a store rebuilds it: `HobaChallenge` is not `Clone`.
fn copy(challenge: &HobaChallenge) -> HobaChallenge {
    let out = HobaChallenge::with_challenge(challenge.challenge(), challenge.max_age()).unwrap();
    match challenge.realm() {
        Some(realm) => out.with_realm(realm).unwrap(),
        None => out,
    }
}

/// Verifies `result` with `challenge`, issued at `issued_at`, at `now`.
fn verify(
    result: &ClientResult,
    key: &dyn VerifyingKey,
    origin: &str,
    challenge: &HobaChallenge,
    issued_at: u64,
    now: u64,
) -> Result<(), Error> {
    IssuedChallenge::restore(copy(challenge), issued_at)
        .verify(result, key, origin, now, SINGLE_USE_LIFETIME)
        .map(|_| ())
}

/// The public key of RFC 7486 Appendix B, an SPKI written in base64url.
const APPENDIX_B_KEY: &str = concat!(
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAviE8fMrGIPZN9up94M28",
    "6o38B99fsz5cUqYHXXJlnHIi6gGKjqLgn3P7n4snUSQswLExrkhSr0TPhRDuPH_t",
    "fXLKLBbh17ofB7t7shnPKxmyZ69hCLbe7pB1HvaBzTxPC2KOqskDiDBOQ6-JLHQ8",
    "egXB14W-641RQt0CsC5nXzo92kPCdV4NZ45MW0ws3twCIUDCH0nibIG9SorrBbCl",
    "DPHQZS5Dk5pgS7P5hrAr634Zn4bzXhUnm7cON2x4rv83oqB3lRqjF4T9exEMyZBS",
    "L26m5KbK860uSOKywI0xp4ymnHMc6Led5qfEMnJC9PEI90tIMcgdHrmdHC_vpldG",
    "DQIDAQAB",
);

/// The `Authorization` value of RFC 7486 Appendix B, unfolded.
const APPENDIX_B_AUTHORIZATION: &str = concat!(
    r#"HOBA result="vesscamS2Kze4FFOg3e2UyCJPhuQ6_3_gzN-k_L6t3w."#,
    "pUE77w0LylHypHKhBqAiQHuGC751GiOVv4/7pSlo9jc=.Pm3yUW-sW5Q.",
    "VD-0LGVBVEVjfq4xEd35FjnOrIqzJ2OQMx5w8E52dgVvxFD6R0ryEsHcD31ykh0i",
    "4YIzIHXirx7bE4x9yP-9fMBCEwnHJsYwYQhfRpmScwAz-Ih1Hn4yORTb-U66miUz",
    "q04ZgTHm4jAj45afU20wYpGXY2r3W-FRKc6J6Glv_zI_ROghERalxgXG-QVGZrKP",
    "tG0V593Yf9IPnFSpLyW6fnxscCMWUA9T-4NjMdypI-Ze4HsC9J06tRTOunQdofr9",
    "6ZJ2i9LE6uKSUDLCD2oeEeSEvUR--4OGtrgjzYysHZkdVSxAi7OoQBK34EUWg9kI",
    r#"S13qQA43m4IMExkbApqrSg""#,
);

const APPENDIX_B_ORIGIN: &str = "https://example.com:443";

fn rsa_signing_key(algorithm: Algorithm) -> Box<dyn SigningKey> {
    provider()
        .signature(algorithm.signature_algorithm())
        .unwrap()
        .signing_key(PrivateKeyFormat::Pkcs8Der, &b64(TEST_KEY_RSA_PSS_PRIVATE))
        .unwrap()
}

fn rsa_verifying_key(algorithm: Algorithm) -> Box<dyn VerifyingKey> {
    provider()
        .signature(algorithm.signature_algorithm())
        .unwrap()
        .verifying_key(PublicKeyFormat::SpkiDer, &b64(TEST_KEY_RSA_PSS_PUBLIC))
        .unwrap()
}

fn appendix_b() -> (Box<dyn VerifyingKey>, ClientResult, HobaChallenge) {
    let spki = BASE64URL_NOPAD.decode(APPENDIX_B_KEY.as_bytes()).unwrap();
    let key = provider()
        .signature(SignatureAlgorithm::RsaPkcs1v15Sha256)
        .unwrap()
        .verifying_key(PublicKeyFormat::SpkiDer, &spki)
        .unwrap();
    let credentials = Credentials::parse(APPENDIX_B_AUTHORIZATION.as_bytes()).unwrap();
    let result = ClientResult::from_credentials(&credentials).unwrap();
    let issued =
        HobaChallenge::with_challenge("pUE77w0LylHypHKhBqAiQHuGC751GiOVv4/7pSlo9jc=", 10).unwrap();
    (key, result, issued)
}

/// RFC 7486 Appendix B: RSA-SHA256, no realm, origin
/// `https://example.com:443`.
#[test]
fn appendix_b_verifies() {
    let (key, result, issued) = appendix_b();
    assert_eq!(result.nonce(), "Pm3yUW-sW5Q");
    assert_eq!(result.signature().len(), 256);
    assert_eq!(
        result.to_credentials().unwrap().to_header_value(),
        APPENDIX_B_AUTHORIZATION
    );
    verify(&result, &*key, APPENDIX_B_ORIGIN, &issued, 1000, 1000).unwrap();
    // Not with another origin, a realm, or after max-age.
    assert_eq!(
        verify(
            &result,
            &*key,
            "https://example.com:8443",
            &issued,
            1000,
            1000
        ),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        verify(
            &result,
            &*key,
            "http://example.com:443",
            &issued,
            1000,
            1000
        ),
        Err(Error::InvalidSignature)
    );
    let with_realm = copy(&issued).with_realm(b"realm").unwrap();
    assert_eq!(
        verify(&result, &*key, APPENDIX_B_ORIGIN, &with_realm, 1000, 1000),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        verify(&result, &*key, APPENDIX_B_ORIGIN, &issued, 1000, 1011),
        Err(Error::Expired)
    );
}

/// The blob signed with the RSA key `test-key-rsa-pss` of RFC 9421
/// Appendix B.1.2 (`test-key-rsa` has unbalanced primes, which the
/// provider refuses for signing): RSASSA-PKCS1-v1_5 is deterministic, so
/// the signatures are fixed; they were computed independently with
/// Python's `cryptography`.
#[test]
fn deterministic_signatures() {
    let nonce = BASE64URL_NOPAD.encode(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    let origin = "https://www.example.com:8080";
    let challenge =
        HobaChallenge::with_challenge("w1d7yyrTbNcE5qjTjj2y6PbYJ7KJXr-FCFmzsS4uSGk", 60)
            .unwrap()
            .with_realm(b"hoba realm")
            .unwrap();
    let tbs = to_be_signed(
        &nonce,
        Algorithm::RsaSha256,
        origin,
        challenge.realm(),
        "test-key-rsa",
        challenge.challenge(),
    )
    .unwrap();
    assert_eq!(
        tbs,
        concat!(
            "22:AAECAwQFBgcICQoLDA0ODw1:028:https://www.example.com:808010:hoba realm",
            "12:test-key-rsa43:w1d7yyrTbNcE5qjTjj2y6PbYJ7KJXr-FCFmzsS4uSGk",
        )
        .as_bytes()
    );
    for (algorithm, expected) in [
        (
            Algorithm::RsaSha256,
            concat!(
                "VyqWqPEx7bZSz-6Ggw2rlT3U5xJPpW-78BVHkX9EvQrgVzhUH_3LFTehXw270rs062sld6CkGq33",
                "YtniZamHHmeC66wnzZ40gEo6XPBy6ldQPNxCvnhSQhsXHyEIAVIDyh6dvOffSvpKKT06Xn7bWs6R",
                "tBlCtcifThsCuJ9qlOAq-wo8hkrJ70SuDaVxGY-lbsoPL0mxp-uEbTG_xPhyDOQ-TYx1XbCZLntg",
                "mJm2UmMGzfx7np_FwdC4mdZPTy7vpA47_yBBtjsjh4tm2wJx1xQedePJtF739jDjpk9w4iW5_s9_",
                "_uL9ve4aZoTiMTqgzbNbsdLKhyCR9inlFfL1ew",
            ),
        ),
        (
            Algorithm::RsaSha1,
            concat!(
                "lv1EW2Heufdrp3shmlZdf5Mq-xgQBQHK_CDdy1FXLX8BEkZCKpx-ZOcGtTkt89tRv4mOcd8LVLeI",
                "z98MzjO0CbY6fWWlCUC5gopA4k-OcpH1tSOFyGP_PgsEcgG8bdPnMYGqPrZ3rOTbJaraAqT-ryrs",
                "luGYdrpMWcvOTTGf0YkozLTRpn8W1c1QKkEF805gTCTgEEBe0OWaQQ2wqPh94yNucZp2qBhmzcxT",
                "FwlfCqcP-EmQV-moAZhG4OC0hRDQBdxnT0V8ynkQ7Xr9h3b7LtlJs4X9Sf9RNdi9BfYCTy5BeMWd",
                "_4W2rGfE2INP5pRHGnMNw2uimGejzTFutQp1_A",
            ),
        ),
    ] {
        let key = rsa_signing_key(algorithm);
        let result =
            ClientResult::sign_with_nonce(&*key, "test-key-rsa", origin, &challenge, &nonce)
                .unwrap();
        assert_eq!(
            result.encode(),
            format!("test-key-rsa.w1d7yyrTbNcE5qjTjj2y6PbYJ7KJXr-FCFmzsS4uSGk.{nonce}.{expected}")
        );
        let header = result.to_credentials().unwrap().to_header_value();
        let parsed =
            ClientResult::from_credentials(&Credentials::parse(header.as_bytes()).unwrap())
                .unwrap();
        verify(
            &parsed,
            &*rsa_verifying_key(algorithm),
            origin,
            &challenge,
            0,
            60,
        )
        .unwrap();
    }
}

#[test]
fn random_round_trip() {
    let origin = "https://www.example.com:443";
    let key = rsa_signing_key(Algorithm::RsaSha256);
    let challenge = HobaChallenge::new(provider(), 30).unwrap();
    let other = HobaChallenge::new(provider(), 30).unwrap();
    assert_ne!(challenge.challenge(), other.challenge());
    assert_eq!(challenge.challenge().len(), 43);
    // The challenge goes through `WWW-Authenticate`.
    let header = challenge.to_challenge().unwrap().to_header_value();
    let received = HobaChallenge::parse(
        &whitetext_core::auth::Challenge::parse_list(header.as_bytes()).unwrap()[0],
    )
    .unwrap();
    assert_eq!(received, challenge);
    let first = ClientResult::sign(provider(), &*key, "kid", origin, &received).unwrap();
    let second = ClientResult::sign(provider(), &*key, "kid", origin, &received).unwrap();
    assert_ne!(first.nonce(), second.nonce());
    assert_eq!(first.nonce().len(), 22);
    let public = key.verifying_key();
    verify(&first, &*public, origin, &challenge, 100, 130).unwrap();
    verify(&second, &*public, origin, &challenge, 100, 100).unwrap();
}

#[test]
fn verification_failures() {
    let origin = "https://www.example.com:443";
    let key = rsa_signing_key(Algorithm::RsaSha256);
    let public = key.verifying_key();
    let challenge = HobaChallenge::with_challenge("abc", 10).unwrap();
    let result = ClientResult::sign_with_nonce(&*key, "kid", origin, &challenge, "n").unwrap();
    verify(&result, &*public, origin, &challenge, 100, 110).unwrap();

    // Wrong origin.
    assert_eq!(
        verify(
            &result,
            &*public,
            "https://evil.example:443",
            &challenge,
            100,
            100
        ),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        verify(
            &result,
            &*public,
            "https://www.example.com",
            &challenge,
            100,
            100
        ),
        Err(Error::InvalidOrigin)
    );
    // Expired challenge; a clock before the issue time is not expiry.
    assert_eq!(
        verify(&result, &*public, origin, &challenge, 100, 111),
        Err(Error::Expired)
    );
    assert_eq!(
        verify(&result, &*public, origin, &challenge, 100, u64::MAX),
        Err(Error::Expired)
    );
    assert!(verify(&result, &*public, origin, &challenge, 100, 0).is_ok());
    // max-age 0: one signature, within the caller's lifetime.
    let once = HobaChallenge::with_challenge("abc", 0).unwrap();
    assert!(verify(&result, &*public, origin, &once, 0, SINGLE_USE_LIFETIME).is_ok());
    assert_eq!(
        verify(&result, &*public, origin, &once, 0, SINGLE_USE_LIFETIME + 1),
        Err(Error::Expired)
    );
    assert_eq!(
        verify(&result, &*public, origin, &once, 0, u64::MAX),
        Err(Error::Expired)
    );
    // Another challenge.
    let other = HobaChallenge::with_challenge("abd", 10).unwrap();
    assert_eq!(
        verify(&result, &*public, origin, &other, 100, 100),
        Err(Error::ChallengeMismatch)
    );
    // Wrong algorithm: the key registered as RSA-SHA1.
    assert_eq!(
        verify(
            &result,
            &*rsa_verifying_key(Algorithm::RsaSha1),
            origin,
            &challenge,
            100,
            100
        ),
        Err(Error::InvalidSignature)
    );
    // Not a HOBA algorithm.
    let ed25519 = provider().signature(SignatureAlgorithm::Ed25519).unwrap();
    let ed_public = ed25519
        .verifying_key(PublicKeyFormat::SpkiDer, &b64(TEST_KEY_ED25519_PUBLIC))
        .unwrap();
    assert_eq!(
        verify(&result, &*ed_public, origin, &challenge, 100, 100),
        Err(Error::UnsupportedAlgorithm)
    );
    let ed_private = ed25519
        .signing_key(PrivateKeyFormat::Pkcs8Der, &b64(TEST_KEY_ED25519_PRIVATE))
        .unwrap();
    assert_eq!(
        ClientResult::sign_with_nonce(&*ed_private, "kid", origin, &challenge, "n"),
        Err(Error::UnsupportedAlgorithm)
    );
    // Another key.
    let (other_key, ..) = appendix_b();
    assert_eq!(
        verify(&result, &*other_key, origin, &challenge, 100, 100),
        Err(Error::InvalidSignature)
    );
    // Tampered fields: the kid, the nonce, the signature.
    let encoded = result.encode();
    for tampered in [
        encoded.replacen("kid.", "kie.", 1),
        encoded.replacen(".n.", ".m.", 1),
        format!("{}AAAA", &encoded[..encoded.len() - 4]),
    ] {
        let tampered = ClientResult::parse(tampered.as_bytes()).unwrap();
        assert_eq!(
            verify(&tampered, &*public, origin, &challenge, 100, 100),
            Err(Error::InvalidSignature)
        );
    }
    // A truncated signature.
    let truncated = ClientResult::parse(b"kid.abc.n.AAAA").unwrap();
    assert_eq!(
        verify(&truncated, &*public, origin, &challenge, 100, 100),
        Err(Error::InvalidSignature)
    );
    // Bad base64url in the signature (standard base64 characters).
    let standard = format!("kid.abc.n.{}", BASE64.encode(result.signature()));
    assert!(standard.contains('/') || standard.contains('+') || standard.ends_with('='));
    assert_eq!(
        ClientResult::parse(standard.as_bytes()),
        Err(Error::Malformed)
    );
}

#[test]
fn signing_refuses_bad_fields() {
    let key = rsa_signing_key(Algorithm::RsaSha256);
    let challenge = HobaChallenge::with_challenge("abc", 10).unwrap();
    let sign = |kid: &str, origin: &str, nonce: &str| {
        ClientResult::sign_with_nonce(&*key, kid, origin, &challenge, nonce)
    };
    assert_eq!(sign("kid", "https://h:1", "n.n"), Err(Error::Malformed));
    assert_eq!(sign("k/d", "https://h:1", "n"), Err(Error::Malformed));
    assert_eq!(sign("kid", "https://h", "n"), Err(Error::InvalidOrigin));
}

#[test]
fn single_use_is_structural() {
    let origin = "https://www.example.com:443";
    let key = rsa_signing_key(Algorithm::RsaSha256);
    let public = key.verifying_key();
    // max-age=0: the challenge is spent by the first signature.
    let once = HobaChallenge::with_challenge("abc", 0).unwrap();
    let result = ClientResult::sign_with_nonce(&*key, "kid", origin, &once, "n").unwrap();
    let issued = copy(&once).issue(100);
    assert_eq!(issued.challenge(), &once);
    assert_eq!(issued.issued_at(), 100);
    assert_eq!(
        issued.to_challenge().unwrap().to_header_value(),
        "HOBA challenge=abc, max-age=0"
    );
    let spent = issued.verify(&result, &*public, origin, 130, 30).unwrap();
    assert!(spent.is_none());
    // A zero lifetime allows the issue second only.
    let issued = IssuedChallenge::restore(copy(&once), 100);
    assert_eq!(
        issued.verify(&result, &*public, origin, 101, 0),
        Err(Error::Expired)
    );
    // max-age=10: given back while it may sign again.
    let challenge = HobaChallenge::with_challenge("abc", 10).unwrap();
    let issued = challenge.issue(100);
    let again = issued
        .verify(&result, &*public, origin, 105, 0)
        .unwrap()
        .unwrap();
    let again = again
        .verify(&result, &*public, origin, 110, 0)
        .unwrap()
        .unwrap();
    assert_eq!(
        again.verify(&result, &*public, origin, 111, 0),
        Err(Error::Expired)
    );
    // The origin is normalized on both sides.
    let upper =
        ClientResult::sign_with_nonce(&*key, "kid", "HTTPS://WWW.Example.COM:443", &once, "n")
            .unwrap();
    assert_eq!(upper.signature(), result.signature());
    assert!(verify(&upper, &*public, "https://www.EXAMPLE.com:443", &once, 0, 0).is_ok());
}
