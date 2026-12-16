//! The signatures of RFC 9421: §3, §2.4, §4.3, §5.1 and Appendix B,
//! with the keys of Appendix B.1.
#![cfg(feature = "rustcrypto")]

use alloc::boxed::Box;
use alloc::format;

use whitetext_core::sf::Key;
use whitetext_core::{RequestHead, Scheme};

use super::super::*;
use super::{REQUEST_DIGEST, RESPONSE_DIGEST, b64, base, headers, request, section_2_4};
use super::{test_request, test_response};
use crate::crypto::rustcrypto::provider;
use crate::crypto::{
    HashAlgorithm, HmacKey, PrivateKeyFormat, PublicKeyFormat, SignatureAlgorithm, SigningKey,
    VerifyingKey,
};
use crate::test_keys;

/// A time after every `created` of the examples.
pub(super) const NOW: i64 = 1618884480;

/// The keys of RFC 9421 Appendix B.1, by `keyid`.
pub(super) struct RfcKeys {
    rsa: Box<dyn VerifyingKey>,
    rsa_pss: Box<dyn VerifyingKey>,
    ecc_p256: Box<dyn VerifyingKey>,
    ed25519: Box<dyn VerifyingKey>,
    hmac: HmacKey,
}

fn verifying(alg: SignatureAlgorithm, format: PublicKeyFormat, key: &str) -> Box<dyn VerifyingKey> {
    let scheme = provider().signature(alg).unwrap();
    scheme.verifying_key(format, &test_keys::b64(key)).unwrap()
}

fn signing(alg: SignatureAlgorithm, format: PrivateKeyFormat, key: &str) -> Box<dyn SigningKey> {
    let scheme = provider().signature(alg).unwrap();
    scheme.signing_key(format, &test_keys::b64(key)).unwrap()
}

/// `test-key-rsa-pss`.
pub(super) fn rsa_pss() -> Box<dyn SigningKey> {
    let pkcs8 = test_keys::TEST_KEY_RSA_PSS_PRIVATE;
    signing(
        SignatureAlgorithm::RsaPssSha512,
        PrivateKeyFormat::Pkcs8Der,
        pkcs8,
    )
}

/// `test-key-ecc-p256`.
pub(super) fn ecc_p256() -> Box<dyn SigningKey> {
    let sec1 = test_keys::TEST_KEY_ECC_P256_PRIVATE;
    signing(
        SignatureAlgorithm::EcdsaP256Sha256,
        PrivateKeyFormat::Sec1Der,
        sec1,
    )
}

/// `test-key-ed25519`.
pub(super) fn ed25519() -> Box<dyn SigningKey> {
    let pkcs8 = test_keys::TEST_KEY_ED25519_PRIVATE;
    signing(
        SignatureAlgorithm::Ed25519,
        PrivateKeyFormat::Pkcs8Der,
        pkcs8,
    )
}

/// `test-shared-secret`, with SHA-256.
pub(super) fn shared_secret() -> HmacKey {
    let sha256 = provider().hash(HashAlgorithm::Sha256).unwrap();
    HmacKey::new(sha256, &test_keys::b64(test_keys::TEST_SHARED_SECRET))
}

impl RfcKeys {
    pub(super) fn new() -> Self {
        use test_keys::*;
        Self {
            rsa: verifying(
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                PublicKeyFormat::Pkcs1Der,
                TEST_KEY_RSA_PUBLIC,
            ),
            rsa_pss: verifying(
                SignatureAlgorithm::RsaPssSha512,
                PublicKeyFormat::SpkiDer,
                TEST_KEY_RSA_PSS_PUBLIC,
            ),
            ecc_p256: verifying(
                SignatureAlgorithm::EcdsaP256Sha256,
                PublicKeyFormat::SpkiDer,
                TEST_KEY_ECC_P256_PUBLIC,
            ),
            ed25519: verifying(
                SignatureAlgorithm::Ed25519,
                PublicKeyFormat::SpkiDer,
                TEST_KEY_ED25519_PUBLIC,
            ),
            hmac: shared_secret(),
        }
    }
}

impl KeyLookup for RfcKeys {
    fn lookup(&self, keyid: Option<&str>, _: Option<Algorithm>) -> Option<VerifyKey<'_>> {
        let key = match keyid? {
            "test-key-rsa" => &self.rsa,
            "test-key-rsa-pss" => &self.rsa_pss,
            "test-key-ecc-p256" => &self.ecc_p256,
            "test-key-ed25519" => &self.ed25519,
            "test-shared-secret" => return Some(VerifyKey::Hmac(&self.hmac)),
            _ => return None,
        };
        Some(VerifyKey::Asymmetric(&**key))
    }
}

/// Verifies the signature of `label` given as field values.
pub(super) fn verify_fields(
    message: &Message<'_>,
    label: &str,
    input: &str,
    signature: &str,
    policy: &VerifyPolicy,
) -> Result<Verified, Error> {
    let input = SignatureInputField::parse_lines([input], 16, 64)?;
    let signatures = SignatureField::parse_lines([signature], 16)?;
    verify_with_fields(
        message,
        &input,
        &signatures,
        Some(label),
        &RfcKeys::new(),
        policy,
    )
}

/// One example: its signature base, its `Signature-Input` value, the
/// signature of the RFC (Base64), verified, and a signature of ours,
/// verified, that `sign` returns.
fn check(
    message: &Message<'_>,
    label: &str,
    params: SignatureParams,
    base_lines: &[&str],
    input: &str,
    rfc_signature: &str,
    key: SignKey<'_>,
) -> MessageSignature {
    let config = Config::new();
    let policy = VerifyPolicy::new(NOW);
    assert_eq!(
        signature_base(message, &params, &config).unwrap(),
        base(base_lines)
    );
    let rfc_signature = format!("{label}=:{rfc_signature}:");
    let verified = verify_fields(message, label, input, &rfc_signature, &policy).unwrap();
    assert_eq!(verified.label().as_str(), label);
    assert_eq!(verified.params(), &params);
    assert_eq!(Some(verified.algorithm()), key.algorithm().ok());
    let ours = sign(message, Key::new(label).unwrap(), params, key, &config).unwrap();
    assert_eq!(ours.signature_input().unwrap().as_bytes(), input.as_bytes());
    let signature = ours.signature().unwrap();
    let signature = signature.to_str().unwrap();
    verify_fields(message, label, input, signature, &policy).unwrap();
    ours
}

#[test]
fn figure_2_sections_3_1_and_3_2() {
    let head = test_request();
    let params = SignatureParams::new([
        Derived::Method.into(),
        Derived::Authority.into(),
        Derived::Path.into(),
        ComponentId::field("content-digest"),
        ComponentId::field("content-length"),
        ComponentId::field("content-type"),
    ])
    .with_created(1618884473)
    .with_keyid("test-key-rsa-pss");
    let input = concat!(
        "sig1=(\"@method\" \"@authority\" \"@path\" \"content-digest\" ",
        "\"content-length\" \"content-type\");created=1618884473",
        ";keyid=\"test-key-rsa-pss\"",
    );
    let signature = concat!(
        "HIbjHC5rS0BYaa9v4QfD4193TORw7u9edguPh0AW3dMq9WImrlFrCGUDih47vAxi4L2",
        "YRZ3XMJc1uOKk/J0ZmZ+wcta4nKIgBkKq0rM9hs3CQyxXGxHLMCy8uqK488o+9jrptQ",
        "+xFPHK7a9sRL1IXNaagCNN3ZxJsYapFj+JXbmaI5rtAdSfSvzPuBCh+ARHBmWuNo1Uz",
        "VVdHXrl8ePL4cccqlazIJdC4QEjrF+Sn4IxBQzTZsL9y9TP5FsZYzHvDqbInkTNigBc",
        "E9cKOYNFCn4D/WM7F6TNuZO9EgtzepLWcjTymlHzK7aXq6Am6sfOrpIC49yXjj3ae6H",
        "RalVc/g==",
    );
    let key = rsa_pss();
    let ours = check(
        &(&head).into(),
        "sig1",
        params,
        &[
            "\"@method\": POST",
            "\"@authority\": example.com",
            "\"@path\": /foo",
            &format!("\"content-digest\": {REQUEST_DIGEST}"),
            "\"content-length\": 18",
            "\"content-type\": application/json",
            concat!(
                "\"@signature-params\": (\"@method\" \"@authority\" \"@path\" ",
                "\"content-digest\" \"content-length\" \"content-type\")",
                ";created=1618884473;keyid=\"test-key-rsa-pss\"",
            ),
        ],
        input,
        signature,
        SignKey::Asymmetric(&*key),
    );
    // RSA-PSS is randomized: a signature of ours is not the RFC's.
    assert_ne!(ours.signature_bytes(), b64(signature));
    assert_eq!(ours.signature_bytes().len(), 256);
}

#[test]
fn minimal_signature_b_2_1() {
    let head = test_request();
    let params = SignatureParams::new([])
        .with_created(1618884473)
        .with_keyid("test-key-rsa-pss")
        .with_nonce("b3k2pp5k7z-50gnwp.yemd");
    let key = rsa_pss();
    check(
        &(&head).into(),
        "sig-b21",
        params,
        &[concat!(
            "\"@signature-params\": ();created=1618884473;keyid=\"test-key-rsa-pss\"",
            ";nonce=\"b3k2pp5k7z-50gnwp.yemd\"",
        )],
        concat!(
            "sig-b21=();created=1618884473;keyid=\"test-key-rsa-pss\"",
            ";nonce=\"b3k2pp5k7z-50gnwp.yemd\"",
        ),
        concat!(
            "d2pmTvmbncD3xQm8E9ZV2828BjQWGgiwAaw5bAkgibUopemLJcWDy/lkbbHAve4cRAtx31Iq786U7it++w",
            "gGxbtRxf8Udx7zFZsckzXaJMkA7ChG52eSkFxykJeNqsrWH5S+oxNFlD4dzVuwe8DhTSja8xxbR/Z2cOGd",
            "CbzR72rgFWhzx2VjBqJzsPLMIQKhO4DGezXehhWwE56YCE+O6c0mKZsfxVrogUvA4HELjVKWmAvtl6UnCh",
            "8jYzuVG5WSb/QEVPnP5TmcAnLH1g+s++v6d4s8m0gCw1fV5/SITLq9mhho8K3+7EPYTU8IU1bLhdxO5Nyt",
            "8C8ssinQ98Xw9Q==",
        ),
        SignKey::Asymmetric(&*key),
    );
}

#[test]
fn selective_components_b_2_2() {
    let head = test_request();
    let params = SignatureParams::new([
        Derived::Authority.into(),
        ComponentId::field("content-digest"),
        ComponentId::query_param("Pet"),
    ])
    .with_created(1618884473)
    .with_keyid("test-key-rsa-pss")
    .with_tag("header-example");
    let key = rsa_pss();
    check(
        &(&head).into(),
        "sig-b22",
        params,
        &[
            "\"@authority\": example.com",
            &format!("\"content-digest\": {REQUEST_DIGEST}"),
            "\"@query-param\";name=\"Pet\": dog",
            concat!(
                "\"@signature-params\": (\"@authority\" \"content-digest\" ",
                "\"@query-param\";name=\"Pet\");created=1618884473",
                ";keyid=\"test-key-rsa-pss\";tag=\"header-example\"",
            ),
        ],
        concat!(
            "sig-b22=(\"@authority\" \"content-digest\" \"@query-param\";name=\"Pet\")",
            ";created=1618884473;keyid=\"test-key-rsa-pss\";tag=\"header-example\"",
        ),
        concat!(
            "LjbtqUbfmvjj5C5kr1Ugj4PmLYvx9wVjZvD9GsTT4F7GrcQEdJzgI9qHxICagShLRiLMlAJjtq6N4CDfKt",
            "jvuJyE5qH7KT8UCMkSowOB4+ECxCmT8rtAmj/0PIXxi0A0nxKyB09RNrCQibbUjsLS/2YyFYXEu4TRJQzR",
            "w1rLEuEfY17SARYhpTlaqwZVtR8NV7+4UKkjqpcAoFqWFQh62s7Cl+H2fjBSpqfZUJcsIk4N6wiKYd4je2",
            "U/lankenQ99PZfB4jY3I5rSV2DSBVkSFsURIjYErOs0tFTQosMTAoxk//0RoKUqiYY8Bh0aaUEb0rQl3/X",
            "aVe4bXTugEjHSw==",
        ),
        SignKey::Asymmetric(&*key),
    );
}

#[test]
fn full_coverage_b_2_3() {
    let head = test_request();
    let params = SignatureParams::new([
        ComponentId::field("date"),
        Derived::Method.into(),
        Derived::Path.into(),
        Derived::Query.into(),
        Derived::Authority.into(),
        ComponentId::field("content-type"),
        ComponentId::field("content-digest"),
        ComponentId::field("content-length"),
    ])
    .with_created(1618884473)
    .with_keyid("test-key-rsa-pss");
    let key = rsa_pss();
    check(
        &(&head).into(),
        "sig-b23",
        params,
        &[
            "\"date\": Tue, 20 Apr 2021 02:07:55 GMT",
            "\"@method\": POST",
            "\"@path\": /foo",
            "\"@query\": ?param=Value&Pet=dog",
            "\"@authority\": example.com",
            "\"content-type\": application/json",
            &format!("\"content-digest\": {REQUEST_DIGEST}"),
            "\"content-length\": 18",
            concat!(
                "\"@signature-params\": (\"date\" \"@method\" \"@path\" \"@query\" ",
                "\"@authority\" \"content-type\" \"content-digest\" \"content-length\")",
                ";created=1618884473;keyid=\"test-key-rsa-pss\"",
            ),
        ],
        concat!(
            "sig-b23=(\"date\" \"@method\" \"@path\" \"@query\" \"@authority\" ",
            "\"content-type\" \"content-digest\" \"content-length\")",
            ";created=1618884473;keyid=\"test-key-rsa-pss\"",
        ),
        concat!(
            "bbN8oArOxYoyylQQUU6QYwrTuaxLwjAC9fbY2F6SVWvh0yBiMIRGOnMYwZ/5MR6fb0Kh1rIRASVxFkeGt6",
            "83+qRpRRU5p2voTp768ZrCUb38K0fUxN0O0iC59DzYx8DFll5GmydPxSmme9v6ULbMFkl+V5B1TP/yPViV",
            "7KsLNmvKiLJH1pFkh/aYA2HXXZzNBXmIkoQoLd7YfW91kE9o/CCoC1xMy7JA1ipwvKvfrs65ldmlu9bpG6",
            "A9BmzhuzF8Eim5f8ui9eH8LZH896+QIF61ka39VBrohr9iyMUJpvRX2Zbhl5ZJzSRxpJyoEZAFL2FUo5fT",
            "IztsDZKEgM4cUA==",
        ),
        SignKey::Asymmetric(&*key),
    );
}

#[test]
fn response_ecdsa_b_2_4() {
    let head = test_response();
    let params = SignatureParams::new([
        Derived::Status.into(),
        ComponentId::field("content-type"),
        ComponentId::field("content-digest"),
        ComponentId::field("content-length"),
    ])
    .with_created(1618884473)
    .with_keyid("test-key-ecc-p256");
    let key = ecc_p256();
    let ours = check(
        &(&head).into(),
        "sig-b24",
        params,
        &[
            "\"@status\": 200",
            "\"content-type\": application/json",
            &format!("\"content-digest\": {RESPONSE_DIGEST}"),
            "\"content-length\": 23",
            concat!(
                "\"@signature-params\": (\"@status\" \"content-type\" \"content-digest\" ",
                "\"content-length\");created=1618884473;keyid=\"test-key-ecc-p256\"",
            ),
        ],
        concat!(
            "sig-b24=(\"@status\" \"content-type\" \"content-digest\" \"content-length\")",
            ";created=1618884473;keyid=\"test-key-ecc-p256\"",
        ),
        concat!(
            "wNmSUAhwb5LxtOtOpNa6W5xj067m5hFrj0XQ4fvpaCLx0NKocgPquLgyahnzDnDAUy5eCdlYUEkLIj+32o",
            "iasw==",
        ),
        SignKey::Asymmetric(&*key),
    );
    // The signature is r || s, not DER.
    assert_eq!(ours.signature_bytes().len(), 64);
}

#[test]
fn hmac_b_2_5() {
    let head = test_request();
    let params = SignatureParams::new([
        ComponentId::field("date"),
        Derived::Authority.into(),
        ComponentId::field("content-type"),
    ])
    .with_created(1618884473)
    .with_keyid("test-shared-secret");
    let key = shared_secret();
    let signature = "pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=";
    let ours = check(
        &(&head).into(),
        "sig-b25",
        params,
        &[
            "\"date\": Tue, 20 Apr 2021 02:07:55 GMT",
            "\"@authority\": example.com",
            "\"content-type\": application/json",
            concat!(
                "\"@signature-params\": (\"date\" \"@authority\" \"content-type\")",
                ";created=1618884473;keyid=\"test-shared-secret\"",
            ),
        ],
        concat!(
            "sig-b25=(\"date\" \"@authority\" \"content-type\")",
            ";created=1618884473;keyid=\"test-shared-secret\"",
        ),
        signature,
        SignKey::Hmac(&key),
    );
    // HMAC is deterministic: the same signature as the RFC.
    assert_eq!(
        ours.signature().unwrap().as_bytes(),
        format!("sig-b25=:{signature}:").as_bytes()
    );
}

#[test]
fn ed25519_b_2_6() {
    let head = test_request();
    let params = SignatureParams::new([
        ComponentId::field("date"),
        Derived::Method.into(),
        Derived::Path.into(),
        Derived::Authority.into(),
        ComponentId::field("content-type"),
        ComponentId::field("content-length"),
    ])
    .with_created(1618884473)
    .with_keyid("test-key-ed25519");
    let key = ed25519();
    let signature = concat!(
        "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpB",
        "KRCw==",
    );
    let ours = check(
        &(&head).into(),
        "sig-b26",
        params,
        &[
            "\"date\": Tue, 20 Apr 2021 02:07:55 GMT",
            "\"@method\": POST",
            "\"@path\": /foo",
            "\"@authority\": example.com",
            "\"content-type\": application/json",
            "\"content-length\": 18",
            concat!(
                "\"@signature-params\": (\"date\" \"@method\" \"@path\" \"@authority\" ",
                "\"content-type\" \"content-length\");created=1618884473",
                ";keyid=\"test-key-ed25519\"",
            ),
        ],
        concat!(
            "sig-b26=(\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" ",
            "\"content-length\");created=1618884473;keyid=\"test-key-ed25519\"",
        ),
        signature,
        SignKey::Asymmetric(&*key),
    );
    // Ed25519 is deterministic: the same signature as the RFC.
    assert_eq!(ours.signature_bytes(), b64(signature));
}

#[test]
fn request_components_in_a_response_section_2_4() {
    let (response, request) = section_2_4();
    let policy = VerifyPolicy::new(NOW);
    // The client's signature of the request.
    let input = concat!(
        "sig1=(\"@method\" \"@authority\" \"@path\" \"@query\" \"content-digest\" ",
        "\"content-type\" \"content-length\");created=1618884475",
        ";keyid=\"test-key-rsa-pss\"",
    );
    let signature = concat!(
        "sig1=:e8UJ5wMiRaonlth5ERtE8GIiEH7Akcr493nQ07VPNo6y3qvjdKt0fo8VHO8xXDjmtYoatGYBGJVl",
        "MfIp06eVMEyNW2I4vN7XDAz7m5v1108vGzaDljrd0H8+SJ28g7bzn6h2xeL/8q+qUwahWA/JmC8aOC9iVn",
        "wbOKCc0WSrLgWQwTY6VLp42Qt7jjhYT5W7/wCvfK9A1VmHH1lJXsV873Z6hpxesd50PSmO+xaNeYvDLvVd",
        "Zlhtw5PCtUYzKjHqwmaQ6DEuM8udRjYsoNqp2xZKcuCO1nKc0V3RjpqMZLuuyVbHDAbCzr0pg2d2VM/OC3",
        "3JAU7meEjjaNz+d7LWPg==:",
    );
    verify_fields(&(&request).into(), "sig1", input, signature, &policy).unwrap();
    let message: Message<'_> = ResponseContext::new(&response)
        .with_request(RequestContext::new(&request))
        .into();
    // The response signatures, without and with the query.
    let first = (
        concat!(
            "reqres=(\"@status\" \"content-digest\" \"content-type\" \"@authority\";req ",
            "\"@method\";req \"@path\";req \"content-digest\";req)",
            ";created=1618884479;keyid=\"test-key-ecc-p256\"",
        ),
        concat!(
            "reqres=:dMT/A/76ehrdBTD/2Xx8QuKV6FoyzEP/I9hdzKN8LQJLNgzU4W767HK05rx1i8meNQQgQPgQ",
            "p8wq2ive3tV5Ag==:",
        ),
    );
    let second = (
        concat!(
            "reqres=(\"@status\" \"content-digest\" \"content-type\" \"@authority\";req ",
            "\"@method\";req \"@path\";req \"@query\";req \"content-digest\";req ",
            "\"content-type\";req \"content-length\";req)",
            ";created=1618884479;keyid=\"test-key-ecc-p256\"",
        ),
        concat!(
            "reqres=:C73J41GVKc+TYXbSobvZf0CmNcptRiWN+NY1Or0A36ISg6ymdRN6ZgR2QfrtopFNzqAyv+Ce",
            "WrMsNbcV2Ojsgg==:",
        ),
    );
    for (input, signature) in [first, second] {
        let verified = verify_fields(&message, "reqres", input, signature, &policy).unwrap();
        assert_eq!(verified.algorithm(), Algorithm::EcdsaP256Sha256);
        // Without the request, the `req` components are missing.
        let alone = Message::from(&response);
        let result = verify_fields(&alone, "reqres", input, signature, &policy);
        assert!(
            matches!(result, Err(Error::MissingComponent { .. })),
            "{result:?}"
        );
    }
    // Another request fails.
    let other = super::request(
        "POST",
        "/bar?param=Value&Pet=dog",
        &[("Host", "example.com")],
    );
    let message: Message<'_> = ResponseContext::new(&response)
        .with_request(RequestContext::new(&other))
        .into();
    let result = verify_fields(&message, "reqres", first.0, first.1, &policy);
    assert!(
        matches!(result, Err(Error::MissingComponent { .. })),
        "{result:?}"
    );
}

const SECTION_4_3_INPUT: &str = concat!(
    "sig1=(\"@method\" \"@authority\" \"@path\" \"content-digest\" \"content-type\" ",
    "\"content-length\");created=1618884475;keyid=\"test-key-ecc-p256\", ",
    "proxy_sig=(\"@method\" \"@authority\" \"@path\" \"content-digest\" ",
    "\"content-type\" \"content-length\" \"forwarded\");created=1618884480",
    ";keyid=\"test-key-rsa\";alg=\"rsa-v1_5-sha256\";expires=1618884540",
);

const SECTION_4_3_SIGNATURE: &str = concat!(
    "sig1=:X5spyd6CFnAG5QnDyHfqoSNICd+BUP4LYMz2Q0JXlb//4Ijpzp+kve2w4NIyqeAuM7jTDX+sNalz",
    "A8ESSaHD3A==:, ",
    "proxy_sig=:S6ZzPXSdAMOPjN/6KXfXWNO/f7V6cHm7BXYUh3YD/fRad4BCaRZxP+JH+8XY1I6+8Cy+CM5",
    "g92iHgxtRPz+MjniOaYmdkDcnL9cCpXJleXsOckpURl49GwiyUpZ10KHgOEe11sx3G2gxI8S0jnxQB+Pu6",
    "8U9vVcasqOWAEObtNKKZd8tSFu7LB5YAv0RAGhB8tmpv7sFnIm9y+7X5kXQfi8NMaZaA8i2ZHwpBdg7a6C",
    "MfwnnrtflzvZdXAsD3LH2TwevU+/PBPv0B6NMNk93wUs/vfJvye+YuI87HU38lZHowtznbLVdp770I6VHR",
    "6WfgS9ddzirrswsE1w5o0LV/g==:",
);

#[test]
fn multiple_signatures_section_4_3() {
    let policy = VerifyPolicy::new(NOW);
    let (client_input, proxy_input) = SECTION_4_3_INPUT.split_once(", ").unwrap();
    let (client_sig, proxy_sig) = SECTION_4_3_SIGNATURE.split_once(", ").unwrap();
    // The client's signature, of the request it sent. RFC 9421 says it
    // used `test-key-rsa-pss`; its `keyid` and its 64 bytes are those of
    // `test-key-ecc-p256`, which verifies it.
    let mut client = test_request();
    client.headers.extend(headers(&[
        ("Signature-Input", client_input),
        ("Signature", client_sig),
    ]));
    let verified = verify(&(&client).into(), None, &RfcKeys::new(), &policy).unwrap();
    assert_eq!(verified.algorithm(), Algorithm::EcdsaP256Sha256);
    // The proxy's signature base.
    let lines = [
        ("Host", "origin.host.internal.example"),
        ("Date", "Tue, 20 Apr 2021 02:07:56 GMT"),
        ("Content-Type", "application/json"),
        ("Content-Length", "18"),
        ("Forwarded", "for=192.0.2.123;host=example.com;proto=https"),
        ("Content-Digest", REQUEST_DIGEST),
    ];
    let forwarded = request("POST", "/foo?param=Value&Pet=dog", &lines);
    let params = SignatureParams::new([
        Derived::Method.into(),
        Derived::Authority.into(),
        Derived::Path.into(),
        ComponentId::field("content-digest"),
        ComponentId::field("content-type"),
        ComponentId::field("content-length"),
        ComponentId::field("forwarded"),
    ])
    .with_created(1618884480)
    .with_keyid("test-key-rsa")
    .with_alg(Algorithm::RsaV1_5Sha256)
    .with_expires(1618884540);
    let expected = base(&[
        "\"@method\": POST",
        "\"@authority\": origin.host.internal.example",
        "\"@path\": /foo",
        &format!("\"content-digest\": {REQUEST_DIGEST}"),
        "\"content-type\": application/json",
        "\"content-length\": 18",
        "\"forwarded\": for=192.0.2.123;host=example.com;proto=https",
        concat!(
            "\"@signature-params\": (\"@method\" \"@authority\" \"@path\" ",
            "\"content-digest\" \"content-type\" \"content-length\" \"forwarded\")",
            ";created=1618884480;keyid=\"test-key-rsa\";alg=\"rsa-v1_5-sha256\"",
            ";expires=1618884540",
        ),
    ]);
    let config = Config::new();
    assert_eq!(
        signature_base(&(&forwarded).into(), &params, &config).unwrap(),
        expected
    );
    // Both signatures in the forwarded request, in fields of two lines.
    let mut signed = forwarded.clone();
    signed.headers.extend(headers(&[
        ("Signature-Input", client_input),
        ("Signature", client_sig),
        ("Signature-Input", proxy_input),
        ("Signature", proxy_sig),
    ]));
    let fields = &signed.headers;
    let input = SignatureInputField::parse_lines(fields.get_all("signature-input"), 16, 64);
    let input = input.unwrap();
    assert_eq!(input.serialize().unwrap(), SECTION_4_3_INPUT);
    assert_eq!(input.get("proxy_sig"), Some(&params));
    let signatures = SignatureField::parse_lines(fields.get_all("signature"), 16).unwrap();
    assert_eq!(signatures.serialize().unwrap(), SECTION_4_3_SIGNATURE);
    let keys = RfcKeys::new();
    let message = Message::from(&signed);
    // The proxy's signature verifies; the client's, of the changed
    // authority, no longer does.
    let verified = verify(&message, Some("proxy_sig"), &keys, &policy).unwrap();
    assert_eq!(verified.algorithm(), Algorithm::RsaV1_5Sha256);
    assert_eq!(verified.params(), &params);
    let result = verify(&message, Some("sig1"), &keys, &policy);
    assert!(matches!(result, Err(Error::BadSignature)));
    // Without a label, the first signature that verifies.
    let verified = verify(&message, None, &keys, &policy).unwrap();
    assert_eq!(verified.label().as_str(), "proxy_sig");
    // Past `expires`, the proxy's signature is refused; without a
    // label, the error is the first label's.
    let late = VerifyPolicy::new(1618884541);
    let result = verify(&message, Some("proxy_sig"), &keys, &late);
    assert!(matches!(result, Err(Error::Expired)));
    let result = verify(&message, None, &keys, &late);
    assert!(matches!(result, Err(Error::BadSignature)), "{result:?}");
}

#[test]
fn tls_terminating_proxy_b_3() {
    let client_cert = concat!(
        ":MIIBqDCCAU6gAwIBAgIBBzAKBggqhkjOPQQDAjA6MRswGQYDVQQKDBJMZXQncyBBdXRoZW50aWNhdGU",
        "xGzAZBgNVBAMMEkxBIEludGVybWVkaWF0ZSBDQTAeFw0yMDAxMTQyMjU1MzNaFw0yMTAxMjMyMjU1MzN",
        "aMA0xCzAJBgNVBAMMAkJDMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8YnXXfaUgmnMtOXU/IncWal",
        "RhebrXmckC8vdgJ1p5Be5F/3YC8OthxM4+k1M6aEAEFcGzkJiNy6J84y7uzo9M6NyMHAwCQYDVR0TBAI",
        "wADAfBgNVHSMEGDAWgBRm3WjLa38lbEYCuiCPct0ZaSED2DAOBgNVHQ8BAf8EBAMCBsAwEwYDVR0lBAw",
        "wCgYIKwYBBQUHAwIwHQYDVR0RAQH/BBMwEYEPYmRjQGV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0gAMEU",
        "CIBHda/r1vaL6G3VliL4/Di6YK0Q6bMjeSkC3dFCOOB8TAiEAx/kHSB4urmiZ0NX5r5XarmPk0wmuydB",
        "VoU4hBVZ1yhk=:",
    );
    let input = concat!(
        "ttrp=(\"@path\" \"@query\" \"@method\" \"@authority\" \"client-cert\")",
        ";created=1618884473;keyid=\"test-key-ecc-p256\"",
    );
    let signature = concat!(
        "ttrp=:xVMHVpawaAC/0SbHrKRs9i8I3eOs5RtTMGCWXm/9nvZzoHsIg6Mce9315T6xoklyy0yzhD9ah4J",
        "HRwMLOgmizw==:",
    );
    let head = request(
        "POST",
        "/foo?param=Value&Pet=dog",
        &[
            ("Host", "service.internal.example"),
            ("Date", "Tue, 20 Apr 2021 02:07:55 GMT"),
            ("Content-Type", "application/json"),
            ("Content-Length", "18"),
            ("Client-Cert", client_cert),
            ("Signature-Input", input),
            ("Signature", signature),
        ],
    );
    let params = SignatureParams::new([
        Derived::Path.into(),
        Derived::Query.into(),
        Derived::Method.into(),
        Derived::Authority.into(),
        ComponentId::field("client-cert"),
    ])
    .with_created(1618884473)
    .with_keyid("test-key-ecc-p256");
    let expected = base(&[
        "\"@path\": /foo",
        "\"@query\": ?param=Value&Pet=dog",
        "\"@method\": POST",
        "\"@authority\": service.internal.example",
        &format!("\"client-cert\": {client_cert}"),
        concat!(
            "\"@signature-params\": (\"@path\" \"@query\" \"@method\" \"@authority\" ",
            "\"client-cert\");created=1618884473;keyid=\"test-key-ecc-p256\"",
        ),
    ]);
    let message = Message::from(&head);
    assert_eq!(
        signature_base(&message, &params, &Config::new()).unwrap(),
        expected
    );
    // The internal service requires the proxy's components.
    let policy = VerifyPolicy::new(NOW)
        .with_max_age(60)
        .with_algorithms(&[Algorithm::EcdsaP256Sha256])
        .with_required(ComponentId::field("client-cert"))
        .with_required(Derived::Authority.into());
    let verified = verify(&message, Some("ttrp"), &RfcKeys::new(), &policy).unwrap();
    assert_eq!(verified.params(), &params);
    // Strictly serialized as an Item, the field is the same.
    let params = SignatureParams::new([ComponentId::field("client-cert").with_sf()]);
    let base = signature_base(&message, &params, &Config::new()).unwrap();
    assert!(base.starts_with(&format!("\"client-cert\";sf: {client_cert}\n")));
}

const TRANSFORM_SIGNATURE: &str = concat!(
    "transform=:ZT1kooQsEHpZ0I1IjCqtQppOmIqlJPeo7DHR3SoMn0s5JZ1eRGS0A+vyYP9t/LXlh5Q",
    "MFFQ6cpLt2m0pmj3NDA==:",
);

/// A request of RFC 9421 Appendix B.4, signed under `transform`.
fn transformed(method: &str, target: &str, lines: &[(&str, &str)]) -> Result<Verified, Error> {
    let mut head = request(method, target, lines);
    head.headers.extend(headers(&[
        (
            "Signature-Input",
            concat!(
                "transform=(\"@method\" \"@path\" \"@authority\" \"accept\")",
                ";created=1618884473;keyid=\"test-key-ed25519\"",
            ),
        ),
        ("Signature", TRANSFORM_SIGNATURE),
    ]));
    verify(
        &(&head).into(),
        None,
        &RfcKeys::new(),
        &VerifyPolicy::new(NOW),
    )
}

#[test]
fn transformations_b_4() {
    const DATE: (&str, &str) = ("Date", "Fri, 15 Jul 2022 14:24:55 GMT");
    let target = "/demo?name1=Value1&Name2=value2";
    let original = [
        ("Host", "example.org"),
        DATE,
        ("Accept", "application/json"),
        ("Accept", "*/*"),
    ];
    let head = request("GET", target, &original);
    let params = SignatureParams::new([
        Derived::Method.into(),
        Derived::Path.into(),
        Derived::Authority.into(),
        ComponentId::field("accept"),
    ])
    .with_created(1618884473)
    .with_keyid("test-key-ed25519");
    let expected = base(&[
        "\"@method\": GET",
        "\"@path\": /demo",
        "\"@authority\": example.org",
        "\"accept\": application/json, */*",
        concat!(
            "\"@signature-params\": (\"@method\" \"@path\" \"@authority\" \"accept\")",
            ";created=1618884473;keyid=\"test-key-ed25519\"",
        ),
    ]);
    let config = Config::new();
    let message = Message::from(&head);
    assert_eq!(
        signature_base(&message, &params, &config).unwrap(),
        expected
    );
    transformed("GET", target, &original).unwrap();
    // Ed25519 is deterministic: the same signature as the RFC.
    let key = ed25519();
    let label = Key::new("transform").unwrap();
    let ours = sign(&message, label, params, SignKey::Asymmetric(&*key), &config).unwrap();
    assert_eq!(
        ours.signature().unwrap().as_bytes(),
        TRANSFORM_SIGNATURE.as_bytes()
    );
    // Still valid: an added field and query parameter.
    let mut added = original.to_vec();
    added.push(("Accept-Language", "en-US,en;q=0.5"));
    transformed("GET", &format!("{target}&param=added"), &added).unwrap();
    // Still valid: Date removed, Referer added, Accept on one line.
    let collapsed = [
        ("Host", "example.org"),
        ("Referer", "https://developer.example.org/demo"),
        ("Accept", "application/json, */*"),
    ];
    transformed("GET", target, &collapsed).unwrap();
    // Still valid: the fields reordered, but not the Accept lines.
    let reordered = [
        ("Accept", "application/json"),
        ("Accept", "*/*"),
        DATE,
        ("Host", "example.org"),
    ];
    transformed("GET", target, &reordered).unwrap();
    // Not valid: another method and authority.
    let moved = [
        ("Host", "example.com"),
        DATE,
        ("Accept", "application/json"),
        ("Accept", "*/*"),
    ];
    let result = transformed("POST", target, &moved);
    assert!(matches!(result, Err(Error::BadSignature)));
    // Not valid: the Accept lines in the other order.
    let swapped = [
        ("Host", "example.org"),
        DATE,
        ("Accept", "*/*"),
        ("Accept", "application/json"),
    ];
    let result = transformed("GET", target, &swapped);
    assert!(matches!(result, Err(Error::BadSignature)));
}

#[test]
fn accept_signature_section_5_1() {
    let value = concat!(
        "sig1=(\"@method\" \"@target-uri\" \"@authority\" \"content-digest\" ",
        "\"cache-control\");keyid=\"test-key-rsa-pss\";created;tag=\"app-123\"",
    );
    let field = AcceptSignatureField::parse_lines([value], 16, 64).unwrap();
    assert_eq!(field.serialize().unwrap(), value);
    assert_eq!(
        field.to_header_value().unwrap().as_bytes(),
        value.as_bytes()
    );
    let requested = field.get("sig1").unwrap();
    let components = [
        Derived::Method.into(),
        Derived::TargetUri.into(),
        Derived::Authority.into(),
        ComponentId::field("content-digest"),
        ComponentId::field("cache-control"),
    ];
    assert_eq!(requested.components(), &components);
    assert!(requested.wants_created());
    assert!(!requested.wants_expires());
    assert_eq!(requested.keyid(), Some("test-key-rsa-pss"));
    assert_eq!(requested.tag(), Some("app-123"));
    assert_eq!(requested.alg(), None);
    let built = SignatureRequest::new(components)
        .with_keyid("test-key-rsa-pss")
        .with_created()
        .with_tag("app-123");
    assert_eq!(&built, requested);
    // The signer fulfils it, in the order of the request.
    let params = requested.fulfill(Some(1618884473), None).unwrap();
    assert_eq!(
        params.serialize().unwrap(),
        concat!(
            "(\"@method\" \"@target-uri\" \"@authority\" \"content-digest\" ",
            "\"cache-control\");keyid=\"test-key-rsa-pss\";created=1618884473",
            ";tag=\"app-123\"",
        )
    );
    assert!(matches!(
        requested.fulfill(None, None),
        Err(Error::InvalidParams(_))
    ));
    // A time that is not requested is appended.
    let more = requested.fulfill(Some(1), Some(2)).unwrap();
    assert_eq!(more.expires(), Some(2));
    assert!(
        more.serialize()
            .unwrap()
            .ends_with(";tag=\"app-123\";expires=2")
    );
    // The signer signs the message; `@target-uri` needs the scheme, which
    // the context gives.
    let mut head: RequestHead = test_request();
    head.headers
        .extend(headers(&[("Cache-Control", "no-cache")]));
    let https = Scheme::HTTPS;
    let message = Message::from(RequestContext::new(&head).with_scheme(&https));
    let key = rsa_pss();
    let config = Config::new();
    let label = Key::new("sig1").unwrap();
    let signature = sign(&message, label, params, SignKey::Asymmetric(&*key), &config).unwrap();
    let base = signature_base(&message, signature.params(), &config).unwrap();
    assert!(base.starts_with(concat!(
        "\"@method\": POST\n",
        "\"@target-uri\": https://example.com/foo?param=Value&Pet=dog\n",
        "\"@authority\": example.com\n",
    )));
    let mut input = SignatureInputField::new();
    let mut signatures = SignatureField::new();
    signature.add_to(&mut input, &mut signatures).unwrap();
    assert!(matches!(
        signature.add_to(&mut input, &mut signatures),
        Err(Error::InvalidField(_))
    ));
    let policy = VerifyPolicy::new(NOW).with_tag("app-123");
    let keys = RfcKeys::new();
    verify_with_fields(&message, &input, &signatures, None, &keys, &policy).unwrap();
}
