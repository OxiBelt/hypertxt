//! Signatures that must not verify, and fields and parameters that must
//! not parse.
#![cfg(feature = "rustcrypto")]

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::sf::Key;
use whitetext_core::{HeaderName, HeaderValue, Method, PathAndQuery, RequestHead};

use super::super::*;
use super::rfc::{NOW, RfcKeys, ecc_p256, ed25519};
use super::{headers, request, test_request};
use crate::crypto::rustcrypto::provider;
use crate::crypto::{HashAlgorithm, HmacKey, PrivateKeyFormat, SignatureAlgorithm, VerifyingKey};
use crate::test_keys;

/// The components and parameters of RFC 9421 B.2.6.
fn params() -> SignatureParams {
    SignatureParams::new([
        ComponentId::field("date"),
        Derived::Method.into(),
        Derived::Path.into(),
        Derived::Authority.into(),
        ComponentId::field("content-type"),
        ComponentId::field("content-length"),
    ])
    .with_created(1618884473)
    .with_keyid("test-key-ed25519")
}

/// `head` signed under `sig` with `test-key-ed25519`.
fn signed(head: &RequestHead, params: SignatureParams) -> RequestHead {
    let key = ed25519();
    let label = Key::new("sig").unwrap();
    let message = Message::from(head);
    let config = Config::new();
    let signature = sign(&message, label, params, SignKey::Asymmetric(&*key), &config).unwrap();
    let mut out = head.clone();
    out.headers
        .append(SIGNATURE_INPUT, signature.signature_input().unwrap());
    out.headers
        .append(SIGNATURE, signature.signature().unwrap());
    out
}

fn check(head: &RequestHead, policy: &VerifyPolicy) -> Result<Verified, Error> {
    verify(&head.into(), None, &RfcKeys::new(), policy)
}

/// The test request with the given field lines added.
fn with_fields(lines: &[(&str, &str)]) -> RequestHead {
    let mut head = test_request();
    head.headers.extend(headers(lines));
    head
}

fn set(head: &mut RequestHead, name: &'static str, value: &str) {
    let name = HeaderName::from_static(name);
    head.headers
        .insert(name, HeaderValue::from_bytes(value.as_bytes()).unwrap());
}

fn field<'a>(head: &'a RequestHead, name: &HeaderName) -> &'a str {
    head.headers.get(name.as_str()).unwrap().to_str().unwrap()
}

#[test]
fn modified_components() {
    let policy = VerifyPolicy::new(NOW);
    let head = signed(&test_request(), params());
    check(&head, &policy).unwrap();
    let changes = [
        ("content-type", "text/plain"),
        ("content-length", "19"),
        ("date", "Tue, 20 Apr 2021 02:07:56 GMT"),
        ("host", "example.net"),
        ("host", "example.com:8080"),
    ];
    for (name, value) in changes {
        let mut changed = head.clone();
        set(&mut changed, name, value);
        assert!(
            matches!(check(&changed, &policy), Err(Error::BadSignature)),
            "{name}"
        );
    }
    let mut changed = head.clone();
    changed.method = Method::PUT;
    assert!(matches!(check(&changed, &policy), Err(Error::BadSignature)));
    let mut changed = head.clone();
    changed.path = Some(PathAndQuery::from_bytes(b"/bar").unwrap());
    assert!(matches!(check(&changed, &policy), Err(Error::BadSignature)));
    // A field the signature does not cover may change.
    let mut changed = head.clone();
    set(&mut changed, "content-digest", "sha-256=:AAAA:");
    check(&changed, &policy).unwrap();
    // A covered field that is removed is missing.
    let mut changed = head.clone();
    changed.headers.remove("date");
    let result = check(&changed, &policy);
    assert!(
        matches!(result, Err(Error::MissingComponent { .. })),
        "{result:?}"
    );
    // A covered field may not grow a second line.
    let mut changed = head.clone();
    changed.headers.append(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("text/plain"),
    );
    assert!(matches!(check(&changed, &policy), Err(Error::BadSignature)));
    // Changed parameters change the base.
    let mut changed = head.clone();
    let input = field(&head, &SIGNATURE_INPUT).replace("1618884473", "1618884474");
    set(&mut changed, "signature-input", &input);
    assert!(matches!(check(&changed, &policy), Err(Error::BadSignature)));
}

struct Only(Box<dyn VerifyingKey>);

impl KeyLookup for Only {
    fn lookup(&self, _: Option<&str>, _: Option<Algorithm>) -> Option<VerifyKey<'_>> {
        Some(VerifyKey::Asymmetric(&*self.0))
    }
}

#[test]
fn wrong_keys_and_signatures() {
    let policy = VerifyPolicy::new(NOW);
    let head = signed(&test_request(), params());
    let input = field(&head, &SIGNATURE_INPUT);
    let signature = field(&head, &SIGNATURE);
    // Another key under the same `keyid`.
    let scheme = provider().signature(SignatureAlgorithm::Ed25519).unwrap();
    let other = scheme.signing_key(PrivateKeyFormat::Raw, &[1; 32]).unwrap();
    let keys = Only(other.verifying_key());
    let result = verify(&(&head).into(), None, &keys, &policy);
    assert!(matches!(result, Err(Error::BadSignature)));
    // A key of another algorithm under the same `keyid`.
    let keys = Only(ecc_p256().verifying_key());
    let result = verify(&(&head).into(), None, &keys, &policy);
    assert!(matches!(result, Err(Error::BadSignature)));
    // An unknown `keyid`.
    let unknown = input.replace("test-key-ed25519", "test-key-unknown");
    let changed = with_fields(&[("Signature-Input", &unknown), ("Signature", signature)]);
    assert!(matches!(check(&changed, &policy), Err(Error::UnknownKey)));
    // No `keyid`: the lookup has nothing to go on.
    let none = input.replace(";keyid=\"test-key-ed25519\"", "");
    let changed = with_fields(&[("Signature-Input", &none), ("Signature", signature)]);
    assert!(matches!(check(&changed, &policy), Err(Error::UnknownKey)));
    // Signatures with a bit flipped, truncated, extended or empty.
    let bytes = SignatureField::parse_lines([signature], 16).unwrap();
    let bytes = bytes.get("sig").unwrap().to_vec();
    let mut flipped = bytes.clone();
    flipped[10] ^= 1;
    let mut longer = bytes.clone();
    longer.push(0);
    let variants: [&[u8]; 4] = [&flipped, &bytes[..63], &longer, &[]];
    for variant in variants {
        let mut field = SignatureField::new();
        field.insert(Key::new("sig").unwrap(), variant.to_vec());
        let value = field.serialize().unwrap();
        let changed = with_fields(&[("Signature-Input", input), ("Signature", &value)]);
        assert!(matches!(check(&changed, &policy), Err(Error::BadSignature)));
    }
    // HMAC with another secret.
    let params = SignatureParams::new([ComponentId::field("date")])
        .with_created(1618884473)
        .with_keyid("test-shared-secret");
    let sha256 = provider().hash(HashAlgorithm::Sha256).unwrap();
    let wrong = HmacKey::new(sha256, b"another secret");
    let original = test_request();
    let message = Message::from(&original);
    let label = Key::new("sig").unwrap();
    let ours = sign(
        &message,
        label,
        params,
        SignKey::Hmac(&wrong),
        &Config::new(),
    )
    .unwrap();
    let mut input = SignatureInputField::new();
    let mut signatures = SignatureField::new();
    ours.add_to(&mut input, &mut signatures).unwrap();
    let keys = RfcKeys::new();
    let result = verify_with_fields(&message, &input, &signatures, None, &keys, &policy);
    assert!(matches!(result, Err(Error::BadSignature)));
}

#[test]
fn times() {
    let head = signed(&test_request(), params().with_expires(1618884500));
    let at = |now| check(&head, &VerifyPolicy::new(now));
    at(1618884473).unwrap();
    at(1618884500).unwrap();
    assert!(matches!(at(1618884501), Err(Error::Expired)));
    // A creation time in the future, beyond the tolerated skew.
    at(1618884473 - 60).unwrap();
    assert!(matches!(at(1618884473 - 61), Err(Error::CreatedInFuture)));
    let strict = VerifyPolicy::new(1618884472).with_max_skew(0);
    assert!(matches!(check(&head, &strict), Err(Error::CreatedInFuture)));
    // A maximum age.
    let policy = VerifyPolicy::new(1618884473 + 20).with_max_age(20);
    check(&head, &policy).unwrap();
    let policy = VerifyPolicy::new(1618884473 + 21).with_max_age(20);
    assert!(matches!(check(&head, &policy), Err(Error::TooOld)));
    // Without `created`.
    let params = SignatureParams::new([Derived::Method.into()]).with_keyid("test-key-ed25519");
    let head = signed(&test_request(), params);
    check(&head, &VerifyPolicy::new(NOW)).unwrap();
    let policy = VerifyPolicy::new(NOW).with_created_required();
    assert!(matches!(check(&head, &policy), Err(Error::MissingCreated)));
    let policy = VerifyPolicy::new(NOW).with_max_age(300);
    assert!(matches!(check(&head, &policy), Err(Error::MissingCreated)));
    // Extreme times do not overflow.
    let params = SignatureParams::new([])
        .with_created(-999_999_999_999_999)
        .with_expires(999_999_999_999_999)
        .with_keyid("test-key-ed25519");
    let head = signed(&test_request(), params);
    let policy = VerifyPolicy::new(i64::MIN).with_max_skew(u64::MAX);
    check(&head, &policy).unwrap();
    let policy = VerifyPolicy::new(i64::MIN);
    assert!(matches!(check(&head, &policy), Err(Error::CreatedInFuture)));
    let policy = VerifyPolicy::new(i64::MAX).with_max_age(u64::MAX);
    assert!(matches!(check(&head, &policy), Err(Error::Expired)));
    let policy = VerifyPolicy::new(0).with_max_age(0);
    assert!(matches!(check(&head, &policy), Err(Error::TooOld)));
}

#[test]
fn required_components_and_tag() {
    let head = signed(&test_request(), params().with_tag("app"));
    let policy = VerifyPolicy::new(NOW)
        .with_required(ComponentId::field("date"))
        .with_required(Derived::Authority.into())
        .with_tag("app");
    check(&head, &policy).unwrap();
    let missing = [
        ComponentId::field("content-digest"),
        Derived::TargetUri.into(),
        ComponentId::field("date").with_sf(),
        ComponentId::field("content-type").with_bs(),
    ];
    for required in missing {
        let policy = VerifyPolicy::new(NOW).with_required(required);
        let result = check(&head, &policy);
        assert!(
            matches!(result, Err(Error::MissingRequiredComponent(_))),
            "{result:?}"
        );
    }
    let policy = VerifyPolicy::new(NOW).with_tag("other");
    assert!(matches!(check(&head, &policy), Err(Error::TagMismatch)));
    let untagged = signed(&test_request(), params());
    let policy = VerifyPolicy::new(NOW).with_tag("app");
    assert!(matches!(check(&untagged, &policy), Err(Error::TagMismatch)));
}

#[test]
fn algorithms() {
    let policy = VerifyPolicy::new(NOW);
    let label = || Key::new("sig").unwrap();
    let original = test_request();
    let message = Message::from(&original);
    let config = Config::new();
    // `alg` names the algorithm of the key.
    let named = signed(&test_request(), params().with_alg(Algorithm::Ed25519));
    check(&named, &policy).unwrap();
    let key = ed25519();
    let wrong = params().with_alg(Algorithm::EcdsaP256Sha256);
    let result = sign(
        &message,
        label(),
        wrong,
        SignKey::Asymmetric(&*key),
        &config,
    );
    assert!(matches!(result, Err(Error::AlgorithmMismatch)));
    // Another `alg` than the key's fails before any cryptography.
    let input = field(&named, &SIGNATURE_INPUT);
    let signature = field(&named, &SIGNATURE);
    for (alg, expected) in [
        ("ecdsa-p256-sha256", Error::AlgorithmMismatch),
        ("hmac-sha256", Error::AlgorithmMismatch),
        (
            "ed25519-sha512",
            Error::UnknownAlgorithm("ed25519-sha512".into()),
        ),
        ("ED25519", Error::UnknownAlgorithm("ED25519".into())),
    ] {
        let changed = input.replace("\"ed25519\"", &format!("\"{alg}\""));
        let head = with_fields(&[("Signature-Input", &changed), ("Signature", signature)]);
        let result = check(&head, &policy)
            .map(|_| ())
            .map_err(|e| format!("{e:?}"));
        assert_eq!(result, Err(format!("{expected:?}")), "{alg}");
    }
    // The verifier allows some algorithms only: the key's, and `alg`.
    let ecdsa_only = VerifyPolicy::new(NOW).with_algorithms(&[Algorithm::EcdsaP256Sha256]);
    assert!(matches!(
        check(&named, &ecdsa_only),
        Err(Error::AlgorithmNotAllowed)
    ));
    let unnamed = signed(&test_request(), params());
    assert!(matches!(
        check(&unnamed, &ecdsa_only),
        Err(Error::AlgorithmNotAllowed)
    ));
    let none = VerifyPolicy::new(NOW).with_algorithms(&[]);
    assert!(matches!(
        check(&unnamed, &none),
        Err(Error::AlgorithmNotAllowed)
    ));
    // Keys without a registered algorithm: HMAC with SHA-512, RSA with
    // SHA-1.
    let sha512 = provider().hash(HashAlgorithm::Sha512).unwrap();
    let hmac512 = HmacKey::new(sha512, b"secret");
    let result = sign(
        &message,
        label(),
        params(),
        SignKey::Hmac(&hmac512),
        &config,
    );
    assert!(matches!(result, Err(Error::AlgorithmNotAllowed)));
    let key = VerifyKey::Hmac(&hmac512);
    assert!(matches!(key.algorithm(), Err(Error::AlgorithmNotAllowed)));
    let pkcs8 = test_keys::b64(test_keys::TEST_KEY_RSA_PSS_PRIVATE);
    let scheme = provider()
        .signature(SignatureAlgorithm::RsaPkcs1v15Sha1)
        .unwrap();
    let sha1 = scheme
        .signing_key(PrivateKeyFormat::Pkcs1Der, &pkcs8[24..])
        .unwrap();
    let result = sign(
        &message,
        label(),
        params(),
        SignKey::Asymmetric(&*sha1),
        &config,
    );
    assert!(matches!(result, Err(Error::AlgorithmNotAllowed)));
    let keys = Only(sha1.verifying_key());
    let result = verify(&(&unnamed).into(), None, &keys, &policy);
    assert!(matches!(result, Err(Error::AlgorithmNotAllowed)));
    // Every algorithm by name, and the asymmetric ones by provider
    // algorithm.
    for alg in Algorithm::ALL {
        assert_eq!(Algorithm::from_name(alg.name()), Some(alg));
        if let Some(signature) = alg.signature_algorithm() {
            assert_eq!(Algorithm::from_signature_algorithm(signature), Some(alg));
        }
    }
    let sha1 = SignatureAlgorithm::RsaPkcs1v15Sha1;
    assert_eq!(Algorithm::from_signature_algorithm(sha1), None);
}

#[test]
fn duplicate_components() {
    let policy = VerifyPolicy::new(NOW);
    let input = "sig=(\"date\" \"@method\" \"date\");keyid=\"test-key-ed25519\"";
    let head = with_fields(&[("Signature-Input", input), ("Signature", "sig=:AAAA:")]);
    let result = check(&head, &policy);
    assert!(
        matches!(result, Err(Error::DuplicateComponent(_))),
        "{result:?}"
    );
    // The same parameters in another order are the same identifier.
    let input = "sig=(\"date\";req;bs \"date\";bs;req);keyid=\"test-key-ed25519\"";
    let response = super::test_response();
    let req = test_request();
    let message: Message<'_> = ResponseContext::new(&response)
        .with_request(RequestContext::new(&req))
        .into();
    let input = SignatureInputField::parse_lines([input], 16, 64).unwrap();
    let signatures = SignatureField::parse_lines(["sig=:AAAA:"], 16).unwrap();
    let keys = RfcKeys::new();
    let result = verify_with_fields(&message, &input, &signatures, None, &keys, &policy);
    assert!(
        matches!(result, Err(Error::DuplicateComponent(_))),
        "{result:?}"
    );
    // Signing refuses duplicates too.
    let key = ed25519();
    let params = SignatureParams::new([Derived::Method.into(), Derived::Method.into()]);
    let label = Key::new("sig").unwrap();
    let message = Message::from(&req);
    let config = Config::new();
    let result = sign(&message, label, params, SignKey::Asymmetric(&*key), &config);
    assert!(matches!(result, Err(Error::DuplicateComponent(_))));
}

#[test]
fn malformed_fields() {
    let policy = VerifyPolicy::new(NOW);
    let input = "sig=(\"date\");created=1618884473;keyid=\"test-key-ed25519\"";
    let parse = |input: &str, signature: &str| {
        let head = with_fields(&[("Signature-Input", input), ("Signature", signature)]);
        check(&head, &policy)
    };
    // Not Dictionaries.
    assert!(matches!(parse("sig=(", "sig=:AAAA:"), Err(Error::Parse(_))));
    assert!(matches!(parse(input, "sig=:AA"), Err(Error::Parse(_))));
    assert!(matches!(
        parse("(\"date\")", "sig=:AAAA:"),
        Err(Error::Parse(_))
    ));
    assert!(matches!(parse(input, "sig=:AAAA:, "), Err(Error::Parse(_))));
    // A label is a Key: lowercase.
    assert!(matches!(
        parse("Sig=(\"date\")", "Sig=:AAAA:"),
        Err(Error::Parse(_))
    ));
    // Members of the wrong type.
    let wrong = [
        ("sig", "sig=:AAAA:"),
        ("sig=\"date\"", "sig=:AAAA:"),
        (input, "sig=(:AAAA:)"),
        (input, "sig=\"AAAA\""),
        (input, "sig"),
    ];
    for (input, signature) in wrong {
        let result = parse(input, signature);
        assert!(
            matches!(result, Err(Error::InvalidField(_))),
            "{input} {signature}"
        );
    }
    // Parameters and components of the wrong type.
    let wrong = [
        "sig=(\"date\");created=\"1618884473\"",
        "sig=(\"date\");created=1618884473.0",
        "sig=(\"date\");expires",
        "sig=(\"date\");keyid=test",
        "sig=(\"date\");alg=1",
        "sig=(\"date\");nonce=:AAAA:",
        "sig=(\"date\");tag=?1",
        "sig=(date)",
        "sig=(:ZGF0ZQ==:)",
    ];
    for input in wrong {
        let result = parse(input, "sig=:AAAA:");
        assert!(
            matches!(result, Err(Error::InvalidParams(_))),
            "{input}: {result:?}"
        );
    }
    // Invalid component identifiers.
    let wrong = [
        "sig=(\"Date\")",
        "sig=(\"@signature-params\")",
        "sig=(\"@unknown\")",
        "sig=(\"@method\";sf)",
        "sig=(\"date\";sf=?0)",
        "sig=(\"date\";bs;sf)",
        "sig=(\"date\";key=\"a\";bs)",
        "sig=(\"date\";key=a)",
        "sig=(\"date\";name=\"a\")",
        "sig=(\"date\";unknown)",
        "sig=(\"@query-param\")",
        "sig=(\"@query-param\";name=a)",
        "sig=(\"@status\";req)",
        "sig=(\"date \")",
        "sig=(\"\")",
    ];
    for input in wrong {
        let result = parse(input, "sig=:AAAA:");
        let ok = matches!(result, Err(Error::InvalidComponent { .. }));
        assert!(ok, "{input}: {result:?}");
    }
    // Labels in one field only.
    let result = parse(input, "other=:AAAA:");
    assert!(matches!(result, Err(Error::UnmatchedLabel)));
    let both = format!("{input}, other=(\"date\")");
    let head = with_fields(&[("Signature-Input", &both), ("Signature", "sig=:AAAA:")]);
    let result = verify(&(&head).into(), Some("other"), &RfcKeys::new(), &policy);
    assert!(matches!(result, Err(Error::UnmatchedLabel)));
    // No signature, or not the one asked for.
    let keys = RfcKeys::new();
    let none = verify(&(&test_request()).into(), None, &keys, &policy);
    assert!(matches!(none, Err(Error::MissingSignature)));
    let head = signed(&test_request(), params());
    let result = verify(&(&head).into(), Some("other"), &keys, &policy);
    assert!(matches!(result, Err(Error::MissingSignature)));
    // Accept-Signature: `created` and `expires` are flags.
    let values = [
        "sig=(\"date\");created=1",
        "sig=(\"date\");expires=?0",
        "sig=(\"date\");keyid=a",
        "sig",
        "sig=(\"date\";foo)",
    ];
    for value in values {
        let result = AcceptSignatureField::parse_lines([value], 16, 64);
        assert!(result.is_err(), "{value}");
    }
    // Empty fields have no value.
    let empty = SignatureInputField::new().to_header_value();
    assert!(matches!(empty, Err(Error::InvalidField(_))));
    let empty = SignatureField::new().to_header_value();
    assert!(matches!(empty, Err(Error::InvalidField(_))));
    let empty = AcceptSignatureField::new().to_header_value();
    assert!(matches!(empty, Err(Error::InvalidField(_))));
}

#[test]
fn bounds() {
    let policy = VerifyPolicy::new(NOW);
    // Labels.
    let labels: Vec<String> = (0..17).map(|i| format!("s{i}=(\"date\")")).collect();
    let signatures: Vec<String> = (0..17).map(|i| format!("s{i}=:AAAA:")).collect();
    let (input, signature) = (labels.join(", "), signatures.join(", "));
    let head = with_fields(&[("Signature-Input", &input), ("Signature", &signature)]);
    assert!(matches!(check(&head, &policy), Err(Error::TooManyLabels)));
    let sixteen = (labels[..16].join(", "), signatures[..16].join(", "));
    let head = with_fields(&[("Signature-Input", &sixteen.0), ("Signature", &sixteen.1)]);
    assert!(matches!(check(&head, &policy), Err(Error::UnknownKey)));
    let fewer = VerifyPolicy::new(NOW).with_config(Config::new().with_max_labels(15));
    assert!(matches!(check(&head, &fewer), Err(Error::TooManyLabels)));
    let only = SignatureField::parse_lines([signature.as_str()], 16);
    assert!(matches!(only, Err(Error::TooManyLabels)));
    // Components.
    let names: Vec<String> = (0..65).map(|i| format!("\"x-{i}\"")).collect();
    let input = format!("sig=({})", names.join(" "));
    let head = with_fields(&[("Signature-Input", &input), ("Signature", "sig=:AAAA:")]);
    assert!(matches!(
        check(&head, &policy),
        Err(Error::TooManyComponents)
    ));
    let accept = AcceptSignatureField::parse_lines([input.as_str()], 16, 64);
    assert!(matches!(accept, Err(Error::TooManyComponents)));
    let ids = (0..65).map(|i| ComponentId::field(&format!("x-{i}")));
    let params = SignatureParams::new(ids);
    let original = test_request();
    let message = Message::from(&original);
    let config = Config::new();
    let result = signature_base(&message, &params, &config);
    assert!(matches!(result, Err(Error::TooManyComponents)));
    // The signature base.
    let long = "a".repeat(1000);
    let head = request("GET", "/", &[("X-Long", &long)]);
    let params = SignatureParams::new([ComponentId::field("x-long")]);
    let message = Message::from(&head);
    signature_base(&message, &params, &config).unwrap();
    let small = Config::new().with_max_base_len(1000);
    let result = signature_base(&message, &params, &small);
    assert!(matches!(result, Err(Error::BaseTooLong)));
    // Many lines of a field, covered twice.
    let lines: Vec<(&str, &str)> = (0..64).map(|_| ("X-Long", long.as_str())).collect();
    let head = request("GET", "/", &lines);
    let params = SignatureParams::new([
        ComponentId::field("x-long"),
        ComponentId::field("x-long").with_bs(),
    ]);
    let result = signature_base(&Message::from(&head), &params, &config);
    assert!(matches!(result, Err(Error::BaseTooLong)));
}

#[test]
fn values_that_cannot_be_signed() {
    let config = Config::new();
    let key = ed25519();
    let sign_head = |head: &RequestHead, params: SignatureParams| {
        let label = Key::new("sig").unwrap();
        sign(
            &head.into(),
            label,
            params,
            SignKey::Asymmetric(&*key),
            &config,
        )
    };
    let head = test_request();
    // A response component in a request, and an absent field.
    let result = sign_head(&head, SignatureParams::new([Derived::Status.into()]));
    assert!(matches!(result, Err(Error::InvalidComponent { .. })));
    let result = sign_head(
        &head,
        SignatureParams::new([ComponentId::field("x-absent")]),
    );
    assert!(matches!(result, Err(Error::MissingComponent { .. })));
    // `req` in a request.
    let req = ComponentId::field("date").with_req();
    let result = sign_head(&head, SignatureParams::new([req]));
    assert!(
        matches!(result, Err(Error::InvalidComponent { .. })),
        "{result:?}"
    );
    // Two Host lines give no authority.
    let head = request("GET", "/", &[("Host", "a.example"), ("Host", "b.example")]);
    let result = sign_head(&head, SignatureParams::new([Derived::Authority.into()]));
    assert!(
        matches!(result, Err(Error::InvalidValue { .. })),
        "{result:?}"
    );
    // Bytes outside printable ASCII need `bs`.
    let mut head = test_request();
    head.headers.insert(
        HeaderName::from_static("x-bytes"),
        HeaderValue::from_bytes(b"caf\xc3\xa9").unwrap(),
    );
    let result = sign_head(&head, SignatureParams::new([ComponentId::field("x-bytes")]));
    assert!(matches!(result, Err(Error::InvalidValue { .. })));
    let bs = ComponentId::field("x-bytes").with_bs();
    sign_head(&head, SignatureParams::new([bs])).unwrap();
    // An absent member of a Dictionary.
    let head = request("GET", "/", &[("X-Dict", "a=1, b")]);
    let member = ComponentId::field("x-dict").with_key("c");
    let result = sign_head(&head, SignatureParams::new([member]));
    assert!(
        matches!(result, Err(Error::MissingComponent { .. })),
        "{result:?}"
    );
    // A field that is not a Dictionary.
    let member = ComponentId::field("content-type").with_key("a");
    let result = sign_head(&test_request(), SignatureParams::new([member]));
    assert!(
        matches!(result, Err(Error::InvalidValue { .. })),
        "{result:?}"
    );
    // `sf` of a field of unknown type.
    let sf = ComponentId::field("x-dict").with_sf();
    let result = sign_head(&head, SignatureParams::new([sf]));
    assert!(
        matches!(result, Err(Error::InvalidValue { .. })),
        "{result:?}"
    );
}

/// A member that another party added, with components, parameters or a
/// signature this crate does not understand, does not fail the
/// verification of the other signatures (RFC 9421 §3.2, §4.3, §6.4).
#[test]
fn unknown_members_do_not_block_others() {
    let policy = VerifyPolicy::new(NOW);
    let keys = RfcKeys::new();
    let head = signed(&test_request(), params());
    let extra = [
        ("proxy=(\"@new-thing\")", "proxy=:AAAA:"),
        ("proxy=(\"x\";newparam)", "proxy=:AAAA:"),
        ("proxy=(\"Upper\")", "proxy=:AAAA:"),
        ("proxy=(\"date\")", "proxy=\"not bytes\""),
        ("proxy=(\"date\")", "other=:AAAA:"),
    ];
    for (input, signature) in extra {
        let mut head = head.clone();
        set_appended(&mut head, "signature-input", input);
        set_appended(&mut head, "signature", signature);
        for label in [Some("sig"), None] {
            let result = verify(&(&head).into(), label, &keys, &policy);
            assert!(result.is_ok(), "{input} {signature} {label:?}: {result:?}");
        }
        let result = verify(&(&head).into(), Some("proxy"), &keys, &policy);
        assert!(result.is_err(), "{input} {signature}");
    }
}

fn set_appended(head: &mut RequestHead, name: &'static str, value: &str) {
    let name = whitetext_core::HeaderName::from_static(name);
    let value: HeaderValue = value.parse().unwrap();
    head.headers.append(name, value);
}
