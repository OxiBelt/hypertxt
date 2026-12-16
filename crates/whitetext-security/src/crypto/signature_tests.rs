//! Known-answer and negative tests of the RustCrypto signature algorithms.

#![cfg(feature = "rustcrypto")]

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use super::rustcrypto::provider;
use super::*;
use crate::test_keys::*;

fn hex(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    s.chunks(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

fn scheme(alg: SignatureAlgorithm) -> &'static dyn SignatureScheme {
    provider().signature(alg).unwrap()
}

fn signing(alg: SignatureAlgorithm, format: PrivateKeyFormat, key: &[u8]) -> Box<dyn SigningKey> {
    scheme(alg).signing_key(format, key).unwrap()
}

fn verifying(
    alg: SignatureAlgorithm,
    format: PublicKeyFormat,
    key: &[u8],
) -> Box<dyn VerifyingKey> {
    scheme(alg).verifying_key(format, key).unwrap()
}

/// `n - s` for big-endian numbers of one length: the other `s` of an
/// ECDSA signature.
fn negate(n: &[u8], s: &[u8]) -> Vec<u8> {
    let mut out = vec![0; n.len()];
    let mut borrow = 0i16;
    for i in (0..n.len()).rev() {
        let mut d = i16::from(n[i]) - i16::from(s[i]) - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[i] = d as u8;
    }
    out
}

/// A DER `ECDSA-Sig-Value` of positive `r` and `s` below 2^255.
fn der_signature(r: &[u8], s: &[u8]) -> Vec<u8> {
    let int = |x: &[u8]| {
        let mut v = vec![0x02, x.len() as u8 + 1, 0];
        v.extend_from_slice(x);
        v
    };
    let body = [int(r), int(s)].concat();
    let mut out = vec![0x30, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

#[test]
fn provider_lists_every_algorithm() {
    for alg in [
        SignatureAlgorithm::RsaPssSha512,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        SignatureAlgorithm::RsaPkcs1v15Sha1,
        SignatureAlgorithm::EcdsaP256Sha256,
        SignatureAlgorithm::EcdsaP384Sha384,
        SignatureAlgorithm::Ed25519,
    ] {
        assert_eq!(scheme(alg).algorithm(), alg);
    }
    let empty = CryptoProvider {
        hashes: &[],
        aeads: &[],
        signatures: &[],
        kam_groups: &[],
        random: provider().random,
    };
    assert_eq!(
        empty.signature(SignatureAlgorithm::Ed25519).err(),
        Some(CryptoError::Unsupported)
    );
}

#[test]
fn ed25519_rfc8032() {
    // RFC 8032 §7.1, TEST 1 and TEST 2.
    let cases = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            concat!(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            concat!(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
        ),
    ];
    let alg = SignatureAlgorithm::Ed25519;
    for (secret, public, message, signature) in cases {
        let key = signing(alg, PrivateKeyFormat::Raw, &hex(secret));
        assert_eq!(key.sign(&hex(message)).unwrap(), hex(signature));
        let public = verifying(alg, PublicKeyFormat::Raw, &hex(public));
        public.verify(&hex(message), &hex(signature)).unwrap();
        key.verifying_key()
            .verify(&hex(message), &hex(signature))
            .unwrap();
        let mut tampered = hex(signature);
        tampered[10] ^= 1;
        assert_eq!(
            public.verify(&hex(message), &tampered),
            Err(CryptoError::BadSignature)
        );
        assert_eq!(
            public.verify(b"other", &hex(signature)),
            Err(CryptoError::BadSignature)
        );
        assert_eq!(
            public.verify(&hex(message), &hex(signature)[..63]),
            Err(CryptoError::BadSignature)
        );
    }
}

#[test]
fn ed25519_key_formats() {
    let alg = SignatureAlgorithm::Ed25519;
    let pkcs8 = signing(
        alg,
        PrivateKeyFormat::Pkcs8Der,
        &b64(TEST_KEY_ED25519_PRIVATE),
    );
    let spki = verifying(alg, PublicKeyFormat::SpkiDer, &b64(TEST_KEY_ED25519_PUBLIC));
    let signature = pkcs8.sign(b"message").unwrap();
    spki.verify(b"message", &signature).unwrap();
    let s = scheme(alg);
    assert_eq!(
        s.signing_key(PrivateKeyFormat::Raw, &[0; 31]).err(),
        Some(CryptoError::InvalidKey)
    );
    assert_eq!(
        s.signing_key(PrivateKeyFormat::Pkcs1Der, &[0; 32]).err(),
        Some(CryptoError::Unsupported)
    );
    assert_eq!(
        s.verifying_key(PublicKeyFormat::Raw, &[0; 33]).err(),
        Some(CryptoError::InvalidKey)
    );
    assert_eq!(
        s.signing_key(PrivateKeyFormat::Pkcs8Der, &b64(TEST_KEY_RSA_PSS_PRIVATE))
            .err(),
        Some(CryptoError::InvalidKey)
    );
    let debug = alloc::format!("{pkcs8:?}");
    assert_eq!(debug, "Ed25519SigningKey { .. }");
}

/// The signature base of RFC 9421 §4.3, which `proxy_sig` signs with
/// `test-key-rsa` and RSASSA-PKCS1-v1_5 SHA-256.
const PROXY_BASE: &str = concat!(
    "\"@method\": POST\n",
    "\"@authority\": origin.host.internal.example\n",
    "\"@path\": /foo\n",
    "\"content-digest\": sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX",
    "+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:\n",
    "\"content-type\": application/json\n",
    "\"content-length\": 18\n",
    "\"forwarded\": for=192.0.2.123;host=example.com;proto=https\n",
    "\"@signature-params\": (\"@method\" \"@authority\" \"@path\" ",
    "\"content-digest\" \"content-type\" \"content-length\" \"forwarded\")",
    ";created=1618884480;keyid=\"test-key-rsa\";alg=\"rsa-v1_5-sha256\"",
    ";expires=1618884540",
);

const PROXY_SIGNATURE: &str = concat!(
    "S6ZzPXSdAMOPjN/6KXfXWNO/f7V6cHm7BXYUh3YD/fRad4BCaRZxP+JH+8XY1I6+8Cy",
    "+CM5g92iHgxtRPz+MjniOaYmdkDcnL9cCpXJleXsOckpURl49GwiyUpZ10KHgOEe11s",
    "x3G2gxI8S0jnxQB+Pu68U9vVcasqOWAEObtNKKZd8tSFu7LB5YAv0RAGhB8tmpv7sFn",
    "Im9y+7X5kXQfi8NMaZaA8i2ZHwpBdg7a6CMfwnnrtflzvZdXAsD3LH2TwevU+/PBPv0",
    "B6NMNk93wUs/vfJvye+YuI87HU38lZHowtznbLVdp770I6VHR6WfgS9ddzirrswsE1w",
    "5o0LV/g==",
);

/// The `RSAPrivateKey` (PKCS #1) inside the PKCS #8 `test-key-rsa-pss`.
fn rsa_pss_key_pkcs1() -> Vec<u8> {
    let pkcs8 = b64(TEST_KEY_RSA_PSS_PRIVATE);
    assert_eq!(
        pkcs8[..24],
        hex("308204be020100300b06092a864886f70d01010a048204aa")
    );
    pkcs8[24..].to_vec()
}

#[test]
fn rsa_pkcs1v15_sha256() {
    let alg = SignatureAlgorithm::RsaPkcs1v15Sha256;
    // `proxy_sig` of RFC 9421 §4.3, deterministic.
    let public = verifying(alg, PublicKeyFormat::Pkcs1Der, &b64(TEST_KEY_RSA_PUBLIC));
    public
        .verify(PROXY_BASE.as_bytes(), &b64(PROXY_SIGNATURE))
        .unwrap();
    assert_eq!(
        public.verify(b"other", &b64(PROXY_SIGNATURE)),
        Err(CryptoError::BadSignature)
    );
    assert_eq!(
        public.verify(PROXY_BASE.as_bytes(), &b64(PROXY_SIGNATURE)[1..]),
        Err(CryptoError::BadSignature)
    );
    // `test-key-rsa` has unbalanced primes (1096 and 952 bits), which
    // `rsa` refuses to import for signing.
    assert_eq!(
        scheme(alg)
            .signing_key(PrivateKeyFormat::Pkcs1Der, &b64(TEST_KEY_RSA_PRIVATE))
            .err(),
        Some(CryptoError::InvalidKey)
    );
    // `openssl dgst -sha256 -sign` with `test-key-rsa-pss`.
    let expected = concat!(
        "SngYIexG5nYIFBdc3ZHJoA2w3cNg2twMVjqlsfwOJO/UIuPFLbQnjZkXH8Gx/KJMpeeS",
        "vELKAlxS6K0++ObGdoiZdSwD257Q4zvWv+ai7ZG/ytCPJPSY6C8x2Ocgey5JmMRpkKlZ",
        "KUMDAQc4hXU+6BSU6lJ5LVTEne4zYGgEgdzKEgaIiQ56G+B/ioA5iLz85TH6COXEUUCe",
        "kyWnE3RUCzUdvkNfp6PbOm6KkgSCC2qILtyyipzUNCTZU/LzFrD6JOumNZNeZOzqbjuA",
        "5a/oCYHec/3BQzVoK5VaGJyFVEuRuuqhiV/AfRKFh4TUJsW0658V2m9m27UpmDALvvty",
        "dg==",
    );
    let message = b"whitetext RSA-SHA256 known answer";
    let key = signing(alg, PrivateKeyFormat::Pkcs1Der, &rsa_pss_key_pkcs1());
    assert_eq!(key.sign(message).unwrap(), b64(expected));
    key.verifying_key().verify(message, &b64(expected)).unwrap();
    let debug = alloc::format!("{key:?}");
    assert!(debug.starts_with("RsaSigningKey { algorithm"), "{debug}");
    assert!(debug.contains("bits: 2048"), "{debug}");
}

#[test]
fn rsa_pkcs1v15_sha1() {
    // `openssl dgst -sha1 -sign` with `test-key-rsa-pss`.
    let expected = concat!(
        "bfQ5IUjmcu5nYvZeJ1KlGPg6vbt/dVuQVEWZra0TfVhOSuGX1ycog7K29+AIv97MUb4A",
        "+2ZV77/E4CswSGD4XFh6bWOSyHlyoVKdzDYSMSQritMWpXi73uvl8HbFPXjR3SueOcKy",
        "DCt4VZcQuNKFQdoyaJjugZerxhKtaQcSgW5KZrM/wfbeELBBxAAaQc5yC0HZdyHzvwD2",
        "i1SzMk7G5bzb27O8Dj71/udQXYkuVRRENjY2/+CgfaVMNI2D3tOtoSQAFBPOfKcmbdTv",
        "jmidwRzzPBvd0cURr0VzyKmPrXA+s/xurg0DqYDAMjGC5Y49KOdzuRrWqfRujA7s01wI",
        "uw==",
    );
    let message = b"whitetext RSA-SHA1 known answer";
    let alg = SignatureAlgorithm::RsaPkcs1v15Sha1;
    let key = signing(alg, PrivateKeyFormat::Pkcs1Der, &rsa_pss_key_pkcs1());
    assert_eq!(key.sign(message).unwrap(), b64(expected));
    let public = verifying(alg, PublicKeyFormat::SpkiDer, &b64(TEST_KEY_RSA_PSS_PUBLIC));
    public.verify(message, &b64(expected)).unwrap();
    // The same key with SHA-256 does not accept it.
    let sha256 = verifying(
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        PublicKeyFormat::SpkiDer,
        &b64(TEST_KEY_RSA_PSS_PUBLIC),
    );
    assert_eq!(
        sha256.verify(message, &b64(expected)),
        Err(CryptoError::BadSignature)
    );
}

/// Figure 1 of RFC 9421 §2.5 and its signature (Figure 2, §3.1).
const FIGURE_1: &str = concat!(
    "\"@method\": POST\n",
    "\"@authority\": example.com\n",
    "\"@path\": /foo\n",
    "\"content-digest\": sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX",
    "+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:\n",
    "\"content-length\": 18\n",
    "\"content-type\": application/json\n",
    "\"@signature-params\": (\"@method\" \"@authority\" \"@path\" ",
    "\"content-digest\" \"content-length\" \"content-type\")",
    ";created=1618884473;keyid=\"test-key-rsa-pss\"",
);

const FIGURE_2: &str = concat!(
    "HIbjHC5rS0BYaa9v4QfD4193TORw7u9edguPh0AW3dMq9WImrlFrCGUDih47vAxi4L2",
    "YRZ3XMJc1uOKk/J0ZmZ+wcta4nKIgBkKq0rM9hs3CQyxXGxHLMCy8uqK488o+9jrptQ",
    "+xFPHK7a9sRL1IXNaagCNN3ZxJsYapFj+JXbmaI5rtAdSfSvzPuBCh+ARHBmWuNo1Uz",
    "VVdHXrl8ePL4cccqlazIJdC4QEjrF+Sn4IxBQzTZsL9y9TP5FsZYzHvDqbInkTNigBc",
    "E9cKOYNFCn4D/WM7F6TNuZO9EgtzepLWcjTymlHzK7aXq6Am6sfOrpIC49yXjj3ae6H",
    "RalVc/g==",
);

#[test]
fn rsa_pss_sha512() {
    let alg = SignatureAlgorithm::RsaPssSha512;
    let public = verifying(alg, PublicKeyFormat::SpkiDer, &b64(TEST_KEY_RSA_PSS_PUBLIC));
    public.verify(FIGURE_1.as_bytes(), &b64(FIGURE_2)).unwrap();
    // The private key names `id-RSASSA-PSS` in its PKCS #8 wrapping.
    let key = signing(
        alg,
        PrivateKeyFormat::Pkcs8Der,
        &b64(TEST_KEY_RSA_PSS_PRIVATE),
    );
    let first = key.sign(b"message").unwrap();
    let second = key.sign(b"message").unwrap();
    assert_eq!(first.len(), 256);
    assert_ne!(first, second, "a random salt");
    public.verify(b"message", &first).unwrap();
    key.verifying_key().verify(b"message", &second).unwrap();
    let mut tampered = first.clone();
    tampered[100] ^= 0x80;
    assert_eq!(
        public.verify(b"message", &tampered),
        Err(CryptoError::BadSignature)
    );
    assert_eq!(
        public.verify(b"massage", &first),
        Err(CryptoError::BadSignature)
    );
    // A PKCS #1 v1.5 signature does not pass as PSS, nor the reverse.
    let v15 = signing(
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        PrivateKeyFormat::Pkcs8Der,
        &b64(TEST_KEY_RSA_PSS_PRIVATE),
    );
    let v15_signature = v15.sign(b"message").unwrap();
    assert_eq!(
        public.verify(b"message", &v15_signature),
        Err(CryptoError::BadSignature)
    );
    assert_eq!(
        v15.verifying_key().verify(b"message", &first),
        Err(CryptoError::BadSignature)
    );
}

#[test]
fn rsa_key_checks() {
    let s = scheme(SignatureAlgorithm::RsaPssSha512);
    assert_eq!(
        s.signing_key(PrivateKeyFormat::Raw, &[1; 32]).err(),
        Some(CryptoError::Unsupported)
    );
    assert_eq!(
        s.verifying_key(PublicKeyFormat::Raw, &[1; 32]).err(),
        Some(CryptoError::Unsupported)
    );
    assert_eq!(
        s.signing_key(PrivateKeyFormat::Pkcs8Der, &b64(TEST_KEY_ED25519_PRIVATE))
            .err(),
        Some(CryptoError::InvalidKey)
    );
    assert_eq!(
        s.verifying_key(PublicKeyFormat::SpkiDer, &b64(TEST_KEY_ECC_P256_PUBLIC))
            .err(),
        Some(CryptoError::InvalidKey)
    );
    // A 1024-bit `RSAPublicKey`: `rsa` accepts it, the provider does not.
    let mut n = vec![0x00, 0xc1];
    n.extend_from_slice(&[0x5a; 126]);
    n.push(0x01);
    let mut der = vec![0x30, 0x81, 0x89, 0x02, 0x81, 0x81];
    der.extend_from_slice(&n);
    der.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
    assert_eq!(der.len(), 0x89 + 3);
    assert_eq!(
        s.verifying_key(PublicKeyFormat::Pkcs1Der, &der).err(),
        Some(CryptoError::InvalidKey)
    );
    // The minimum is on the modulus' bits, not its octets: 2047 bits are
    // refused although they take 256 octets, 2048 bits are accepted.
    assert_eq!(
        s.verifying_key(PublicKeyFormat::Pkcs1Der, &rsa_public_der(0x40))
            .err(),
        Some(CryptoError::InvalidKey)
    );
    assert!(
        s.verifying_key(PublicKeyFormat::Pkcs1Der, &rsa_public_der(0xc0))
            .is_ok()
    );
}

/// A PKCS #1 `RSAPublicKey` with a 256-octet odd modulus that starts with
/// `top` and the exponent 65537.
fn rsa_public_der(top: u8) -> Vec<u8> {
    let mut n = vec![top];
    n.extend_from_slice(&[0x5a; 254]);
    n.push(0x01);
    if top >= 0x80 {
        n.insert(0, 0);
    }
    let n_len = u16::try_from(n.len()).unwrap().to_be_bytes();
    let mut body = vec![0x02, 0x82, n_len[0], n_len[1]];
    body.extend_from_slice(&n);
    body.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
    let len = u16::try_from(body.len()).unwrap().to_be_bytes();
    let mut der = vec![0x30, 0x82, len[0], len[1]];
    der.extend_from_slice(&body);
    der
}

#[test]
fn ecdsa_p256() {
    let alg = SignatureAlgorithm::EcdsaP256Sha256;
    // RFC 6979 A.2.5, SHA-256, message "sample".
    let mut sec1 = vec![0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20];
    sec1.extend_from_slice(&hex(
        "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
    ));
    let key = signing(alg, PrivateKeyFormat::Sec1Der, &sec1);
    let expected = hex(concat!(
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
    ));
    assert_eq!(key.sign(b"sample").unwrap(), expected);
    let public = key.verifying_key();
    public.verify(b"sample", &expected).unwrap();
    ecdsa_negative(
        &*public,
        &expected,
        &hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
    );

    // The RFC 9421 key, in its SEC 1 and SPKI encodings and as a point.
    let key = signing(
        alg,
        PrivateKeyFormat::Sec1Der,
        &b64(TEST_KEY_ECC_P256_PRIVATE),
    );
    let spki = b64(TEST_KEY_ECC_P256_PUBLIC);
    let public = verifying(alg, PublicKeyFormat::SpkiDer, &spki);
    let point = verifying(alg, PublicKeyFormat::Raw, &spki[spki.len() - 65..]);
    let signature = key.sign(b"message").unwrap();
    assert_eq!(signature.len(), 64);
    public.verify(b"message", &signature).unwrap();
    point.verify(b"message", &signature).unwrap();
    assert_eq!(
        public.verify(b"massage", &signature),
        Err(CryptoError::BadSignature)
    );
    let s = scheme(alg);
    assert_eq!(
        s.signing_key(PrivateKeyFormat::Raw, &[1; 32]).err(),
        Some(CryptoError::Unsupported)
    );
    assert_eq!(
        s.verifying_key(PublicKeyFormat::Pkcs1Der, &spki).err(),
        Some(CryptoError::Unsupported)
    );
    assert_eq!(
        s.verifying_key(PublicKeyFormat::Raw, &[4; 65]).err(),
        Some(CryptoError::InvalidKey)
    );
    assert_eq!(alloc::format!("{key:?}"), "EcdsaP256SigningKey { .. }");
}

#[test]
fn ecdsa_p384() {
    let alg = SignatureAlgorithm::EcdsaP384Sha384;
    // RFC 6979 A.2.6, SHA-384, message "sample".
    let mut sec1 = vec![0x30, 0x35, 0x02, 0x01, 0x01, 0x04, 0x30];
    sec1.extend_from_slice(&hex(concat!(
        "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA",
        "9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5",
    )));
    let key = signing(alg, PrivateKeyFormat::Sec1Der, &sec1);
    let expected = hex(concat!(
        "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA7",
        "3D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
        "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526",
        "203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
    ));
    assert_eq!(key.sign(b"sample").unwrap(), expected);
    let public = key.verifying_key();
    public.verify(b"sample", &expected).unwrap();
    ecdsa_negative(
        &*public,
        &expected,
        &hex(concat!(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
            "C7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
        )),
    );
    // A P-256 signature does not pass as P-384.
    let p256 = signing(
        SignatureAlgorithm::EcdsaP256Sha256,
        PrivateKeyFormat::Sec1Der,
        &b64(TEST_KEY_ECC_P256_PRIVATE),
    );
    assert_eq!(
        public.verify(b"sample", &p256.sign(b"sample").unwrap()),
        Err(CryptoError::BadSignature)
    );
    assert_eq!(
        scheme(alg)
            .signing_key(PrivateKeyFormat::Sec1Der, &b64(TEST_KEY_ECC_P256_PRIVATE))
            .err(),
        Some(CryptoError::InvalidKey)
    );
}

/// The checks of an ECDSA signature of "sample" whose curve order is `n`.
fn ecdsa_negative(public: &dyn VerifyingKey, signature: &[u8], n: &[u8]) {
    let half = signature.len() / 2;
    let (r, s) = signature.split_at(half);
    // The same signature in DER is refused: RFC 9421 uses `r || s`.
    assert_eq!(
        public.verify(b"sample", &der_signature(r, s)),
        Err(CryptoError::BadSignature)
    );
    // Wrong lengths.
    assert_eq!(
        public.verify(b"sample", &signature[1..]),
        Err(CryptoError::BadSignature)
    );
    assert_eq!(
        public.verify(b"sample", &[signature, &[0]].concat()),
        Err(CryptoError::BadSignature)
    );
    // `r = 0` and `s = 0` are invalid.
    let zero = vec![0; half];
    assert_eq!(
        public.verify(b"sample", &[&zero[..], s].concat()),
        Err(CryptoError::BadSignature)
    );
    assert_eq!(
        public.verify(b"sample", &[r, &zero[..]].concat()),
        Err(CryptoError::BadSignature)
    );
    // `(r, n - s)` is valid too: FIPS 186-5 has no low-S rule, and the
    // crates accept both, as other RFC 9421 verifiers do.
    let high = [r, &negate(n, s)[..]].concat();
    public.verify(b"sample", &high).unwrap();
    let mut tampered = signature.to_vec();
    tampered[3] ^= 1;
    assert_eq!(
        public.verify(b"sample", &tampered),
        Err(CryptoError::BadSignature)
    );
}
