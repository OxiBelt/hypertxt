//! Tests of Digest access authentication: the algorithms, challenges and
//! the client, with the examples of RFC 7616 §3.9.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::auth::Challenge;

use super::*;

/// RFC 7616 §3.9.1.
pub(super) mod rfc_3_9_1 {
    pub(crate) const REALM: &str = "http-auth@example.org";
    pub(crate) const NONCE: &str = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v";
    pub(crate) const OPAQUE: &str = "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS";
    pub(crate) const CNONCE: &str = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";
    /// The SHA-256 challenge, on one line.
    pub(crate) const CHALLENGE_SHA256: &str = concat!(
        r#"Digest realm="http-auth@example.org", qop="auth, auth-int", "#,
        r#"algorithm=SHA-256, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", "#,
        r#"opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#
    );
    pub(crate) const CHALLENGE_MD5: &str = concat!(
        r#"Digest realm="http-auth@example.org", qop="auth, auth-int", "#,
        r#"algorithm=MD5, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", "#,
        r#"opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#
    );
    pub(crate) const AUTHORIZATION_MD5: &str = concat!(
        r#"Digest username="Mufasa", realm="http-auth@example.org", "#,
        r#"uri="/dir/index.html", algorithm=MD5, "#,
        r#"nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", nc=00000001, "#,
        r#"cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", qop=auth, "#,
        r#"response="8ca523f5e9506fed4657c9700eebdbec", "#,
        r#"opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#
    );
    pub(crate) const AUTHORIZATION_SHA256: &str = concat!(
        r#"Digest username="Mufasa", realm="http-auth@example.org", "#,
        r#"uri="/dir/index.html", algorithm=SHA-256, "#,
        r#"nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", nc=00000001, "#,
        r#"cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", qop=auth, "#,
        r#"response="753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1", "#,
        r#"opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#
    );
}

/// RFC 7616 §3.9.2, with the username hash and response of erratum 4897:
/// the RFC prints values computed with SHA-512 truncated to 256 bits, not
/// SHA-512/256 (see `rfc_3_9_2_printed_values_are_truncated_sha512`).
#[cfg_attr(not(feature = "rustcrypto"), allow(dead_code))]
pub(super) mod rfc_3_9_2 {
    pub(crate) const USERNAME: &str = "J\u{e4}s\u{f8}n Doe";
    pub(crate) const PASSWORD: &str = "Secret, or not?";
    pub(crate) const REALM: &str = "api@example.org";
    pub(crate) const NONCE: &str = "5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK";
    pub(crate) const CNONCE: &str = "NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v";
    pub(crate) const USERHASH: &str =
        "793263caabb707a56211940d90411ea4a575adeccb7e360aeb624ed06ece9b0b";
    pub(crate) const RESPONSE: &str =
        "3798d4131c277846293534c3edc11bd8a5e4cdcbff78b05db9d95eeb1cec68a5";
    /// The values printed in the RFC.
    pub(crate) const PRINTED_USERHASH: &str =
        "488869477bf257147b804c45308cd62ac4e25eb717b12b298c79e62dcea254ec";
    pub(crate) const PRINTED_RESPONSE: &str =
        "ae66e67d6b427bd3f120414a82e4acff38e8ecd9101d6c861229025f607a79dd";
    pub(crate) const CHALLENGE: &str = concat!(
        r#"Digest realm="api@example.org", qop="auth", algorithm=SHA-512-256, "#,
        r#"nonce="5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK", "#,
        r#"opaque="HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS", "#,
        r#"charset=UTF-8, userhash=true"#
    );
    pub(crate) const AUTHORIZATION_USERHASH: &str = concat!(
        r#"Digest "#,
        r#"username="793263caabb707a56211940d90411ea4a575adeccb7e360aeb624ed06ece9b0b", "#,
        r#"realm="api@example.org", uri="/doe.json", algorithm=SHA-512-256, "#,
        r#"nonce="5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK", nc=00000001, "#,
        r#"cnonce="NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v", qop=auth, "#,
        r#"response="3798d4131c277846293534c3edc11bd8a5e4cdcbff78b05db9d95eeb1cec68a5", "#,
        r#"opaque="HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS", userhash=true"#
    );
    pub(crate) const AUTHORIZATION_EXT: &str = concat!(
        r#"Digest username*=UTF-8''J%C3%A4s%C3%B8n%20Doe, "#,
        r#"realm="api@example.org", uri="/doe.json", algorithm=SHA-512-256, "#,
        r#"nonce="5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK", nc=00000001, "#,
        r#"cnonce="NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v", qop=auth, "#,
        r#"response="3798d4131c277846293534c3edc11bd8a5e4cdcbff78b05db9d95eeb1cec68a5", "#,
        r#"opaque="HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS", userhash=false"#
    );
}

pub(super) fn challenge(value: &str) -> Challenge {
    let mut list = Challenge::parse_list(value.as_bytes()).unwrap();
    assert_eq!(list.len(), 1);
    list.remove(0)
}

#[test]
fn algorithm_names() {
    for &a in Algorithm::ALL {
        assert_eq!(Algorithm::from_name(a.name().as_bytes()), Some(a));
        assert_eq!(format!("{a}"), a.name());
        assert_eq!(a.is_session(), a.name().ends_with("-sess"));
    }
    assert_eq!(Algorithm::from_name(b"sha-256"), Some(Algorithm::Sha256));
    assert_eq!(
        Algorithm::from_name(b"sha-512-256-SESS"),
        Some(Algorithm::Sha512_256Sess)
    );
    assert_eq!(Algorithm::from_name(b"SHA-512"), None);
    assert_eq!(Algorithm::from_name(b"SHA-256 "), None);
    assert_eq!(
        Algorithm::Sha512_256.hash_algorithm(),
        HashAlgorithm::Sha512_256
    );
    assert_eq!(Qop::from_token(b"AUTH-INT"), Some(Qop::AuthInt));
    assert_eq!(Qop::from_token(b"auth-conf"), None);
}

#[test]
fn nc_format() {
    assert_eq!(&format_nc(1), b"00000001");
    assert_eq!(&format_nc(0xdead_beef), b"deadbeef");
    assert_eq!(parse_nc(b"0000000A"), Some(10));
    assert_eq!(parse_nc(b"ffffffff"), Some(u32::MAX));
    assert_eq!(parse_nc(b"00000001"), Some(1));
    // The count starts at 1 (RFC 7616 §3.4).
    for bad in [
        &b"1"[..],
        b"000000001",
        b"0000000g",
        b"+0000001",
        b"",
        b"00000000",
    ] {
        assert_eq!(parse_nc(bad), None);
    }
}

#[test]
fn rfc_3_9_1_challenges_parse_and_build() {
    use rfc_3_9_1::*;
    let sha = DigestChallenge::parse(&challenge(CHALLENGE_SHA256)).unwrap();
    assert_eq!(sha.realm(), REALM.as_bytes());
    assert_eq!(sha.nonce(), NONCE.as_bytes());
    assert_eq!(sha.opaque(), Some(OPAQUE.as_bytes()));
    assert_eq!(sha.algorithm(), Algorithm::Sha256);
    assert!(sha.supports_qop(Qop::Auth) && sha.supports_qop(Qop::AuthInt));
    assert!(!sha.stale() && !sha.charset_utf8() && !sha.userhash());
    assert!(sha.domain().is_empty());
    let qops = [Qop::Auth, Qop::AuthInt];
    let built = DigestChallenge::new(REALM, NONCE, Algorithm::Sha256, &qops)
        .unwrap()
        .with_opaque(OPAQUE)
        .unwrap();
    assert_eq!(built, sha);
    assert_eq!(built.to_challenge().to_header_value(), CHALLENGE_SHA256);
    let md5 = DigestChallenge::parse(&challenge(CHALLENGE_MD5)).unwrap();
    assert_eq!(md5.algorithm(), Algorithm::Md5);
    assert_eq!(md5.to_challenge().to_header_value(), CHALLENGE_MD5);
}

#[test]
fn rfc_3_9_2_challenge_parses_and_builds() {
    use rfc_3_9_2::*;
    let parsed = DigestChallenge::parse(&challenge(CHALLENGE)).unwrap();
    assert!(parsed.charset_utf8() && parsed.userhash());
    assert_eq!(parsed.algorithm(), Algorithm::Sha512_256);
    let built = DigestChallenge::new(REALM, NONCE, Algorithm::Sha512_256, &[Qop::Auth])
        .unwrap()
        .with_opaque("HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS")
        .unwrap()
        .with_charset_utf8(true)
        .with_userhash(true);
    assert_eq!(built, parsed);
    assert_eq!(built.to_challenge().to_header_value(), CHALLENGE);
}

#[cfg(feature = "rustcrypto")]
mod rustcrypto {
    use super::*;
    use crate::crypto::rustcrypto::provider;

    fn client(challenge_value: &str, username: &str, password: &str) -> DigestClient {
        let c = DigestChallenge::parse(&challenge(challenge_value)).unwrap();
        DigestClient::new(provider(), c, username, password).unwrap()
    }

    fn header(a: &Authorization) -> String {
        String::from(a.credentials.to_header_value().to_str().unwrap())
    }

    #[test]
    fn rfc_3_9_1_client_responses() {
        use rfc_3_9_1::*;
        for (challenge_value, expected) in [
            (CHALLENGE_SHA256, AUTHORIZATION_SHA256),
            (CHALLENGE_MD5, AUTHORIZATION_MD5),
        ] {
            let mut client = client(challenge_value, "Mufasa", "Circle of Life");
            let authorization = client
                .authorize_with_cnonce("GET", "/dir/index.html", None, CNONCE)
                .unwrap();
            assert_eq!(header(&authorization), expected);
            assert_eq!(client.nonce_count(), 1);
        }
    }

    #[test]
    fn rfc_3_9_2_client_with_userhash_and_username_star() {
        use rfc_3_9_2::*;
        let mut c = client(CHALLENGE, USERNAME, PASSWORD);
        assert!(c.challenge().charset_utf8() && c.challenge().userhash());
        let authorization = c
            .authorize_with_cnonce("GET", "/doe.json", None, CNONCE)
            .unwrap();
        assert_eq!(header(&authorization), AUTHORIZATION_USERHASH);

        // Without userhash, the non-ASCII name goes in `username*`; this
        // client leaves `userhash` out rather than sending `false`.
        let without = CHALLENGE.replace(", userhash=true", "");
        let mut c = client(&without, USERNAME, PASSWORD);
        let authorization = c
            .authorize_with_cnonce("GET", "/doe.json", None, CNONCE)
            .unwrap();
        assert_eq!(
            header(&authorization),
            AUTHORIZATION_EXT.trim_end_matches(", userhash=false")
        );
    }

    #[test]
    fn rfc_3_9_2_printed_values_are_truncated_sha512() {
        // Erratum 4897: the RFC's values are SHA-512 cut to 256 bits.
        use rfc_3_9_2::*;
        let sha512 = provider().hash(HashAlgorithm::Sha512).unwrap();
        let truncated = |data: &[u8]| {
            let full = h(sha512, &[data]);
            String::from_utf8(full.as_bytes()[..64].to_vec()).unwrap()
        };
        assert_eq!(
            truncated(format!("{USERNAME}:{REALM}").as_bytes()),
            PRINTED_USERHASH
        );
        let ha1 = truncated(format!("{USERNAME}:{REALM}:{PASSWORD}").as_bytes());
        let ha2 = truncated(b"GET:/doe.json");
        let response = truncated(format!("{ha1}:{NONCE}:00000001:{CNONCE}:auth:{ha2}").as_bytes());
        assert_eq!(response, PRINTED_RESPONSE);
        // And SHA-512/256 gives the corrected values.
        let sha512_256 = provider().hash(HashAlgorithm::Sha512_256).unwrap();
        let hashed = h(sha512_256, &[format!("{USERNAME}:{REALM}").as_bytes()]);
        assert_eq!(hashed.as_bytes(), USERHASH.as_bytes());
        assert_ne!(USERHASH, PRINTED_USERHASH);
        assert_ne!(RESPONSE, PRINTED_RESPONSE);
    }

    #[test]
    fn choose_takes_the_strongest_supported_challenge() {
        use rfc_3_9_1::*;
        let list = |algorithms: &[&str]| -> Vec<Challenge> {
            algorithms
                .iter()
                .map(|a| challenge(&CHALLENGE_SHA256.replace("SHA-256", a)))
                .collect()
        };
        let pick = |c: &[Challenge], md5| DigestChallenge::choose(c, provider(), md5);
        // The RFC's order: SHA-256 first.
        let rfc = [challenge(CHALLENGE_SHA256), challenge(CHALLENGE_MD5)];
        assert_eq!(pick(&rfc, true).unwrap().algorithm(), Algorithm::Sha256);
        assert_eq!(pick(&rfc[1..], false), None);
        assert_eq!(pick(&rfc[1..], true).unwrap().algorithm(), Algorithm::Md5);
        let c = list(&["MD5", "SHA-256", "SHA-512-256", "SHA-256-sess"]);
        assert_eq!(pick(&c, true).unwrap().algorithm(), Algorithm::Sha512_256);
        let c = list(&["MD5", "SHA-256-sess", "SHA-256", "SHA-512"]);
        assert_eq!(pick(&c, true).unwrap().algorithm(), Algorithm::Sha256Sess);
        let c = list(&["MD5-sess", "SHA-1"]);
        assert_eq!(pick(&c, false), None);
        assert_eq!(pick(&c, true).unwrap().algorithm(), Algorithm::Md5Sess);
        // Other schemes and broken challenges are skipped.
        let mut c = Challenge::parse_list(br#"Basic realm="x", Digest realm="x""#).unwrap();
        c.push(challenge(CHALLENGE_MD5));
        assert_eq!(pick(&c, true).unwrap().algorithm(), Algorithm::Md5);
    }

    #[test]
    fn nonce_count_increases_and_is_bounded() {
        use rfc_3_9_1::*;
        let mut client = client(CHALLENGE_SHA256, "Mufasa", "Circle of Life");
        for n in 1..=3u32 {
            let a = client.authorize("GET", "/", None).unwrap();
            let text = header(&a);
            assert!(text.contains(&format!("nc={n:08x},")), "{text}");
        }
        // Random cnonces differ.
        let a = client.authorize("GET", "/", None).unwrap();
        let b = client.authorize("GET", "/", None).unwrap();
        assert_ne!(a.check.cnonce, b.check.cnonce);
        assert_eq!(a.check.cnonce.len(), 32);
        client.nc = u32::MAX - 1;
        assert!(client.authorize("GET", "/", None).is_ok());
        assert_eq!(
            client.authorize("GET", "/", None).unwrap_err(),
            Error::NonceCountExhausted
        );
        // A stale challenge restarts the count.
        let stale = CHALLENGE_SHA256.replace(NONCE, "new-nonce") + ", stale=true";
        let stale = DigestChallenge::parse(&challenge(&stale)).unwrap();
        assert!(stale.stale());
        client.update_challenge(stale).unwrap();
        assert_eq!(client.nonce_count(), 0);
        let a = client.authorize("GET", "/", None).unwrap();
        assert_eq!(a.check.nonce, b"new-nonce");
        assert_eq!(a.check.nc, 1);
        // Another realm is another session.
        let other = CHALLENGE_SHA256.replace(REALM, "other");
        let other = DigestChallenge::parse(&challenge(&other)).unwrap();
        assert_eq!(
            client.update_challenge(other).unwrap_err(),
            Error::RealmMismatch
        );
    }

    #[test]
    fn update_challenge_refuses_a_weaker_algorithm() {
        use rfc_3_9_1::*;
        let stale = |algorithm: &str| {
            let value = CHALLENGE_SHA256
                .replace(NONCE, "new-nonce")
                .replace("SHA-256", algorithm)
                + ", stale=true";
            DigestChallenge::parse(&challenge(&value)).unwrap()
        };
        // A SHA-256 session takes neither MD5 nor MD5-sess.
        let mut session = client(CHALLENGE_SHA256, "Mufasa", "Circle of Life");
        for weaker in ["MD5", "MD5-sess"] {
            assert_eq!(
                session.update_challenge(stale(weaker)).unwrap_err(),
                Error::AlgorithmDowngrade
            );
            assert_eq!(session.challenge().algorithm(), Algorithm::Sha256);
            assert_eq!(session.challenge().nonce(), NONCE.as_bytes());
        }
        // The same hash, its -sess variant, or a stronger one is taken.
        for (name, algorithm) in [
            ("SHA-256", Algorithm::Sha256),
            ("SHA-256-sess", Algorithm::Sha256Sess),
            ("SHA-512-256", Algorithm::Sha512_256),
        ] {
            session.update_challenge(stale(name)).unwrap();
            assert_eq!(session.challenge().algorithm(), algorithm);
        }
        // Then SHA-256 is a downgrade too.
        assert_eq!(
            session.update_challenge(stale("SHA-256")).unwrap_err(),
            Error::AlgorithmDowngrade
        );
        // An MD5 session stays MD5, or moves up.
        let mut md5 = client(CHALLENGE_MD5, "Mufasa", "Circle of Life");
        md5.update_challenge(stale("MD5-sess")).unwrap();
        md5.update_challenge(stale("MD5")).unwrap();
        md5.update_challenge(stale("SHA-256")).unwrap();
        assert_eq!(
            md5.update_challenge(stale("MD5")).unwrap_err(),
            Error::AlgorithmDowngrade
        );
    }

    #[test]
    fn update_challenge_refuses_dropping_userhash() {
        use rfc_3_9_1::*;
        let stale = |userhash: bool| {
            let mut value = CHALLENGE_SHA256.replace(NONCE, "new-nonce") + ", stale=true";
            if userhash {
                value.push_str(", userhash=true");
            }
            DigestChallenge::parse(&challenge(&value)).unwrap()
        };
        let hashed = format!("{CHALLENGE_SHA256}, userhash=true");
        let mut session = client(&hashed, "Mufasa", "Circle of Life");
        assert_eq!(
            session.update_challenge(stale(false)).unwrap_err(),
            Error::UserhashDowngrade
        );
        // The session is unchanged: same nonce, user name still hashed.
        assert!(session.challenge().userhash());
        assert_eq!(session.challenge().nonce(), NONCE.as_bytes());
        session.update_challenge(stale(true)).unwrap();
        let text = header(&session.authorize("GET", "/", None).unwrap());
        assert!(text.contains("userhash=true"), "{text}");
        // A session without userhash takes a challenge that adds it.
        let mut plain = client(CHALLENGE_SHA256, "Mufasa", "Circle of Life");
        plain.update_challenge(stale(false)).unwrap();
        plain.update_challenge(stale(true)).unwrap();
        assert!(plain.challenge().userhash());
    }

    #[test]
    fn update_challenge_refuses_dropping_auth_int_once_used() {
        use rfc_3_9_1::*;
        let stale = |qop: &str| {
            let value = CHALLENGE_SHA256
                .replace(NONCE, "new-nonce")
                .replace("auth, auth-int", qop)
                + ", stale=true";
            DigestChallenge::parse(&challenge(&value)).unwrap()
        };
        // Before any auth-int request, a challenge with auth only is
        // taken.
        let mut session = client(CHALLENGE_SHA256, "Mufasa", "Circle of Life");
        session.authorize("GET", "/", None).unwrap();
        session.update_challenge(stale("auth")).unwrap();
        // Once a request used auth-int, the next challenge must offer it.
        let mut session = client(CHALLENGE_SHA256, "Mufasa", "Circle of Life");
        let entity = EntityDigest::compute(provider(), Algorithm::Sha256, b"body").unwrap();
        let a = session.authorize("POST", "/", Some(&entity)).unwrap();
        assert!(header(&a).contains("qop=auth-int"));
        assert_eq!(
            session.update_challenge(stale("auth")).unwrap_err(),
            Error::QopDowngrade
        );
        assert_eq!(session.challenge().nonce(), NONCE.as_bytes());
        assert_eq!(session.nonce_count(), 1);
        session.update_challenge(stale("auth-int")).unwrap();
        session.update_challenge(stale("auth, auth-int")).unwrap();
        // It stays a requirement after a stale challenge.
        assert_eq!(
            session.update_challenge(stale("auth")).unwrap_err(),
            Error::QopDowngrade
        );
    }

    #[test]
    fn session_algorithms_keep_their_cnonce() {
        use rfc_3_9_1::*;
        let value = CHALLENGE_SHA256.replace("SHA-256", "SHA-256-sess");
        let mut c = client(&value, "Mufasa", "Circle of Life");
        c.authorize_with_cnonce("GET", "/dir/index.html", None, CNONCE)
            .unwrap();
        // Computed independently: KD(H(H(A1) ":" nonce ":" cnonce), ...)
        // with nc=00000002.
        let second = c.authorize("GET", "/dir/index.html", None).unwrap();
        assert_eq!(second.check.cnonce, CNONCE);
        let expected = "6bb0010aa4bdf46422a798c509ea32e256f27bd37de5cc3bdf8ed51e1d77d650";
        assert!(header(&second).contains(expected));
        assert_eq!(
            c.authorize_with_cnonce("GET", "/", None, "other")
                .unwrap_err(),
            Error::InvalidParameter("cnonce")
        );
        // MD5-sess, computed independently.
        let value = CHALLENGE_MD5.replace("MD5", "MD5-sess");
        let mut c = client(&value, "Mufasa", "Circle of Life");
        let a = c
            .authorize_with_cnonce("GET", "/dir/index.html", None, CNONCE)
            .unwrap();
        assert!(header(&a).contains("response=\"e783283f46242139c486a698fec7211d\""));
    }

    #[test]
    fn auth_int_needs_the_entity_digest() {
        use rfc_3_9_1::*;
        let mut c = client(CHALLENGE_SHA256, "Mufasa", "Circle of Life");
        let mut hasher = c.entity_hasher().unwrap();
        hasher.update(b"hel");
        hasher.update(b"lo");
        let entity = hasher.finish();
        assert_eq!(
            entity,
            EntityDigest::compute(provider(), Algorithm::Sha256, b"hello").unwrap()
        );
        let a = c
            .authorize_with_cnonce("GET", "/dir/index.html", Some(&entity), CNONCE)
            .unwrap();
        // Computed independently with qop=auth-int and H("hello").
        let text = header(&a);
        assert!(text.contains("qop=auth-int,"), "{text}");
        let expected = "887bb8d7a6c4cc95528278df0ec68f641244105a1d6a3aa8769488086b20e097";
        assert!(text.contains(expected), "{text}");
        // Only auth-int offered, and no entity.
        let only = CHALLENGE_SHA256.replace("auth, auth-int", "auth-int");
        let mut c = client(&only, "Mufasa", "Circle of Life");
        assert_eq!(
            c.authorize("GET", "/", None).unwrap_err(),
            Error::EntityDigestRequired
        );
        // An entity digest of another hash.
        let md5 = EntityDigest::compute(provider(), Algorithm::Md5, b"hello").unwrap();
        assert_eq!(
            c.authorize("GET", "/", Some(&md5)).unwrap_err(),
            Error::EntityDigestRequired
        );
        assert_eq!(c.nonce_count(), 0);
        let raw = provider()
            .hash(HashAlgorithm::Sha256)
            .unwrap()
            .hash(b"hello");
        let from_raw = EntityDigest::from_digest(Algorithm::Sha256, raw.as_bytes()).unwrap();
        assert_eq!(from_raw, entity);
        assert!(EntityDigest::from_digest(Algorithm::Sha256, &[0; 16]).is_err());
    }

    #[test]
    fn client_checks_its_input() {
        use rfc_3_9_1::*;
        let c = DigestChallenge::parse(&challenge(CHALLENGE_SHA256)).unwrap();
        let new = |u: &str, p: &str| DigestClient::new(provider(), c.clone(), u, p);
        assert_eq!(new("a:b", "p").unwrap_err(), Error::ColonInUsername);
        assert_eq!(new("a\u{1}", "p").unwrap_err(), Error::ControlCharacter);
        assert_eq!(new("a", "p\u{9f}").unwrap_err(), Error::ControlCharacter);
        let mut client = new("Mufasa", "Circle of Life").unwrap();
        for (method, uri, cnonce, what) in [
            ("GE T", "/", "c", "method"),
            ("", "/", "c", "method"),
            ("GET", "", "c", "uri"),
            ("GET", "/\n", "c", "uri"),
            ("GET", "/", "", "cnonce"),
            ("GET", "/", "a\"b", "cnonce"),
            ("GET", "/", "a b", "cnonce"),
        ] {
            assert_eq!(
                client
                    .authorize_with_cnonce(method, uri, None, cnonce)
                    .unwrap_err(),
                Error::InvalidParameter(what)
            );
        }
        let long = "/".repeat(MAX_PARAM_LEN + 1);
        assert_eq!(
            client.authorize("GET", &long, None).unwrap_err(),
            Error::TooLarge
        );
        assert_eq!(client.nonce_count(), 0);

        // charset=UTF-8: the PRECIS profiles.
        let utf8 = String::from(CHALLENGE_SHA256) + ", charset=utf-8";
        let utf8 = DigestChallenge::parse(&challenge(&utf8)).unwrap();
        assert!(utf8.charset_utf8());
        let new = |u: &str, p: &str| DigestClient::new(provider(), utf8.clone(), u, p);
        assert_eq!(new("a\u{ff1a}b", "p").unwrap_err(), Error::ColonInUsername);
        // Userparts may be separated by more than one space (RFC 8265
        // §3.1), but none may lead or trail.
        assert!(new("a  b", "p").is_ok());
        for bad in [" a", "a ", "a  "] {
            assert!(matches!(new(bad, "p"), Err(Error::Precis(_))), "{bad:?}");
        }
        assert!(matches!(new("a", ""), Err(Error::Precis(_))));
        // Fullwidth letters are width-mapped, so the name is ASCII.
        let mut client = new("\u{ff2d}ufasa", "Circle of Life").unwrap();
        let a = client
            .authorize_with_cnonce("GET", "/dir/index.html", None, CNONCE)
            .unwrap();
        let expected = "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1";
        assert!(header(&a).contains(expected));
    }

    #[test]
    fn secrets_stay_out_of_debug() {
        use rfc_3_9_1::*;
        let mut client = client(CHALLENGE_SHA256, "Mufasa", "Circle of Life");
        let a = client
            .authorize_with_cnonce("GET", "/dir/index.html", None, CNONCE)
            .unwrap();
        let shown = format!("{client:?} {a:?}");
        for secret in ["Mufasa", "Circle", "753927fa", "4496794697"] {
            assert!(!shown.contains(secret), "{shown}");
        }
        let entity = EntityDigest::compute(provider(), Algorithm::Sha256, b"x").unwrap();
        let hasher = client.entity_hasher().unwrap();
        assert!(!format!("{entity:?} {hasher:?}").is_empty());
    }
}

#[test]
fn challenge_parse_rules() {
    use rfc_3_9_1::*;
    let parse = |v: &str| DigestChallenge::parse(&challenge(v));
    assert_eq!(
        parse(&CHALLENGE_SHA256.replace("realm=", "x=")),
        Err(Error::MissingParameter("realm"))
    );
    assert_eq!(
        parse(&CHALLENGE_SHA256.replace("nonce=", "x=")),
        Err(Error::MissingParameter("nonce"))
    );
    assert_eq!(
        parse(&CHALLENGE_SHA256.replace(NONCE, "")),
        Err(Error::InvalidParameter("nonce"))
    );
    assert_eq!(
        parse(&CHALLENGE_SHA256.replace("qop=", "x=")),
        Err(Error::MissingParameter("qop"))
    );
    assert_eq!(
        parse(&CHALLENGE_SHA256.replace("auth, auth-int", "auth-conf, x")),
        Err(Error::NoSupportedQop)
    );
    assert_eq!(
        parse(&CHALLENGE_SHA256.replace("SHA-256", "SHA-1")),
        Err(Error::UnsupportedAlgorithm)
    );
    assert_eq!(parse(r#"Basic realm="x""#), Err(Error::NotDigest));
    assert_eq!(parse("Digest abc=="), Err(Error::NotDigest));
    // No algorithm: MD5. Unknown qop options and parameters are ignored.
    let c = parse(r#"Digest realm="r", nonce="n", qop="auth-conf,auth", x=y"#).unwrap();
    assert_eq!(c.algorithm(), Algorithm::Md5);
    assert!(c.supports_qop(Qop::Auth) && !c.supports_qop(Qop::AuthInt));
    // Flags.
    let c = parse(concat!(
        r#"Digest realm="r", nonce="n", qop=auth, stale=TRUE, "#,
        r#"userhash="True", charset="utf-8""#
    ))
    .unwrap();
    assert!(c.stale() && c.userhash() && c.charset_utf8());
    let c = parse(concat!(
        r#"Digest realm="r", nonce="n", qop=auth, stale=yes, "#,
        r#"userhash=false, charset=latin1"#
    ))
    .unwrap();
    assert!(!c.stale() && !c.userhash() && !c.charset_utf8());
    // Domain.
    let c = parse(r#"Digest realm="r", nonce="n", qop=auth, domain="/a  http://x/b ""#).unwrap();
    assert_eq!(c.domain(), ["/a", "http://x/b"]);
    let many = (0..=MAX_DOMAIN_URIS)
        .map(|i| format!("/{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let value = format!(r#"Digest realm="r", nonce="n", qop=auth, domain="{many}""#);
    assert_eq!(parse(&value), Err(Error::TooLarge));
}

#[test]
fn challenge_limits() {
    let mut value = String::from(r#"Digest realm="r", nonce="n", qop=auth"#);
    for i in 0..MAX_PARAMS {
        value.push_str(&format!(", p{i}=x"));
    }
    assert_eq!(
        DigestChallenge::parse(&challenge(&value)),
        Err(Error::TooLarge)
    );
    let long = "n".repeat(MAX_PARAM_LEN + 1);
    let value = format!(r#"Digest realm="r", nonce="{long}", qop=auth"#);
    assert_eq!(
        DigestChallenge::parse(&challenge(&value)),
        Err(Error::TooLarge)
    );
    assert_eq!(
        DigestChallenge::new("r", long, Algorithm::Sha256, &[Qop::Auth]).unwrap_err(),
        Error::TooLarge
    );
}

#[test]
fn challenge_builder_rules() {
    let base = || DigestChallenge::new("r", "n", Algorithm::Sha256, &[Qop::Auth]).unwrap();
    assert_eq!(
        DigestChallenge::new("r", "", Algorithm::Sha256, &[Qop::Auth]).unwrap_err(),
        Error::InvalidParameter("nonce")
    );
    assert_eq!(
        DigestChallenge::new("r\n", "n", Algorithm::Sha256, &[Qop::Auth]).unwrap_err(),
        Error::InvalidParameter("realm")
    );
    assert_eq!(
        DigestChallenge::new("r", "n", Algorithm::Sha256, &[]).unwrap_err(),
        Error::NoSupportedQop
    );
    assert!(base().with_opaque("a\u{7f}").is_err());
    assert!(base().with_domain(&["a b"]).is_err());
    assert!(base().with_domain(&[""]).is_err());
    let c = base()
        .with_domain(&["/a", "https://example.com/b"])
        .unwrap()
        .with_stale(true)
        .with_charset_utf8(true)
        .with_userhash(true);
    assert_eq!(
        c.to_challenge().to_header_value(),
        concat!(
            r#"Digest realm="r", domain="/a https://example.com/b", qop="auth", "#,
            r#"algorithm=SHA-256, nonce="n", stale=true, charset=UTF-8, userhash=true"#
        )
    );
    let int = DigestChallenge::new("r", "n", Algorithm::Md5Sess, &[Qop::AuthInt]).unwrap();
    assert_eq!(
        int.to_challenge().to_header_value(),
        r#"Digest realm="r", qop="auth-int", algorithm=MD5-sess, nonce="n""#
    );
    let back = DigestChallenge::parse(&c.to_challenge()).unwrap();
    assert_eq!(back, c);
}
