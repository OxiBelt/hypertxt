//! Tests of the server side of Digest access authentication, of
//! `Authentication-Info` and of nonces, with the examples of RFC 7616
//! §3.9.

use alloc::format;
use alloc::string::String;

use whitetext_core::auth::{AuthData, Credentials};

use super::tests::{rfc_3_9_1, rfc_3_9_2};
use super::*;

fn credentials(value: &str) -> Result<DigestCredentials, Error> {
    DigestCredentials::parse(&Credentials::parse(value.as_bytes()).unwrap())
}

#[test]
fn rfc_3_9_1_credentials_parse() {
    use rfc_3_9_1::*;
    let c = credentials(AUTHORIZATION_SHA256).unwrap();
    assert_eq!(c.username(), &Username::Plain(String::from("Mufasa")));
    assert!(!c.userhash());
    assert_eq!(c.realm(), REALM.as_bytes());
    assert_eq!(c.uri(), b"/dir/index.html");
    assert_eq!(c.algorithm(), Algorithm::Sha256);
    assert_eq!(c.nonce(), NONCE.as_bytes());
    assert_eq!(c.nc(), 1);
    assert_eq!(c.cnonce(), CNONCE.as_bytes());
    assert_eq!(c.qop(), Qop::Auth);
    assert_eq!(c.opaque(), Some(OPAQUE.as_bytes()));
    assert_eq!(
        credentials(AUTHORIZATION_MD5).unwrap().algorithm(),
        Algorithm::Md5
    );
}

#[test]
fn rfc_3_9_2_credentials_parse() {
    use rfc_3_9_2::*;
    let c = credentials(AUTHORIZATION_USERHASH).unwrap();
    assert_eq!(c.username(), &Username::Hashed(String::from(USERHASH)));
    assert!(c.userhash());
    let c = credentials(AUTHORIZATION_EXT).unwrap();
    assert_eq!(c.username(), &Username::Plain(String::from(USERNAME)));
    assert!(!c.userhash());
    // Upper-case hexadecimal is read in lowercase.
    let upper = AUTHORIZATION_USERHASH.replace(USERHASH, &USERHASH.to_ascii_uppercase());
    let c = credentials(&upper).unwrap();
    assert_eq!(c.username(), &Username::Hashed(String::from(USERHASH)));
}

#[test]
fn credentials_parse_rules() {
    use rfc_3_9_1::*;
    let base = AUTHORIZATION_SHA256;
    let case = |from: &str, to: &str| credentials(&base.replace(from, to));
    assert_eq!(
        case("username=\"Mufasa\"", "x=y").unwrap_err(),
        Error::MissingParameter("username")
    );
    assert_eq!(
        case(
            "username=\"Mufasa\"",
            "username=\"Mufasa\", username*=UTF-8''Mufasa"
        )
        .unwrap_err(),
        Error::InvalidParameter("username*")
    );
    assert_eq!(
        case("username=\"Mufasa\"", "username*=UTF-8''%ZZ").unwrap_err(),
        Error::InvalidParameter("username*")
    );
    assert_eq!(
        case("username=\"Mufasa\"", "username*=UTF-8''M%C3%BCfasa")
            .unwrap()
            .username(),
        &Username::Plain(String::from("M\u{fc}fasa"))
    );
    for (name, from, to) in [
        ("realm", "realm=", "x="),
        ("uri", "uri=", "x="),
        ("uri", "uri=\"/dir/index.html\"", "uri=\"\""),
        ("nonce", "nonce=", "x="),
        ("nc", "nc=", "x="),
        ("cnonce", "cnonce=", "x="),
        ("qop", "qop=", "x="),
        ("response", "response=", "x="),
    ] {
        assert_eq!(
            case(from, to).unwrap_err(),
            Error::MissingParameter(name),
            "{to}"
        );
    }
    for (name, from, to) in [
        ("nc", "nc=00000001", "nc=1"),
        ("nc", "nc=00000001", "nc=0000000x"),
        ("nc", "nc=00000001", "nc=00000000"),
        ("qop", "qop=auth", "qop=auth-conf"),
        ("response", "response=\"7539", "response=\"753"),
        ("response", "response=\"7539", "response=\"x539"),
    ] {
        assert_eq!(
            case(from, to).unwrap_err(),
            Error::InvalidParameter(name),
            "{to}"
        );
    }
    // A response of the wrong algorithm's length.
    assert_eq!(
        case("algorithm=SHA-256", "algorithm=MD5").unwrap_err(),
        Error::InvalidParameter("response")
    );
    assert_eq!(
        case("algorithm=SHA-256", "algorithm=SHA-1").unwrap_err(),
        Error::UnsupportedAlgorithm
    );
    // No algorithm: MD5, so the SHA-256 response is too long.
    assert_eq!(
        case("algorithm=SHA-256, ", "").unwrap_err(),
        Error::InvalidParameter("response")
    );
    // userhash with a name that is not a hash, or with username*.
    assert_eq!(
        credentials(&(String::from(base) + ", userhash=true")).unwrap_err(),
        Error::InvalidParameter("username")
    );
    assert_eq!(
        credentials(&rfc_3_9_2::AUTHORIZATION_EXT.replace("=false", "=true")).unwrap_err(),
        Error::InvalidParameter("username*")
    );
    // Not Digest, or a token68.
    let basic = Credentials::parse(b"Basic YTpi").unwrap();
    assert_eq!(
        DigestCredentials::parse(&basic).err(),
        Some(Error::NotDigest)
    );
    let token = Credentials::new("Digest", AuthData::Token68(String::from("abc"))).unwrap();
    assert_eq!(
        DigestCredentials::parse(&token).err(),
        Some(Error::NotDigest)
    );
    // Limits.
    let mut many = String::from(base);
    for i in 0..MAX_PARAMS {
        many.push_str(&format!(", p{i}=x"));
    }
    assert_eq!(credentials(&many).unwrap_err(), Error::TooLarge);
    let long = format!("uri=\"/{}\"", "a".repeat(MAX_PARAM_LEN));
    assert_eq!(
        case("uri=\"/dir/index.html\"", &long).unwrap_err(),
        Error::TooLarge
    );
}

#[cfg(feature = "rustcrypto")]
mod rustcrypto {
    use alloc::vec::Vec;
    use core::cell::Cell;

    use whitetext_core::StatusCode;
    use whitetext_core::auth::Challenge;

    use super::super::tests;
    use super::*;
    use crate::crypto::rustcrypto::provider;

    fn rfc_3_9_1_server() -> DigestServer {
        use rfc_3_9_1::*;
        DigestServer::new(provider(), REALM)
            .unwrap()
            .with_algorithms(&[Algorithm::Sha256, Algorithm::Md5])
            .unwrap()
            .with_qops(&[Qop::Auth, Qop::AuthInt])
            .unwrap()
            .with_opaque(OPAQUE)
            .unwrap()
            .with_charset_utf8(false)
    }

    fn mufasa(_: &Username, _: Algorithm) -> Option<StoredSecret> {
        Some(StoredSecret::password("Mufasa", "Circle of Life"))
    }

    fn valid(_: &NonceUse<'_>) -> NonceCheck {
        NonceCheck::Valid
    }

    const GET_INDEX: RequestInfo<'static> = RequestInfo::new("GET", "/dir/index.html");

    #[test]
    fn rfc_3_9_1_server_challenges() {
        use rfc_3_9_1::*;
        let challenges = rfc_3_9_1_server()
            .challenges(NONCE.as_bytes(), false)
            .unwrap();
        let values: Vec<_> = challenges.iter().map(Challenge::to_header_value).collect();
        assert_eq!(values, [CHALLENGE_SHA256, CHALLENGE_MD5]);
        let stale = rfc_3_9_1_server().challenges(b"n2", true).unwrap();
        assert!(DigestChallenge::parse(&stale[0]).unwrap().stale());
        assert_eq!(rfc_3_9_1_server().realm(), REALM.as_bytes());
    }

    #[test]
    fn rfc_3_9_1_server_verifies() {
        use rfc_3_9_1::*;
        let server = rfc_3_9_1_server();
        for value in [AUTHORIZATION_SHA256, AUTHORIZATION_MD5] {
            let c = credentials(value).unwrap();
            let checked = Cell::new(false);
            let verified = server
                .verify(&c, &GET_INDEX, mufasa, |n| {
                    assert_eq!(n.nonce, NONCE.as_bytes());
                    assert_eq!(n.nc, 1);
                    assert_eq!(n.cnonce, CNONCE.as_bytes());
                    checked.set(true);
                    NonceCheck::Valid
                })
                .unwrap();
            assert!(checked.get());
            assert_eq!(
                verified.username(),
                &Username::Plain(String::from("Mufasa"))
            );
            assert_eq!(verified.algorithm(), c.algorithm());
            assert_eq!((verified.qop(), verified.nc()), (Qop::Auth, 1));
            assert_eq!(verified.nonce(), NONCE.as_bytes());
            // The same with the stored H(A1).
            let ha1 = server
                .ha1(c.algorithm(), "Mufasa", "Circle of Life")
                .unwrap();
            let lookup = |_: &Username, a: Algorithm| StoredSecret::ha1(a, &ha1).ok();
            assert!(server.verify(&c, &GET_INDEX, lookup, valid).is_ok());
        }
        // rspauth for qop=auth, computed independently.
        let c = credentials(AUTHORIZATION_SHA256).unwrap();
        let verified = server.verify(&c, &GET_INDEX, mufasa, valid).unwrap();
        let info = verified.authentication_info(None, None).unwrap();
        assert_eq!(
            info,
            concat!(
                r#"qop=auth, "#,
                r#"rspauth="86d3b25618d41854ca5039a5d7e53ff6355d5134a9b1fb088a78ac3c462195a0", "#,
                r#"cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", nc=00000001"#
            )
        );
        let info = verified.authentication_info(None, Some(b"next")).unwrap();
        assert!(
            info.to_str()
                .unwrap()
                .starts_with("nextnonce=\"next\", qop=auth")
        );
    }

    fn rfc_3_9_2_server() -> DigestServer {
        DigestServer::new(provider(), rfc_3_9_2::REALM)
            .unwrap()
            .with_algorithms(&[Algorithm::Sha512_256])
            .unwrap()
            .with_opaque("HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS")
            .unwrap()
            .with_userhash(true)
    }

    #[test]
    fn rfc_3_9_2_server_verifies_both_forms() {
        use rfc_3_9_2::*;
        let server = rfc_3_9_2_server();
        let challenges = server.challenges(NONCE.as_bytes(), false).unwrap();
        assert_eq!(challenges[0].to_header_value(), CHALLENGE);
        let userhash = server.userhash(Algorithm::Sha512_256, USERNAME).unwrap();
        assert_eq!(userhash, USERHASH);
        let lookup = |user: &Username, _: Algorithm| {
            let found = match user {
                Username::Plain(name) => name == USERNAME,
                Username::Hashed(hash) => *hash == userhash,
            };
            found.then(|| StoredSecret::password(USERNAME, PASSWORD))
        };
        let request = RequestInfo::new("GET", "/doe.json");
        for value in [AUTHORIZATION_USERHASH, AUTHORIZATION_EXT] {
            let c = credentials(value).unwrap();
            let verified = server.verify(&c, &request, lookup, valid).unwrap();
            assert!(matches!(verified.username(), Username::Hashed(_)) == c.userhash());
        }
        // The values printed in the RFC (SHA-512 truncated) do not verify.
        let printed = AUTHORIZATION_EXT.replace(RESPONSE, PRINTED_RESPONSE);
        let c = credentials(&printed).unwrap();
        assert_eq!(
            server.verify(&c, &request, lookup, valid).unwrap_err(),
            VerifyError::BadResponse
        );
        let printed = AUTHORIZATION_USERHASH.replace(USERHASH, PRINTED_USERHASH);
        let c = credentials(&printed).unwrap();
        assert_eq!(
            server.verify(&c, &request, lookup, valid).unwrap_err(),
            VerifyError::UnknownUser
        );
        // A lookup that returns the wrong user for a hash.
        let c = credentials(AUTHORIZATION_USERHASH).unwrap();
        let wrong = |_: &Username, _: Algorithm| Some(StoredSecret::password("Doe", PASSWORD));
        assert_eq!(
            server.verify(&c, &request, wrong, valid).unwrap_err(),
            VerifyError::UnknownUser
        );
    }

    #[test]
    fn verify_refusals_and_statuses() {
        use rfc_3_9_1::*;
        let server = rfc_3_9_1_server();
        let c = credentials(AUTHORIZATION_SHA256).unwrap();
        let other = |target| RequestInfo::new("GET", target);
        let refuse = |server: &DigestServer, request: &RequestInfo<'_>| {
            let called = Cell::new(false);
            let e = server
                .verify(&c, request, mufasa, |_| {
                    called.set(true);
                    NonceCheck::Valid
                })
                .unwrap_err();
            (e, called.get())
        };
        // The uri must be the request target (§3.4.6).
        for target in ["/dir/index.htm", "http://www.example.org/dir/index.html"] {
            let (e, called) = refuse(&server, &other(target));
            assert_eq!(e, VerifyError::UriMismatch);
            assert_eq!(e.status(), StatusCode::BAD_REQUEST);
            assert!(!called);
        }
        // A different method changes H(A2).
        let (e, called) = refuse(&server, &RequestInfo::new("POST", "/dir/index.html"));
        assert_eq!(e, VerifyError::BadResponse);
        assert_eq!(e.status(), StatusCode::UNAUTHORIZED);
        assert!(!called);
        let only_md5 = rfc_3_9_1_server()
            .with_algorithms(&[Algorithm::Md5])
            .unwrap();
        assert_eq!(
            refuse(&only_md5, &GET_INDEX).0,
            VerifyError::AlgorithmNotOffered
        );
        let int = rfc_3_9_1_server().with_qops(&[Qop::AuthInt]).unwrap();
        assert_eq!(refuse(&int, &GET_INDEX).0, VerifyError::QopNotOffered);
        let opaque = rfc_3_9_1_server().with_opaque("other").unwrap();
        assert_eq!(refuse(&opaque, &GET_INDEX).0, VerifyError::OpaqueMismatch);
        let realm = DigestServer::new(provider(), "other").unwrap();
        assert_eq!(refuse(&realm, &GET_INDEX).0, VerifyError::RealmMismatch);
        // Wrong password, unknown user.
        let wrong = |_: &Username, _: Algorithm| Some(StoredSecret::password("Mufasa", "x"));
        let e = server.verify(&c, &GET_INDEX, wrong, valid).unwrap_err();
        assert_eq!(e, VerifyError::BadResponse);
        let e = server
            .verify(&c, &GET_INDEX, |_, _| None, valid)
            .unwrap_err();
        assert_eq!(e, VerifyError::UnknownUser);
        let other_name =
            |_: &Username, _: Algorithm| Some(StoredSecret::password("mufasa", "Circle of Life"));
        let e = server
            .verify(&c, &GET_INDEX, other_name, valid)
            .unwrap_err();
        assert_eq!(e, VerifyError::UnknownUser);
        // The nonce hook.
        let stale = server
            .verify(&c, &GET_INDEX, mufasa, |_| NonceCheck::Stale)
            .unwrap_err();
        assert_eq!(stale, VerifyError::StaleNonce);
        assert!(stale.is_stale());
        assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);
        let invalid = server
            .verify(&c, &GET_INDEX, mufasa, |_| NonceCheck::Invalid)
            .unwrap_err();
        assert_eq!(invalid, VerifyError::InvalidNonce);
        assert!(!invalid.is_stale());
        // A stored H(A1) of another hash, or a malformed one.
        let md5 = |_: &Username, _: Algorithm| {
            StoredSecret::ha1(Algorithm::Md5, "8ca523f5e9506fed4657c9700eebdbec").ok()
        };
        let e = server.verify(&c, &GET_INDEX, md5, valid).unwrap_err();
        assert_eq!(e.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(StoredSecret::ha1(Algorithm::Sha256, "abc").is_err());
    }

    #[test]
    fn verify_enforces_the_username_under_utf8() {
        use rfc_3_9_1::*;
        let server = rfc_3_9_1_server().with_charset_utf8(true);
        let c = credentials(&AUTHORIZATION_SHA256.replace("Mufasa", "Mu fasa ")).unwrap();
        let e = server.verify(&c, &GET_INDEX, mufasa, valid).unwrap_err();
        assert_eq!(e, VerifyError::InvalidUsername);
        assert_eq!(e.status(), StatusCode::BAD_REQUEST);
        let c = credentials(&AUTHORIZATION_SHA256.replace("Mufasa", "Mu:fasa")).unwrap();
        let plain = rfc_3_9_1_server();
        let e = plain.verify(&c, &GET_INDEX, mufasa, valid).unwrap_err();
        assert_eq!(e, VerifyError::InvalidUsername);
    }

    #[test]
    fn round_trip_with_authentication_info() {
        for algorithm in Algorithm::ALL.iter().copied() {
            let server = DigestServer::new(provider(), "realm")
                .unwrap()
                .with_algorithms(&[algorithm])
                .unwrap()
                .with_qops(&[Qop::Auth, Qop::AuthInt])
                .unwrap();
            let challenges = server.challenges(b"nonce-1", false).unwrap();
            let challenge = DigestChallenge::choose(&challenges, provider(), true).unwrap();
            let mut client =
                DigestClient::new(provider(), challenge, "J\u{e4}s\u{f8}n Doe", "pass word")
                    .unwrap();
            let lookup = |_: &Username, _: Algorithm| {
                Some(StoredSecret::password("J\u{e4}s\u{f8}n Doe", "pass word"))
            };
            for n in 1..=3 {
                // auth-int with a body on the second request.
                let body = (n == 2).then(|| {
                    EntityDigest::compute(provider(), algorithm, b"request body").unwrap()
                });
                let a = client.authorize("PUT", "/x?y", body.as_ref()).unwrap();
                let value = a.credentials.to_header_value();
                let c = DigestCredentials::parse(&Credentials::parse(value.as_bytes()).unwrap())
                    .unwrap();
                assert_eq!(c.nc(), n);
                let mut request = RequestInfo::new("PUT", "/x?y");
                let entity;
                if c.qop() == Qop::AuthInt {
                    let mut hasher = c.entity_hasher(provider()).unwrap();
                    hasher.update(b"request body");
                    entity = hasher.finish();
                    request = request.with_entity(&entity);
                }
                let verified = server.verify(&c, &request, lookup, valid).unwrap();
                let response_body = (c.qop() == Qop::AuthInt).then(|| {
                    EntityDigest::compute(provider(), algorithm, b"response body").unwrap()
                });
                let info = verified
                    .authentication_info(response_body.as_ref(), None)
                    .unwrap();
                let result = client
                    .verify_authentication_info(&a.check, info.as_bytes(), response_body.as_ref())
                    .unwrap();
                assert_eq!(result, MutualAuth::Verified, "{algorithm}");
            }
        }
    }

    #[test]
    fn auth_int_rspauth_vector_and_missing_entity() {
        use rfc_3_9_1::*;
        let server = rfc_3_9_1_server();
        let challenge = DigestChallenge::parse(&tests::challenge(CHALLENGE_SHA256)).unwrap();
        let mut client =
            DigestClient::new(provider(), challenge, "Mufasa", "Circle of Life").unwrap();
        let body = EntityDigest::compute(provider(), Algorithm::Sha256, b"hello").unwrap();
        let a = client
            .authorize_with_cnonce("GET", "/dir/index.html", Some(&body), CNONCE)
            .unwrap();
        let value = a.credentials.to_header_value();
        let c = DigestCredentials::parse(&Credentials::parse(value.as_bytes()).unwrap()).unwrap();
        assert_eq!(c.qop(), Qop::AuthInt);
        // Without the entity digest, the server cannot check.
        let e = server.verify(&c, &GET_INDEX, mufasa, valid).unwrap_err();
        assert_eq!(e, VerifyError::Internal(Error::EntityDigestRequired));
        // With another body, the response does not verify.
        let other = EntityDigest::compute(provider(), Algorithm::Sha256, b"hellO").unwrap();
        let e = server
            .verify(&c, &GET_INDEX.with_entity(&other), mufasa, valid)
            .unwrap_err();
        assert_eq!(e, VerifyError::BadResponse);
        let verified = server
            .verify(&c, &GET_INDEX.with_entity(&body), mufasa, valid)
            .unwrap();
        // rspauth over H("response body"), computed independently.
        let response =
            EntityDigest::compute(provider(), Algorithm::Sha256, b"response body").unwrap();
        let info = verified.authentication_info(Some(&response), None).unwrap();
        assert!(info.to_str().unwrap().contains(
            "rspauth=\"c3101c9832f16c1996da53c6818dadd298acec458d045625c205bf9b3f7f8818\""
        ));
        assert_eq!(
            verified.authentication_info(None, None).unwrap_err(),
            Error::EntityDigestRequired
        );
        assert_eq!(
            client
                .verify_authentication_info(&a.check, info.as_bytes(), None)
                .unwrap_err(),
            Error::EntityDigestRequired
        );
        assert_eq!(
            client
                .verify_authentication_info(&a.check, info.as_bytes(), Some(&response))
                .unwrap(),
            MutualAuth::Verified
        );
    }

    #[test]
    fn client_checks_authentication_info() {
        use rfc_3_9_1::*;
        let challenge = DigestChallenge::parse(&tests::challenge(CHALLENGE_SHA256)).unwrap();
        let mut client =
            DigestClient::new(provider(), challenge, "Mufasa", "Circle of Life").unwrap();
        let a = client
            .authorize_with_cnonce("GET", "/dir/index.html", None, CNONCE)
            .unwrap();
        let good = concat!(
            r#"qop=auth, "#,
            r#"rspauth="86d3b25618d41854ca5039a5d7e53ff6355d5134a9b1fb088a78ac3c462195a0", "#,
            r#"cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", nc=00000001"#
        );
        let mut check =
            |value: &str| client.verify_authentication_info(&a.check, value.as_bytes(), None);
        assert_eq!(check(good), Ok(MutualAuth::Verified));
        assert_eq!(
            check(&good.replace("rspauth=\"86d3", "rspauth=\"86D3")),
            Ok(MutualAuth::Verified)
        );
        assert_eq!(
            check(&good.replace("rspauth=\"86d3", "rspauth=\"86d4")),
            Err(Error::RspauthMismatch)
        );
        assert_eq!(
            check(&good.replace("rspauth=\"86d3", "rspauth=\"86")),
            Err(Error::RspauthMismatch)
        );
        for (from, to) in [
            ("nc=00000001", "nc=00000002"),
            ("qop=auth", "qop=auth-int"),
            ("cnonce=\"f2", "cnonce=\"f3"),
            ("nc=00000001", "x=1"),
        ] {
            assert_eq!(
                check(&good.replace(from, to)),
                Err(Error::AuthenticationInfoMismatch),
                "{to}"
            );
        }
        assert_eq!(check(""), Ok(MutualAuth::NotProvided));
        assert_eq!(check("qop=auth"), Err(Error::MissingParameter("rspauth")));
        assert!(matches!(check("a"), Err(Error::InvalidParameter(_))));
        // nextnonce is taken only when the check passes.
        let bad = good.replace("rspauth=\"86d3", "rspauth=\"86d4") + r#", nextnonce="n2""#;
        assert!(check(&bad).is_err());
        assert_eq!(client.challenge().nonce(), NONCE.as_bytes());
        let next = String::from(good) + r#", nextnonce="n2""#;
        assert_eq!(
            client.verify_authentication_info(&a.check, next.as_bytes(), None),
            Ok(MutualAuth::Verified)
        );
        assert_eq!(client.challenge().nonce(), b"n2");
        assert_eq!(client.nonce_count(), 0);
        let b = client.authorize("GET", "/", None).unwrap();
        assert_eq!((b.check.nonce.as_slice(), b.check.nc), (&b"n2"[..], 1));
        // An old request's nextnonce does not replace the new nonce.
        assert_eq!(
            client.verify_authentication_info(&a.check, br#"nextnonce="n3""#, None),
            Ok(MutualAuth::NotProvided)
        );
        assert_eq!(client.challenge().nonce(), b"n2");
        assert_eq!(
            client.verify_authentication_info(&b.check, br#"nextnonce="n3""#, None),
            Ok(MutualAuth::NotProvided)
        );
        assert_eq!(client.challenge().nonce(), b"n3");
    }

    #[test]
    fn response_check_verifies_without_a_session() {
        use rfc_3_9_1::*;
        let challenge = DigestChallenge::parse(&tests::challenge(CHALLENGE_SHA256)).unwrap();
        let mut client =
            DigestClient::new(provider(), challenge, "Mufasa", "Circle of Life").unwrap();
        let a = client
            .authorize_with_cnonce("GET", "/dir/index.html", None, CNONCE)
            .unwrap();
        let good = concat!(
            r#"qop=auth, "#,
            r#"rspauth="86d3b25618d41854ca5039a5d7e53ff6355d5134a9b1fb088a78ac3c462195a0", "#,
            r#"cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", nc=00000001, "#,
            r#"nextnonce="n2""#
        );
        let check = |value: &str| a.check.verify(provider(), value.as_bytes(), None);
        assert_eq!(check(good), Ok(MutualAuth::Verified));
        assert_eq!(
            check(&good.replace("rspauth=\"86d3", "rspauth=\"86d4")),
            Err(Error::RspauthMismatch)
        );
        assert_eq!(check(""), Ok(MutualAuth::NotProvided));
        assert_eq!(check("qop=auth"), Err(Error::MissingParameter("rspauth")));
        // The nextnonce is not taken.
        assert_eq!(client.challenge().nonce(), NONCE.as_bytes());
    }

    #[test]
    fn nonce_key_issues_and_checks() {
        let key = NonceKey::new(provider(), &[7; 32]).unwrap();
        let nonce = key.issue(1000, b"realm").unwrap();
        assert_eq!(nonce.len(), 76);
        let n = nonce.as_bytes();
        assert_eq!(key.check(n, 1000, 60, b"realm"), NonceCheck::Valid);
        assert_eq!(key.check(n, 1060, 60, b"realm"), NonceCheck::Valid);
        assert_eq!(key.check(n, 1061, 60, b"realm"), NonceCheck::Stale);
        // From the future: valid within the clock skew, invalid beyond.
        assert_eq!(DEFAULT_NONCE_CLOCK_SKEW, 5);
        assert_eq!(key.check(n, 995, 60, b"realm"), NonceCheck::Valid);
        assert_eq!(key.check(n, 994, 60, b"realm"), NonceCheck::Invalid);
        assert_eq!(key.check(n, 0, 60, b"realm"), NonceCheck::Invalid);
        let strict = NonceKey::new(provider(), &[7; 32])
            .unwrap()
            .with_clock_skew(0);
        assert_eq!(strict.check(n, 1000, 60, b"realm"), NonceCheck::Valid);
        assert_eq!(strict.check(n, 999, 60, b"realm"), NonceCheck::Invalid);
        assert_eq!(key.clock_skew(), DEFAULT_NONCE_CLOCK_SKEW);
        assert_eq!(strict.clock_skew(), 0);
        let lenient = NonceKey::new(provider(), &[7; 32])
            .unwrap()
            .with_clock_skew(30);
        assert_eq!(lenient.check(n, 970, 60, b"realm"), NonceCheck::Valid);
        assert_eq!(lenient.check(n, 969, 60, b"realm"), NonceCheck::Invalid);
        assert_eq!(key.check(n, 1000, 60, b"other"), NonceCheck::Invalid);
        assert_eq!(key.check(n, 1000, 60, b"realm\0"), NonceCheck::Invalid);
        let other_key = NonceKey::new(provider(), &[8; 32]).unwrap();
        assert_eq!(other_key.check(n, 1000, 60, b"realm"), NonceCheck::Invalid);
        // Tampering with the timestamp, the salt or the tag.
        let mut raw = whitetext_core::encoding::BASE64.decode(n).unwrap();
        for i in [0, 7, 8, 23, 24, 55] {
            raw[i] ^= 1;
            let tampered = whitetext_core::encoding::BASE64.encode(&raw);
            assert_eq!(
                key.check(tampered.as_bytes(), 1000, 60, b"realm"),
                NonceCheck::Invalid
            );
            assert_eq!(
                key.check_issued(tampered.as_bytes(), 1000, 60, b"realm"),
                (NonceCheck::Invalid, None)
            );
            raw[i] ^= 1;
        }
        for bad in [&b""[..], b"abc", &n[..75], b"!!!!"] {
            assert_eq!(key.check(bad, 1000, 60, b"realm"), NonceCheck::Invalid);
            assert_eq!(
                key.check_issued(bad, 1000, 60, b"realm"),
                (NonceCheck::Invalid, None)
            );
        }
        // The issue time, for every nonce of the key and context, and
        // the same verdict as `check`.
        let issued = |now, context: &[u8]| key.check_issued(n, now, 60, context);
        assert_eq!(issued(1000, b"realm"), (NonceCheck::Valid, Some(1000)));
        assert_eq!(issued(995, b"realm"), (NonceCheck::Valid, Some(1000)));
        assert_eq!(issued(1060, b"realm"), (NonceCheck::Valid, Some(1000)));
        assert_eq!(issued(1061, b"realm"), (NonceCheck::Stale, Some(1000)));
        assert_eq!(issued(u64::MAX, b"realm"), (NonceCheck::Stale, Some(1000)));
        // Further in the future than the skew: refused, but authentic.
        assert_eq!(issued(994, b"realm"), (NonceCheck::Invalid, Some(1000)));
        assert_eq!(issued(0, b"realm"), (NonceCheck::Invalid, Some(1000)));
        assert_eq!(
            strict.check_issued(n, 999, 60, b"realm"),
            (NonceCheck::Invalid, Some(1000))
        );
        assert_eq!(issued(1000, b"other"), (NonceCheck::Invalid, None));
        assert_eq!(issued(994, b"other"), (NonceCheck::Invalid, None));
        for now in [0, 994, 995, 1000, 1060, 1061, u64::MAX] {
            for context in [&b"realm"[..], b"other"] {
                assert_eq!(issued(now, context).0, key.check(n, now, 60, context));
            }
        }
        assert_eq!(
            other_key.check_issued(n, 1000, 60, b"realm"),
            (NonceCheck::Invalid, None)
        );
        let late = key.issue(u64::MAX, b"realm").unwrap();
        assert_eq!(
            key.check_issued(late.as_bytes(), u64::MAX, 0, b"realm"),
            (NonceCheck::Valid, Some(u64::MAX))
        );
        // Salts make nonces unique; a fixed salt is deterministic.
        assert_ne!(key.issue(1000, b"realm").unwrap(), nonce);
        let salt = [1; 16];
        assert_eq!(
            key.issue_with_salt(5, &salt, b""),
            key.issue_with_salt(5, &salt, b"")
        );
        assert_eq!(
            NonceKey::new(provider(), &[0; 15]).unwrap_err(),
            Error::WeakKey
        );
        assert!(!format!("{key:?}").contains('7'));
        // Random nonces.
        let a = random_nonce(provider()).unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(a, random_nonce(provider()).unwrap());
    }

    #[test]
    fn nonce_key_with_the_server() {
        let key = NonceKey::new(provider(), b"0123456789abcdef0123456789abcdef").unwrap();
        let server = DigestServer::new(provider(), "r").unwrap();
        let nonce = key.issue(100, b"r").unwrap();
        let challenges = server.challenges(nonce.as_bytes(), false).unwrap();
        let challenge = DigestChallenge::choose(&challenges, provider(), false).unwrap();
        let mut client = DigestClient::new(provider(), challenge, "u", "p").unwrap();
        let a = client.authorize("GET", "/", None).unwrap();
        let value = a.credentials.to_header_value();
        let c = DigestCredentials::parse(&Credentials::parse(value.as_bytes()).unwrap()).unwrap();
        let lookup = |_: &Username, _: Algorithm| Some(StoredSecret::password("u", "p"));
        let seen = Cell::new(0u32);
        let at = |now| {
            server.verify(&c, &RequestInfo::new("GET", "/"), lookup, |n| {
                // A replay cache: each nc once.
                if n.nc <= seen.get() {
                    return NonceCheck::Invalid;
                }
                match key.check(n.nonce, now, 300, b"r") {
                    NonceCheck::Valid => {
                        seen.set(n.nc);
                        NonceCheck::Valid
                    }
                    other => other,
                }
            })
        };
        assert_eq!(at(1000).unwrap_err(), VerifyError::StaleNonce);
        assert!(at(200).is_ok());
        assert_eq!(at(200).unwrap_err(), VerifyError::InvalidNonce);
    }

    #[test]
    fn server_configuration_rules() {
        let server = || DigestServer::new(provider(), "r").unwrap();
        assert!(DigestServer::new(provider(), "r\n").is_err());
        assert!(server().with_algorithms(&[]).is_err());
        assert!(
            server()
                .with_algorithms(&[Algorithm::Md5, Algorithm::Md5])
                .is_err()
        );
        assert!(server().with_qops(&[]).is_err());
        assert!(server().with_opaque("a\"b").is_ok());
        assert!(server().with_opaque("a\nb").is_err());
        assert!(server().with_domain(&["a b"]).is_err());
        let s = server()
            .with_domain(&["/a", "/b"])
            .unwrap()
            .with_opaque("o")
            .unwrap();
        let c = s.challenges(b"n", false).unwrap();
        assert_eq!(
            c[0].to_header_value(),
            concat!(
                r#"Digest realm="r", domain="/a /b", qop="auth", algorithm=SHA-256, "#,
                r#"nonce="n", opaque="o", charset=UTF-8"#
            )
        );
        assert!(s.challenges(b"", false).is_err());
        assert!(s.challenges(b"a\nb", false).is_err());
        // The stored H(A1) and user hash under charset=UTF-8 are those of
        // the enforced strings.
        assert_eq!(
            *s.ha1(Algorithm::Sha256, "\u{ff35}", "x\u{a0}y").unwrap(),
            *s.ha1(Algorithm::Sha256, "U", "x y").unwrap()
        );
        assert_eq!(
            s.userhash(Algorithm::Md5, "\u{ff35}").unwrap(),
            s.userhash(Algorithm::Md5, "U").unwrap()
        );
        assert_eq!(
            s.userhash(Algorithm::Md5, "a:b").unwrap_err(),
            Error::ColonInUsername
        );
        let debug = format!("{s:?}");
        assert!(debug.contains("realm"), "{debug}");
    }

    /// A provider whose hashes count the computations they start.
    mod counting {
        use alloc::boxed::Box;
        use core::sync::atomic::{AtomicUsize, Ordering};

        use crate::crypto::{
            CryptoError, CryptoProvider, HashAlgorithm, HashContext, HashFunction, SecureRandom,
        };

        static STARTED: AtomicUsize = AtomicUsize::new(0);

        #[derive(Debug)]
        struct Counting(HashAlgorithm);

        impl HashFunction for Counting {
            fn algorithm(&self) -> HashAlgorithm {
                self.0
            }

            fn start(&self) -> Box<dyn HashContext> {
                STARTED.fetch_add(1, Ordering::Relaxed);
                let inner = crate::crypto::rustcrypto::provider().hash(self.0);
                inner.unwrap().start()
            }
        }

        #[derive(Debug)]
        struct NoRandom;

        impl SecureRandom for NoRandom {
            fn fill(&self, _: &mut [u8]) -> Result<(), CryptoError> {
                Err(CryptoError::Random)
            }
        }

        pub(super) static PROVIDER: CryptoProvider = CryptoProvider {
            hashes: &[
                &Counting(HashAlgorithm::Sha256),
                &Counting(HashAlgorithm::Sha512_256),
            ],
            aeads: &[],
            signatures: &[],
            kam_groups: &[],
            random: &NoRandom,
        };

        /// The hash computations `f` starts.
        pub(super) fn count<T>(f: impl FnOnce() -> T) -> (T, usize) {
            let before = STARTED.load(Ordering::Relaxed);
            let out = f();
            (out, STARTED.load(Ordering::Relaxed) - before)
        }
    }

    #[test]
    fn unknown_users_cost_what_known_ones_do() {
        // Plain names (RFC 7616 §3.9.1, SHA-256).
        {
            use rfc_3_9_1::*;
            let server = DigestServer::new(&counting::PROVIDER, REALM)
                .unwrap()
                .with_opaque(OPAQUE)
                .unwrap()
                .with_charset_utf8(false);
            let ha1 = server
                .ha1(Algorithm::Sha256, "Mufasa", "Circle of Life")
                .unwrap();
            let c = credentials(AUTHORIZATION_SHA256).unwrap();
            let run = |stored: Option<StoredSecret>| {
                counting::count(|| server.verify(&c, &GET_INDEX, |_, _| stored, valid))
            };
            let (ok, known) = run(Some(StoredSecret::password("Mufasa", "Circle of Life")));
            assert!(ok.is_ok());
            let cases = [
                (None, VerifyError::UnknownUser),
                (
                    Some(StoredSecret::password("Simba", "Circle of Life")),
                    VerifyError::UnknownUser,
                ),
                (
                    Some(StoredSecret::password("Mufasa", "x")),
                    VerifyError::BadResponse,
                ),
            ];
            for (stored, error) in cases {
                let (e, n) = run(stored);
                assert_eq!(e.unwrap_err(), error);
                assert_eq!(n, known);
            }
            let stored = StoredSecret::ha1(Algorithm::Sha256, &ha1).unwrap();
            let (ok, n) = run(Some(stored));
            assert!(ok.is_ok());
            assert_eq!(n, known);
        }
        // Hashed names (RFC 7616 §3.9.2, SHA-512-256).
        {
            use rfc_3_9_2::*;
            let server = DigestServer::new(&counting::PROVIDER, REALM)
                .unwrap()
                .with_algorithms(&[Algorithm::Sha512_256])
                .unwrap()
                .with_opaque("HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS")
                .unwrap()
                .with_userhash(true);
            let c = credentials(AUTHORIZATION_USERHASH).unwrap();
            let request = RequestInfo::new("GET", "/doe.json");
            let run = |stored: Option<StoredSecret>| {
                counting::count(|| server.verify(&c, &request, |_, _| stored, valid))
            };
            let (ok, known) = run(Some(StoredSecret::password(USERNAME, PASSWORD)));
            assert!(ok.is_ok());
            for stored in [None, Some(StoredSecret::password("Doe", PASSWORD))] {
                let (e, n) = run(stored);
                assert_eq!(e.unwrap_err(), VerifyError::UnknownUser);
                assert_eq!(n, known);
            }
        }
    }

    #[test]
    fn secrets_stay_out_of_debug() {
        use rfc_3_9_1::*;
        let c = credentials(AUTHORIZATION_SHA256).unwrap();
        let verified = rfc_3_9_1_server()
            .verify(&c, &GET_INDEX, mufasa, valid)
            .unwrap();
        let secret = StoredSecret::password("Mufasa", "Circle of Life");
        let shown = format!("{c:?} {verified:?} {secret:?} {:?}", c.username());
        for s in ["Mufasa", "Circle", "753927fa"] {
            assert!(!shown.contains(s), "{shown}");
        }
    }
}
