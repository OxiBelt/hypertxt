//! Complete SCRAM exchanges with the RustCrypto provider: the examples of
//! RFC 5802 §5, RFC 7677 §3 and RFC 7804 §5, and the failures of each
//! step.

#![cfg(feature = "rustcrypto")]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::auth::{Challenge, Credentials};
use whitetext_core::encoding::BASE64;

use super::*;
use crate::crypto::rustcrypto::provider;

/// A complete exchange with fixed nonces; returns the client-first,
/// server-first, client-final and server-final messages.
fn exchange(
    mechanism: Mechanism,
    client_nonce: &str,
    server_nonce: &str,
    salt: &str,
) -> [String; 4] {
    let stored = StoredCredentials::derive(
        provider(),
        mechanism,
        "pencil",
        &BASE64.decode(salt.as_bytes()).unwrap(),
        4096,
    )
    .unwrap();
    let client = Client::with_nonce(provider(), mechanism, "user", "pencil", client_nonce).unwrap();
    let client_first = client.client_first();
    let first = ClientFirst::parse(mechanism, client_first.as_bytes(), &Limits::default()).unwrap();
    let server = ServerFirst::with_nonce(
        provider(),
        &first,
        &stored,
        server_nonce,
        "AAAABBBBCCCCDDDD",
    )
    .unwrap();
    let server_first = String::from(server.server_first());
    let client = client.handle_server_first(server_first.as_bytes()).unwrap();
    let client_final = String::from(client.client_final());
    let done = server.verify_client_final(client_final.as_bytes()).unwrap();
    let server_final = String::from(done.server_final());
    client.verify_server_final(server_final.as_bytes()).unwrap();
    [client_first, server_first, client_final, server_final]
}

/// RFC 5802 §5: SCRAM-SHA-1, user "user", password "pencil".
#[test]
fn rfc5802_example() {
    let messages = exchange(
        Mechanism::ScramSha1,
        "fyko+d2lbbFgONRv9qkxdawL",
        "3rfcNHYJY1ZVvWVs7j",
        "QSXCR+Q6sek8bf92",
    );
    assert_eq!(
        messages,
        [
            "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL",
            "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096",
            "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts=",
            "v=rmF9pqV8S7suAoZWja4dJRkFsKQ=",
        ]
    );
}

/// RFC 7677 §3: SCRAM-SHA-256, user "user", password "pencil".
#[test]
fn rfc7677_example() {
    let messages = exchange(
        Mechanism::ScramSha256,
        "rOprNGfwEbeRWgbNEkqO",
        "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
        "W22ZaJ0SNY7soEsUEjb6gQ==",
    );
    assert_eq!(
        messages,
        [
            "n,,n=user,r=rOprNGfwEbeRWgbNEkqO",
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,\
             i=4096",
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
             p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
            "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
        ]
    );
}

/// RFC 7804 §5, over HTTP fields.
///
/// The example is not consistent: the base64 `data` values encode the
/// messages with a trailing line feed (erratum 6633), the values that end
/// in `=` are not quoted (erratum 6558), and the proof and signature are
/// those of RFC 7677, whose server nonce ends in `$k0`, which RFC 7804
/// leaves out. This test runs the RFC 7804 exchange with the corrected
/// encodings; the proof and the signature for its nonce were computed
/// independently (Python `hashlib.pbkdf2_hmac` and `hmac`).
#[test]
fn rfc7804_example() {
    let mechanism = Mechanism::ScramSha256;
    let limits = Limits::default();
    let salt = BASE64.decode(b"W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
    let stored = StoredCredentials::derive(provider(), mechanism, "pencil", &salt, 4096).unwrap();

    // C: Authorization, with the realm of the challenge.
    let client = Client::with_nonce(
        provider(),
        mechanism,
        "user",
        "pencil",
        "rOprNGfwEbeRWgbNEkqO",
    )
    .unwrap();
    let authorization = client
        .credentials(Some(b"testrealm@example.com"))
        .unwrap()
        .to_header_value();
    assert_eq!(
        authorization,
        r#"SCRAM-SHA-256 realm="testrealm@example.com", data="biwsbj11c2VyLHI9ck9wck5HZndFYmVSV2diTkVrcU8=""#
    );

    // S: 401 with the server-first-message.
    let received = ScramCredentials::parse(
        &Credentials::parse(authorization.as_bytes()).unwrap(),
        &limits,
    )
    .unwrap();
    assert_eq!(received.sid, None);
    assert_eq!(
        received.realm.as_deref(),
        Some(&b"testrealm@example.com"[..])
    );
    let first = ClientFirst::parse(mechanism, &received.data, &limits).unwrap();
    let server = ServerFirst::with_nonce(
        provider(),
        &first,
        &stored,
        "%hvYDpWUa2RaTCAfuxFIlj)hNlF",
        "AAAABBBBCCCCDDDD",
    )
    .unwrap();
    let www_authenticate = server.challenge().unwrap().to_header_value();
    assert_eq!(
        www_authenticate,
        concat!(
            "SCRAM-SHA-256 sid=AAAABBBBCCCCDDDD, ",
            r#"data="cj1yT3ByTkdmd0ViZVJXZ2JORWtxTyVodllEcFdVYTJSYVRDQWZ1eEZJ"#,
            r#"bGopaE5sRixzPVcyMlphSjBTTlk3c29Fc1VFamI2Z1E9PSxpPTQwOTY=""#,
        )
    );

    // C: Authorization with the sid and the client-final-message.
    let challenge = &Challenge::parse_list(www_authenticate.as_bytes()).unwrap()[0];
    let challenge = ScramChallenge::parse(challenge, &limits).unwrap();
    let client = client
        .handle_server_first(&challenge.data.unwrap())
        .unwrap();
    assert_eq!(
        client.client_final(),
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF,\
         p=2Co9/7Q6ALsppyR+n1iwWmzVJJJ1zzcgLokVX3Qm5cs="
    );
    let authorization = client
        .credentials(challenge.sid.as_deref())
        .unwrap()
        .to_header_value();
    assert!(
        authorization
            .as_bytes()
            .starts_with(b"SCRAM-SHA-256 sid=AAAABBBBCCCCDDDD, data=")
    );

    // S: 200 with Authentication-Info.
    let received = ScramCredentials::parse(
        &Credentials::parse(authorization.as_bytes()).unwrap(),
        &limits,
    )
    .unwrap();
    assert_eq!(received.sid.as_deref(), Some(server.sid()));
    let done = server.verify_credentials(&received).unwrap();
    assert_eq!(
        done.server_final(),
        "v=8hijqPrqPCmSN/gl2kogo4dBQD8q6AB/l4k9skRkz1s="
    );
    let info = done.authentication_info().unwrap();
    let info = ScramInfo::parse(info.as_bytes(), &limits).unwrap();
    assert_eq!(info.sid.as_deref(), Some("AAAABBBBCCCCDDDD"));
    client.verify_server_final(&info.data).unwrap();
}

/// The `data` values of RFC 7804 §5 as printed: the trailing line feed
/// makes them invalid messages, and a bare value ending in `=` is not a
/// parameter value.
#[test]
fn rfc7804_example_as_printed() {
    let limits = Limits::default();
    let authorization = concat!(
        r#"SCRAM-SHA-256 realm="testrealm@example.com", "#,
        "data=biwsbj11c2VyLHI9ck9wck5HZndFYmVSV2diTkVrcU8K",
    );
    let received = ScramCredentials::parse(
        &Credentials::parse(authorization.as_bytes()).unwrap(),
        &limits,
    )
    .unwrap();
    assert_eq!(received.data, b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO\n");
    assert_eq!(
        ClientFirst::parse(Mechanism::ScramSha256, &received.data, &limits).unwrap_err(),
        Error::Malformed
    );
    assert!(Credentials::parse(b"SCRAM-SHA-256 sid=AAAABBBBCCCCDDDD, data=dj02cnJp=").is_err());

    // The printed proof is that of RFC 7677's nonce: it does not verify
    // for the nonce RFC 7804 prints.
    let salt = BASE64.decode(b"W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
    let stored =
        StoredCredentials::derive(provider(), Mechanism::ScramSha256, "pencil", &salt, 4096)
            .unwrap();
    let first = ClientFirst::parse(
        Mechanism::ScramSha256,
        b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO",
        &limits,
    )
    .unwrap();
    let server = ServerFirst::with_nonce(
        provider(),
        &first,
        &stored,
        "%hvYDpWUa2RaTCAfuxFIlj)hNlF",
        "AAAABBBBCCCCDDDD",
    )
    .unwrap();
    let printed = b"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF,\
                    p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    assert_eq!(
        server.verify_client_final(printed).unwrap_err(),
        Error::InvalidProof
    );
}

/// The RFC 7677 server, ready for the client-final-message.
fn rfc7677_server() -> (ServerFirst, String) {
    let salt = BASE64.decode(b"W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
    let stored =
        StoredCredentials::derive(provider(), Mechanism::ScramSha256, "pencil", &salt, 4096)
            .unwrap();
    let first = ClientFirst::parse(
        Mechanism::ScramSha256,
        b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO",
        &Limits::default(),
    )
    .unwrap();
    let server = ServerFirst::with_nonce(
        provider(),
        &first,
        &stored,
        "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
        "sid",
    )
    .unwrap();
    let final_message = String::from(
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
         p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
    );
    (server, final_message)
}

#[test]
fn verify_credentials_checks_the_session() {
    let (server, good) = rfc7677_server();
    let credentials = |mechanism, sid: Option<&str>| ScramCredentials {
        sid: sid.map(String::from),
        ..ScramCredentials::new(mechanism, good.clone().into_bytes())
    };
    for wrong in [
        credentials(Mechanism::ScramSha1, Some("sid")),
        credentials(Mechanism::ScramSha256, Some("other")),
        credentials(Mechanism::ScramSha256, None),
    ] {
        let (server, _) = rfc7677_server();
        let e = server.verify_credentials(&wrong).unwrap_err();
        assert_eq!(e, Error::SessionMismatch);
        assert_eq!(e.server_error_value(), "other-error");
    }
    let done = server
        .verify_credentials(&credentials(Mechanism::ScramSha256, Some("sid")))
        .unwrap();
    assert_eq!(done.sid(), "sid");
}

#[test]
fn check_session_keeps_the_session_on_a_mismatch() {
    let (server, good) = rfc7677_server();
    let credentials = |mechanism, sid: Option<&str>| ScramCredentials {
        sid: sid.map(String::from),
        ..ScramCredentials::new(mechanism, good.clone().into_bytes())
    };
    // Credentials of another session are refused without spending this
    // one, which the client of the session can still complete.
    for wrong in [
        credentials(Mechanism::ScramSha1, Some("sid")),
        credentials(Mechanism::ScramSha256, Some("other")),
        credentials(Mechanism::ScramSha256, None),
    ] {
        assert_eq!(
            server.check_session(&wrong).unwrap_err(),
            Error::SessionMismatch
        );
    }
    let right = credentials(Mechanism::ScramSha256, Some("sid"));
    server.check_session(&right).unwrap();
    let done = server.verify_credentials(&right).unwrap();
    assert_eq!(done.sid(), "sid");
}

#[test]
fn server_refuses_bad_proofs() {
    let (server, good) = rfc7677_server();
    assert!(server.verify_client_final(good.as_bytes()).is_ok());

    // One bit flipped in the proof.
    let mut proof = BASE64
        .decode(b"dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=")
        .unwrap();
    proof[0] ^= 1;
    let flipped = format!(
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p={}",
        BASE64.encode(&proof)
    );
    let (server, _) = rfc7677_server();
    assert_eq!(
        server.verify_client_final(flipped.as_bytes()).unwrap_err(),
        Error::InvalidProof
    );

    // A truncated proof.
    let (server, _) = rfc7677_server();
    let short = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZQ==";
    assert_eq!(
        server.verify_client_final(short.as_bytes()).unwrap_err(),
        Error::InvalidProof
    );

    // An extension added after the proof was computed.
    let (server, _) = rfc7677_server();
    let extended = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,x=1,\
                    p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    assert_eq!(
        server.verify_client_final(extended.as_bytes()).unwrap_err(),
        Error::InvalidProof
    );

    // The wrong password.
    let salt = BASE64.decode(b"W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
    let mechanism = Mechanism::ScramSha256;
    let stored = StoredCredentials::derive(provider(), mechanism, "pencil", &salt, 4096).unwrap();
    let client = Client::new(provider(), mechanism, "user", "pen").unwrap();
    let first = ClientFirst::parse(
        mechanism,
        client.client_first().as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    let server = ServerFirst::new(provider(), &first, &stored).unwrap();
    let client = client
        .handle_server_first(server.server_first().as_bytes())
        .unwrap();
    assert_eq!(
        server
            .verify_client_final(client.client_final().as_bytes())
            .unwrap_err(),
        Error::InvalidProof
    );
}

#[test]
fn server_refuses_nonce_and_binding_mismatches() {
    let (server, _) = rfc7677_server();
    let other_nonce = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k1,\
                       p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    assert_eq!(
        server
            .verify_client_final(other_nonce.as_bytes())
            .unwrap_err(),
        Error::NonceMismatch
    );
    let (server, _) = rfc7677_server();
    let client_nonce_only =
        "c=biws,r=rOprNGfwEbeRWgbNEkqO,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    assert_eq!(
        server
            .verify_client_final(client_nonce_only.as_bytes())
            .unwrap_err(),
        Error::NonceMismatch
    );
    // `y,,` instead of the `n,,` of the first message.
    let (server, _) = rfc7677_server();
    let binding = "c=eSws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                   p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    assert_eq!(
        server.verify_client_final(binding.as_bytes()).unwrap_err(),
        Error::ChannelBindingMismatch
    );
    let (server, _) = rfc7677_server();
    assert_eq!(
        server.verify_client_final(b"c=biws").unwrap_err(),
        Error::Malformed
    );
}

#[test]
fn channel_binding_flags() {
    let limits = Limits::default();
    let mechanism = Mechanism::ScramSha256;
    assert_eq!(
        ClientFirst::parse(mechanism, b"p=tls-server-end-point,,n=user,r=abc", &limits)
            .unwrap_err(),
        Error::ChannelBindingNotSupported
    );

    // `y` (RFC 5802 §6) is invalid in HTTP SCRAM: RFC 7804 §5 says the
    // header always starts with `n`.
    for message in [&b"y,,n=user,r=abc"[..], b"y,a=admin,n=user,r=abc"] {
        assert_eq!(
            ClientFirst::parse(mechanism, message, &limits).unwrap_err(),
            Error::Malformed
        );
    }
    assert!(ClientFirst::parse(mechanism, b"n,,n=user,r=abc", &limits).is_ok());
}

#[test]
fn client_refuses_bad_server_first() {
    let mechanism = Mechanism::ScramSha256;
    let client = || Client::with_nonce(provider(), mechanism, "user", "pencil", "abc").unwrap();
    for (message, error) in [
        (&b"r=xyz,s=QQ==,i=4096"[..], Error::NonceMismatch),
        (b"r=abc,s=QQ==,i=4096", Error::NonceMismatch),
        (b"r=ab,s=QQ==,i=4096", Error::NonceMismatch),
        (b"r=abcdef,s=QQ==,i=4095", Error::IterationCount),
        (b"r=abcdef,s=QQ==,i=1000001", Error::IterationCount),
        (b"r=abcdef,s=QQ==,i=4096,m=x", Error::ExtensionsNotSupported),
        (b"r=abcdef,s=QQ==", Error::Malformed),
        (b"r=abcdef,i=4096,s=QQ==", Error::Malformed),
        (b"r=abcdef,s=QQ==,i=4096\0", Error::Malformed),
    ] {
        assert_eq!(
            client().handle_server_first(message).unwrap_err(),
            error,
            "{}",
            message.escape_ascii()
        );
    }
    let limits = Limits {
        max_message_len: 10,
        ..Limits::DEFAULT
    };
    assert_eq!(
        client()
            .with_limits(limits)
            .handle_server_first(b"r=abcdef,s=QQ==,i=4096")
            .unwrap_err(),
        Error::TooLong
    );
}

#[test]
fn client_refuses_bad_server_final() {
    let (server, _) = rfc7677_server();
    let client = Client::with_nonce(
        provider(),
        Mechanism::ScramSha256,
        "user",
        "pencil",
        "rOprNGfwEbeRWgbNEkqO",
    )
    .unwrap()
    .handle_server_first(server.server_first().as_bytes())
    .unwrap();
    assert!(
        client
            .verify_server_final(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
            .is_ok()
    );
    assert_eq!(
        client
            .verify_server_final(b"v=7rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
            .unwrap_err(),
        Error::InvalidServerSignature
    );
    assert_eq!(
        client
            .verify_server_final(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95A==")
            .unwrap_err(),
        Error::InvalidServerSignature
    );
    assert_eq!(
        client.verify_server_final(b"e=invalid-proof").unwrap_err(),
        Error::ServerError(String::from("invalid-proof"))
    );
    assert_eq!(
        client.verify_server_final(b"v=!").unwrap_err(),
        Error::Malformed
    );
}

#[test]
fn usernames_on_the_wire() {
    let limits = Limits::default();
    let mechanism = Mechanism::ScramSha256;
    let client = Client::with_nonce(provider(), mechanism, "\u{ff35}s,e=r", "p", "n").unwrap();
    assert_eq!(client.client_first(), "n,,n=Us=2Ce=3Dr,r=n");
    let first = ClientFirst::parse(mechanism, client.client_first().as_bytes(), &limits).unwrap();
    assert_eq!(first.username(), "Us,e=r");
    assert_eq!(first.authzid(), None);
    // A server enforces the profile on what it receives.
    let first =
        ClientFirst::parse(mechanism, "n,a=admin,n=\u{ff35}ser,r=n".as_bytes(), &limits).unwrap();
    assert_eq!(first.username(), "User");
    assert_eq!(first.authzid(), Some("admin"));
    assert_eq!(
        ClientFirst::parse(mechanism, "n,,n=\u{2163},r=n".as_bytes(), &limits).unwrap_err(),
        Error::InvalidUsername
    );
    assert_eq!(
        Client::new(provider(), mechanism, "", "p").unwrap_err(),
        Error::InvalidUsername
    );
    assert_eq!(
        Client::new(provider(), mechanism, "user", "").unwrap_err(),
        Error::InvalidPassword
    );
    assert_eq!(
        Client::with_nonce(provider(), mechanism, "user", "p", "a,b").unwrap_err(),
        Error::Malformed
    );
}

/// A non-ASCII password is normalized before hashing (RFC 7804 §3): the
/// composed and decomposed forms of a letter give the same keys.
#[test]
fn passwords_are_normalized() {
    let mechanism = Mechanism::ScramSha256;
    let composed = StoredCredentials::derive(provider(), mechanism, "caf\u{e9}", b"s", 1).unwrap();
    let decomposed =
        StoredCredentials::derive(provider(), mechanism, "cafe\u{301}", b"s", 1).unwrap();
    assert_eq!(composed.stored_key(), decomposed.stored_key());
    assert_eq!(composed.server_key(), decomposed.server_key());
}

#[test]
fn random_exchanges() {
    for mechanism in Mechanism::ALL.iter().copied() {
        let stored = StoredCredentials::generate(provider(), mechanism, "pencil", 4096).unwrap();
        assert_eq!(stored.salt().len(), SALT_LEN);
        let client = Client::new(provider(), mechanism, "user", "pencil").unwrap();
        let first = ClientFirst::parse(
            mechanism,
            client.client_first().as_bytes(),
            &Limits::default(),
        )
        .unwrap();
        let server = ServerFirst::new(provider(), &first, &stored).unwrap();
        let other = ServerFirst::new(provider(), &first, &stored).unwrap();
        assert_ne!(server.sid(), other.sid());
        assert_ne!(server.server_first(), other.server_first());
        let client = client
            .handle_server_first(server.server_first().as_bytes())
            .unwrap();
        let done = server
            .verify_client_final(client.client_final().as_bytes())
            .unwrap();
        client
            .verify_server_final(done.server_final().as_bytes())
            .unwrap();
    }
}

#[test]
fn stored_credentials() {
    let mechanism = Mechanism::ScramSha1;
    let derived =
        StoredCredentials::derive(provider(), mechanism, "pencil", b"salt", 4096).unwrap();
    let parts = StoredCredentials::from_parts(
        mechanism,
        derived.salt(),
        derived.iterations(),
        derived.stored_key(),
        derived.server_key(),
    )
    .unwrap();
    assert_eq!(parts.stored_key(), derived.stored_key());
    assert_eq!(
        StoredCredentials::from_parts(mechanism, b"s", 1, &[0; 32], &[0; 20]).unwrap_err(),
        Error::Crypto(CryptoError::InvalidKey)
    );
    assert_eq!(
        StoredCredentials::from_parts(mechanism, b"", 1, &[0; 20], &[0; 20]).unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        StoredCredentials::derive(provider(), mechanism, "pencil", b"salt", 0).unwrap_err(),
        Error::IterationCount
    );
    assert_eq!(
        StoredCredentials::derive(provider(), mechanism, "pencil", b"", 1).unwrap_err(),
        Error::Malformed
    );
    // Credentials of another mechanism.
    let first = ClientFirst::parse(
        Mechanism::ScramSha256,
        b"n,,n=user,r=abc",
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(
        ServerFirst::new(provider(), &first, &derived).unwrap_err(),
        Error::UnsupportedMechanism
    );
    assert_eq!(
        ServerFirst::with_nonce(provider(), &first, &parts, "x,y", "sid").unwrap_err(),
        Error::Malformed
    );
}

/// `Debug` never shows the password or the keys.
#[test]
fn debug_hides_secrets() {
    let mechanism = Mechanism::ScramSha256;
    let client = Client::with_nonce(provider(), mechanism, "user", "secretpw", "abc").unwrap();
    assert!(!format!("{client:?}").contains("secretpw"));
    let stored = StoredCredentials::derive(provider(), mechanism, "secretpw", b"salt", 1).unwrap();
    let key = BASE64.encode(stored.stored_key());
    let debug = format!("{stored:?}");
    let bytes: Vec<String> = stored.stored_key().iter().map(|b| format!("{b}")).collect();
    assert!(!debug.contains(&key) && !debug.contains(&bytes.join(", ")));
    let first = ClientFirst::parse(mechanism, b"n,,n=user,r=abc", &Limits::default()).unwrap();
    let server = ServerFirst::with_nonce(provider(), &first, &stored, "d", "sid").unwrap();
    assert!(!format!("{server:?}").contains(&bytes.join(", ")));
}

/// Made-up credentials: a salt fixed by the secret, the mechanism and the
/// name, random keys, and a proof that never verifies.
#[test]
fn fake_credentials() {
    let secret = [7u8; MIN_SECRET_LEN];
    let fake = |mechanism, secret: &[u8], name| {
        StoredCredentials::fake(provider(), mechanism, secret, name, 4096).unwrap()
    };
    let sha256 = Mechanism::ScramSha256;
    let a = fake(sha256, &secret, "user");
    let b = fake(sha256, &secret, "user");
    assert_eq!(a.mechanism(), sha256);
    assert_eq!(a.iterations(), 4096);
    assert_eq!(a.salt().len(), SALT_LEN);
    assert_eq!(a.salt(), b.salt());
    assert_eq!(a.stored_key().len(), 32);
    assert_ne!(a.stored_key(), b.stored_key());
    assert_ne!(a.server_key(), b.server_key());
    assert_ne!(a.salt(), fake(sha256, &secret, "other").salt());
    assert_ne!(a.salt(), fake(sha256, &[8; 32], "user").salt());
    let sha1 = fake(Mechanism::ScramSha1, &secret, "user");
    assert_eq!(sha1.salt().len(), SALT_LEN);
    assert_eq!(sha1.stored_key().len(), 20);
    assert_ne!(sha1.salt(), a.salt());
    assert_eq!(
        StoredCredentials::fake(provider(), sha256, &secret[1..], "user", 4096).unwrap_err(),
        Error::Crypto(CryptoError::InvalidKey)
    );
    assert_eq!(
        StoredCredentials::fake(provider(), sha256, &secret, "user", 0).unwrap_err(),
        Error::IterationCount
    );
    // The right password does not verify against made-up keys.
    let client = Client::new(provider(), sha256, "user", "pencil").unwrap();
    let first =
        ClientFirst::parse(sha256, client.client_first().as_bytes(), &Limits::default()).unwrap();
    let server = ServerFirst::new(provider(), &first, &a).unwrap();
    let client = client
        .handle_server_first(server.server_first().as_bytes())
        .unwrap();
    assert_eq!(
        server
            .verify_client_final(client.client_final().as_bytes())
            .unwrap_err(),
        Error::InvalidProof
    );
}
