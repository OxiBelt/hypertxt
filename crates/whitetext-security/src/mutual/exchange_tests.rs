//! Whole exchanges between a client and a server, through the header
//! fields, for every algorithm, and the client's checks.

#![cfg(feature = "rustcrypto")]

use alloc::string::String;
use alloc::vec;

use whitetext_core::auth::{Challenge, Credentials};

use super::*;
use crate::crypto::rustcrypto::provider;

fn target() -> Target {
    Target::new("http", "www.example.com", 8080).unwrap()
}

/// The fields as they travel: written, then read back.
fn wire_challenge(challenge: &Challenge) -> MutualChallenge {
    let value = challenge.to_header_value();
    let list = Challenge::parse_list(value.as_bytes()).unwrap();
    MutualChallenge::parse(&list[0], &Limits::default()).unwrap()
}

fn wire_credentials(credentials: &Credentials) -> MutualCredentials {
    let value = credentials.to_header_value();
    let credentials = Credentials::parse(value.as_bytes()).unwrap();
    MutualCredentials::parse(&credentials, &Limits::default()).unwrap()
}

fn wire_info(vfy_s: &VfyS) -> VfyS {
    VfyS::parse(
        vfy_s.to_header_value().unwrap().as_bytes(),
        &Limits::default(),
    )
    .unwrap()
}

/// Runs 401-INIT to 200-VFY-S, then two more requests on the session.
fn exchange(
    space: AuthRealm,
    server_target: Target,
    client_target: Target,
    stored_password: &str,
    password: &str,
) -> Result<(), Error> {
    let server = Server::new(provider(), server_target.clone(), ServerConfig::new(space))?;
    let stored = StoredCredentials::derive(
        provider(),
        server.space(),
        &server_target,
        "alice",
        stored_password,
    )?;
    let MutualChallenge::Init(init) = wire_challenge(&server.init(Reason::Initial).to_challenge()?)
    else {
        panic!("not a 401-INIT");
    };
    let client = Client::new(provider(), client_target, "alice", password)?;
    let (kex_c1, kex) = client.key_exchange(&init.space)?;
    let MutualCredentials::KexC1(kex_c1) = wire_credentials(&kex_c1.to_credentials()?) else {
        panic!("not a req-KEX-C1");
    };
    assert_eq!(kex_c1.user, "alice");
    let (kex_s1, mut session) = server.key_exchange(&kex_c1, Some(&stored))?;
    let MutualChallenge::KexS1(kex_s1) = wire_challenge(&kex_s1.to_challenge()?) else {
        panic!("not a 401-KEX-S1");
    };
    let mut client_session = kex.finish(&kex_s1)?;
    assert_eq!(client_session.sid(), session.sid());
    for nc in 1..=3 {
        let (vfy_c, pending) = client_session.request()?;
        assert_eq!(pending.nc(), nc);
        let MutualCredentials::VfyC(vfy_c) = wire_credentials(&vfy_c.to_credentials()?) else {
            panic!("not a req-VFY-C");
        };
        let vfy_s = server.verify(&mut session, &vfy_c)?;
        pending.verify(&wire_info(&vfy_s))?;
    }
    assert_eq!(session.state(), SessionState::Authenticated);
    assert_eq!(session.user(), "alice");
    Ok(())
}

fn space(algorithm: Algorithm) -> AuthRealm {
    AuthRealm::new(algorithm, Validation::Host, b"members")
}

#[test]
fn every_algorithm_round_trips() {
    for &algorithm in Algorithm::ALL {
        exchange(space(algorithm), target(), target(), "pencil", "pencil").unwrap();
    }
}

#[test]
fn wrong_passwords_fail_at_the_server() {
    for &algorithm in Algorithm::ALL {
        if algorithm == Algorithm::IsoKam3Dl4096Sha512 {
            continue;
        }
        assert_eq!(
            exchange(space(algorithm), target(), target(), "pencil", "pencil2"),
            Err(Error::AuthFailed),
            "{algorithm}"
        );
    }
}

#[test]
fn prepared_strings_match() {
    let p256 = space(Algorithm::IsoKam3EcP256Sha256);
    // OpaqueString maps non-ASCII spaces to ASCII ones (RFC 8265 §4.2).
    exchange(p256.clone(), target(), target(), "pen cil", "pen\u{a0}cil").unwrap();
    // The width mapping of UsernameCasePreserved (RFC 8265 §3.3).
    let server = Server::new(provider(), target(), ServerConfig::new(p256.clone())).unwrap();
    let client = Client::new(provider(), target(), "\u{ff41}lice", "p").unwrap();
    assert_eq!(client.username(), "alice");
    let (kex_c1, _) = client.key_exchange(server.space()).unwrap();
    assert_eq!(kex_c1.user, "alice");
    // Non-ASCII names travel as user*.
    let client = Client::new(provider(), target(), "Ren\u{e9}e", "p").unwrap();
    let (kex_c1, _) = client.key_exchange(server.space()).unwrap();
    let value = kex_c1.to_credentials().unwrap().to_header_value();
    assert!(value.to_str().unwrap().contains("user*=UTF-8''Ren%C3%A9e"));
    assert_eq!(
        Client::new(provider(), target(), "a\u{7}", "p").unwrap_err(),
        Error::InvalidUsername
    );
    assert_eq!(
        Client::new(provider(), target(), " a", "p").unwrap_err(),
        Error::InvalidUsername
    );
    assert_eq!(
        Client::new(provider(), target(), "a", "").unwrap_err(),
        Error::InvalidPassword
    );
}

#[test]
fn scopes() {
    let wildcard = space(Algorithm::IsoKam3EcP256Sha256)
        .with_auth_scope("*.example.com")
        .unwrap();
    exchange(wildcard.clone(), target(), target(), "p", "p").unwrap();
    let single = space(Algorithm::IsoKam3EcP256Sha256)
        .with_auth_scope("http://www.example.com:8080")
        .unwrap();
    exchange(single, target(), target(), "p", "p").unwrap();
    // A scope that does not cover the client's server.
    let elsewhere = Target::new("http", "www.example.org", 8080).unwrap();
    let client = Client::new(provider(), elsewhere, "alice", "p").unwrap();
    assert_eq!(
        client.key_exchange(&wildcard).unwrap_err(),
        Error::ScopeMismatch
    );
    // Without auth-scope, both sides take the host; a server sends it.
    let client = Client::new(provider(), target(), "alice", "p").unwrap();
    let no_scope = space(Algorithm::IsoKam3EcP256Sha256);
    let (kex_c1, kex) = client.key_exchange(&no_scope).unwrap();
    let server = Server::new(provider(), target(), ServerConfig::new(no_scope.clone())).unwrap();
    let stored = StoredCredentials::derive(provider(), &no_scope, &target(), "alice", "p").unwrap();
    // The client answered a challenge without the scope: another realm
    // for this server, which names it.
    assert_eq!(
        server.key_exchange(&kex_c1, Some(&stored)).unwrap_err(),
        Error::RealmMismatch
    );
    drop(kex);
    let (kex_c1, kex) = client.key_exchange(server.space()).unwrap();
    let (kex_s1, mut session) = server.key_exchange(&kex_c1, Some(&stored)).unwrap();
    let (vfy, pending) = kex.finish(&kex_s1).unwrap().request().unwrap();
    pending
        .verify(&server.verify(&mut session, &vfy).unwrap())
        .unwrap();
}

#[test]
fn host_validation_binds_the_server() {
    // The client talks to another port than the server thinks: vh differs.
    let other_port = Target::new("http", "www.example.com", 8081).unwrap();
    let scoped = space(Algorithm::IsoKam3EcP256Sha256)
        .with_auth_scope("www.example.com")
        .unwrap();
    assert_eq!(
        exchange(scoped, target(), other_port, "p", "p"),
        Err(Error::AuthFailed)
    );
}

#[test]
fn tls_validation_needs_channel_binding() {
    let tls = AuthRealm::new(Algorithm::IsoKam3EcP256Sha256, Validation::TlsUnique, b"r");
    let https = Target::new("https", "www.example.com", 443).unwrap();
    let bound = https
        .clone()
        .with_channel_binding(Validation::TlsUnique, vec![7; 12]);
    exchange(tls.clone(), bound.clone(), bound.clone(), "p", "p").unwrap();
    // Without the data, neither side can run it.
    let client = Client::new(provider(), https.clone(), "alice", "p").unwrap();
    let scoped = tls.clone().with_auth_scope("www.example.com").unwrap();
    assert_eq!(
        client.key_exchange(&scoped).unwrap_err(),
        Error::ValidationUnavailable
    );
    // With other data (another TLS connection), the verifiers differ.
    let other = https.with_channel_binding(Validation::TlsUnique, vec![8; 12]);
    assert_eq!(
        exchange(tls, bound, other, "p", "p"),
        Err(Error::AuthFailed)
    );
}

struct Started {
    server: Server,
    session: ServerSession,
    client: ClientSession,
}

fn started(algorithm: Algorithm) -> Started {
    let server = Server::new(provider(), target(), ServerConfig::new(space(algorithm))).unwrap();
    let stored =
        StoredCredentials::derive(provider(), server.space(), &target(), "alice", "p").unwrap();
    let client = Client::new(provider(), target(), "alice", "p").unwrap();
    let (kex_c1, kex) = client.key_exchange(server.space()).unwrap();
    let (kex_s1, session) = server.key_exchange(&kex_c1, Some(&stored)).unwrap();
    Started {
        server,
        session,
        client: kex.finish(&kex_s1).unwrap(),
    }
}

#[test]
fn tampered_server_verifiers_are_fatal() {
    for algorithm in [
        Algorithm::IsoKam3Dl2048Sha256,
        Algorithm::IsoKam3EcP256Sha256,
    ] {
        let mut s = started(algorithm);
        let (vfy_c, pending) = s.client.request().unwrap();
        let vfy_s = s.server.verify(&mut s.session, &vfy_c).unwrap();
        let mut tampered = vfy_s.clone();
        tampered.vks[0] ^= 1;
        assert_eq!(pending.verify(&tampered), Err(Error::InvalidServerVerifier));
        let mut short = vfy_s.clone();
        short.vks.pop();
        assert_eq!(pending.verify(&short), Err(Error::InvalidServerVerifier));
        let mut other_sid = vfy_s.clone();
        other_sid.sid = Sid::from_bytes(vec![1]).unwrap();
        assert_eq!(pending.verify(&other_sid), Err(Error::SidMismatch));
        // The vks of another request does not verify this one.
        let (vfy_c2, pending2) = s.client.request().unwrap();
        assert_eq!(pending2.verify(&vfy_s), Err(Error::InvalidServerVerifier));
        pending.verify(&vfy_s).unwrap();
        pending2
            .verify(&s.server.verify(&mut s.session, &vfy_c2).unwrap())
            .unwrap();
    }
}

#[test]
fn vks_in_another_encoding_is_refused() {
    // The 32 octets of a P-256 vks, sent as base64 (the MODP encoding).
    let mut s = started(Algorithm::IsoKam3EcP256Sha256);
    let (vfy_c, pending) = s.client.request().unwrap();
    let vfy_s = s.server.verify(&mut s.session, &vfy_c).unwrap();
    let value = alloc::format!(
        "version=1, sid={}, vks=\"{}\"",
        vfy_s.sid,
        whitetext_core::encoding::BASE64.encode(&vfy_s.vks)
    );
    let parsed = VfyS::parse(value.as_bytes(), &Limits::default()).unwrap();
    assert_eq!(pending.verify(&parsed), Err(Error::InvalidServerVerifier));
}

#[test]
fn tampered_key_shares() {
    for algorithm in [
        Algorithm::IsoKam3Dl2048Sha256,
        Algorithm::IsoKam3EcP521Sha512,
    ] {
        let server =
            Server::new(provider(), target(), ServerConfig::new(space(algorithm))).unwrap();
        let stored =
            StoredCredentials::derive(provider(), server.space(), &target(), "alice", "p").unwrap();
        let client = Client::new(provider(), target(), "alice", "p").unwrap();

        // An invalid ks1: the client must refuse it (RFC 8121 §3).
        let (kex_c1, kex) = client.key_exchange(server.space()).unwrap();
        let (mut kex_s1, _) = server.key_exchange(&kex_c1, Some(&stored)).unwrap();
        kex_s1.ks1 = vec![0xff; kex_s1.ks1.len()];
        assert_eq!(kex.finish(&kex_s1).unwrap_err(), Error::InvalidElement);

        // A valid but foreign ks1 (a man in the middle without J): the
        // secrets differ and the server refuses vkc.
        let (kex_c1, kex) = client.key_exchange(server.space()).unwrap();
        let (mut kex_s1, mut session) = server.key_exchange(&kex_c1, Some(&stored)).unwrap();
        let (other_c1, _) = client.key_exchange(server.space()).unwrap();
        kex_s1.ks1 = other_c1.kc1;
        let mut session_c = kex.finish(&kex_s1).unwrap();
        let (vfy, _) = session_c.request().unwrap();
        assert_eq!(server.verify(&mut session, &vfy), Err(Error::AuthFailed));

        // A 401-KEX-S1 of another realm, and one without nonce numbers.
        let (kex_c1, kex) = client.key_exchange(server.space()).unwrap();
        let (mut kex_s1, _) = server.key_exchange(&kex_c1, Some(&stored)).unwrap();
        kex_s1.space.realm = b"other".to_vec();
        assert_eq!(kex.finish(&kex_s1).unwrap_err(), Error::RealmMismatch);
        let (kex_c1, kex) = client.key_exchange(server.space()).unwrap();
        let (mut kex_s1, _) = server.key_exchange(&kex_c1, Some(&stored)).unwrap();
        kex_s1.nc_max = 0;
        assert_eq!(kex.finish(&kex_s1).unwrap_err(), Error::Malformed);
    }
}

#[test]
fn secrets_stay_out_of_debug() {
    let mut s = started(Algorithm::IsoKam3EcP256Sha256);
    let (vfy_c, pending) = s.client.request().unwrap();
    let client = Client::new(provider(), target(), "alice", "hunter2").unwrap();
    let (_, kex) = client.key_exchange(s.server.space()).unwrap();
    let debug: String = alloc::format!(
        "{client:?} {kex:?} {:?} {:?} {pending:?} {vfy_c:?}",
        s.client,
        s.session
    );
    assert!(!debug.contains("hunter2"), "{debug}");
    assert!(!debug.contains("vkc"), "{debug}");
    assert!(!debug.contains("z:"), "{debug}");
    s.server.verify(&mut s.session, &vfy_c).unwrap();
}

#[test]
fn session_paths() {
    let algorithm = Algorithm::IsoKam3EcP256Sha256;
    let session = |path: Option<&str>| {
        let mut config = ServerConfig::new(space(algorithm));
        config.path = path.map(String::from);
        let server = Server::new(provider(), target(), config).unwrap();
        let client = Client::new(provider(), target(), "alice", "p").unwrap();
        let (kex_c1, kex) = client.key_exchange(server.space()).unwrap();
        let (kex_s1, _) = server.key_exchange(&kex_c1, None).unwrap();
        let MutualChallenge::KexS1(kex_s1) = wire_challenge(&kex_s1.to_challenge().unwrap()) else {
            panic!("not a 401-KEX-S1");
        };
        kex.finish(&kex_s1).unwrap()
    };
    let none = session(None);
    assert_eq!(none.target(), &target());
    assert!(!none.covers("/"));
    let list = session(Some(
        "/api  /docs/ HTTP://WWW.example.com:8080/abs http://www.example.com/port \
         https://www.example.com:8080/tls http://other.example.com:8080/host \
         /q?x relative http://www.example.com:08080/zero",
    ));
    for covered in [
        "/api", "/api/", "/api/x?y", "/api#f", "/docs/a", "/abs", "/abs/b",
    ] {
        assert!(list.covers(covered), "{covered}");
    }
    for uncovered in [
        "/apis",
        "/docs",
        "/port",
        "/tls",
        "/host",
        "/q",
        "/q?x",
        "relative",
        "/zero",
        "",
        "/api/../admin",
        "/api/%2e%2E/admin",
        "/api/./x",
        "api",
    ] {
        assert!(!list.covers(uncovered), "{uncovered}");
    }
    assert!(session(Some("http://www.example.com:8080")).covers("/any"));
}
