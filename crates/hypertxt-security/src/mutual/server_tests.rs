//! The nonce number window and the server's decision procedure (RFC 8120
//! §6, §11).

use alloc::vec::Vec;

use super::window::{MAX_NC_WINDOW, NcError, NcWindow};

#[test]
fn window_example_of_rfc_8120() {
    // RFC 8120 §6: nc-window 128, nc-max 400, and these numbers used.
    let mut w = NcWindow::new(128);
    let used: Vec<u64> = (1..=120)
        .chain([122, 124])
        .chain(130..=238)
        .chain(255..=360)
        .chain(363..=372)
        .collect();
    for &nc in &used {
        assert_eq!(w.check(nc), Ok(()), "{nc}");
        w.record(nc);
    }
    let nc_max = 400;
    let usable = |nc: u64| nc <= nc_max && w.check(nc).is_ok();
    let expected: Vec<u64> = (245..=254).chain([361, 362]).chain(373..=400).collect();
    let found: Vec<u64> = (0..=450).filter(|&nc| usable(nc)).collect();
    assert_eq!(found, expected);
    // The numbers below the window may be refused as too old; the used
    // ones inside it as repeated.
    for nc in [0, 121, 123, 125, 129, 239, 244] {
        assert_eq!(w.check(nc), Err(NcError::TooOld), "{nc}");
    }
    for nc in [245 + 10, 300, 372] {
        assert_eq!(w.check(nc), Err(NcError::Repeated), "{nc}");
    }
}

#[test]
fn window_shifts() {
    for size in [1, 63, 64, 65, 128, 200, MAX_NC_WINDOW] {
        let mut w = NcWindow::new(size);
        let size = u64::from(size);
        assert_eq!(w.check(0), Ok(()));
        w.record(0);
        assert_eq!(w.check(0), Err(NcError::Repeated));
        // Jumps of every length keep the numbers inside the window.
        let mut seen = alloc::vec![0u64];
        let mut nc = 0u64;
        for step in [1, 3, 63, 64, 65, 1, 127, 500, 2, 5000, 1] {
            nc += step;
            assert_eq!(w.check(nc), Ok(()), "size {size} nc {nc}");
            w.record(nc);
            seen.push(nc);
            for &old in &seen {
                let expected = if nc - old >= size {
                    Err(NcError::TooOld)
                } else {
                    Err(NcError::Repeated)
                };
                assert_eq!(w.check(old), expected, "size {size} nc {nc} old {old}");
            }
            // An unused number just inside the window is still fine.
            if size > 1 && !seen.contains(&(nc - 1)) && nc >= 1 {
                assert_eq!(w.check(nc - 1), Ok(()), "size {size} nc {nc}");
            }
        }
    }
}

#[test]
fn window_sizes_are_bounded() {
    let w = NcWindow::new(0);
    assert_eq!(w.check(0), Ok(()));
    let mut w = NcWindow::new(u32::MAX);
    w.record(u64::from(MAX_NC_WINDOW) + 10);
    assert_eq!(w.check(10), Err(NcError::TooOld));
    assert_eq!(w.check(11), Ok(()));
    let mut w = NcWindow::new(8);
    w.record(u64::MAX);
    assert_eq!(w.check(u64::MAX), Err(NcError::Repeated));
    assert_eq!(w.check(u64::MAX - 8), Err(NcError::TooOld));
    assert_eq!(w.check(u64::MAX - 7), Ok(()));
}

#[cfg(feature = "rustcrypto")]
mod server {
    use alloc::vec;

    use super::super::*;
    use crate::crypto::rustcrypto::provider;

    fn target() -> Target {
        Target::new("http", "example.com", 80).unwrap()
    }

    fn space() -> AuthRealm {
        AuthRealm::new(Algorithm::IsoKam3EcP256Sha256, Validation::Host, b"r")
    }

    struct Setup {
        server: Server,
        client: Client,
        stored: StoredCredentials,
    }

    fn setup(config: ServerConfig) -> Setup {
        let server = Server::new(provider(), target(), config).unwrap();
        let stored =
            StoredCredentials::derive(provider(), server.space(), &target(), "u", "p").unwrap();
        let client = Client::new(provider(), target(), "u", "p").unwrap();
        Setup {
            server,
            client,
            stored,
        }
    }

    fn open(s: &Setup) -> (ClientSession, ServerSession) {
        let (kex_c1, kex) = s.client.key_exchange(s.server.space()).unwrap();
        let (kex_s1, session) = s.server.key_exchange(&kex_c1, Some(&s.stored)).unwrap();
        (kex.finish(&kex_s1).unwrap(), session)
    }

    #[test]
    fn server_sends_the_scope_and_checks_its_settings() {
        let s = setup(ServerConfig::new(space()));
        // Without auth-scope in the settings, the single-server scope
        // (RFC 8120 §4.1).
        assert_eq!(
            s.server.space().auth_scope.as_deref(),
            Some("http://example.com")
        );
        let init = s.server.init(Reason::Initial);
        assert_eq!(init.space, *s.server.space());
        let bad = |f: fn(&mut ServerConfig)| {
            let mut config = ServerConfig::new(space());
            f(&mut config);
            Server::new(provider(), target(), config).unwrap_err()
        };
        assert_eq!(bad(|c| c.nc_window = 0), Error::Malformed);
        assert_eq!(bad(|c| c.nc_window = MAX_NC_WINDOW + 1), Error::Malformed);
        assert_eq!(bad(|c| c.nc_max = 0), Error::Malformed);
        assert_eq!(bad(|c| c.sid_len = 0), Error::Malformed);
        assert_eq!(bad(|c| c.path = Some("/a\n/b".into())), Error::Malformed);
        assert_eq!(
            bad(|c| c.path = Some("\u{feff}/a".into())),
            Error::Malformed
        );
        // At most 2048 octets of value, as clients count them.
        let fits = |path: String| {
            let mut config = ServerConfig::new(space());
            config.path = Some(path);
            Server::new(provider(), target(), config).map(|_| ())
        };
        assert_eq!(fits("/".repeat(2048)), Ok(()));
        assert_eq!(fits("/".repeat(2049)), Err(Error::TooLong));
        // Non-ASCII paths are sent in RFC 8187 syntax, percent-encoded:
        // six octets for each `é`.
        assert_eq!(fits("\u{e9}".repeat(300)), Ok(()));
        assert_eq!(fits("\u{e9}".repeat(342)), Err(Error::TooLong));
        assert_eq!(
            bad(|c| c.space.auth_scope = Some("other.example".into())),
            Error::ScopeMismatch
        );
        assert_eq!(
            bad(|c| c.space.validation = Validation::TlsServerEndPoint),
            Error::ValidationUnavailable
        );
    }

    #[test]
    fn nonce_numbers() {
        let mut config = ServerConfig::new(space());
        config.nc_max = 10;
        config.nc_window = 4;
        let s = setup(config);
        let (mut client, mut session) = open(&s);
        let (first, _) = client.request().unwrap();
        s.server.verify(&mut session, &first).unwrap();
        let mut requests = vec![];
        for _ in 0..4 {
            requests.push(client.request().unwrap().0);
        }
        // Out of order within the window: 5, 3, 4, 2 (largest 5, window 4).
        for i in [3, 1, 2, 0] {
            s.server.verify(&mut session, &requests[i]).unwrap();
        }
        assert_eq!(session.state(), SessionState::Authenticated);
        // A repeated number ends the session (RFC 8120 §6).
        assert_eq!(
            s.server.verify(&mut session, &requests[2]),
            Err(Error::StaleSession)
        );
        assert_eq!(session.state(), SessionState::Inactive);
        assert_eq!(
            s.server.verify(&mut session, &first),
            Err(Error::StaleSession)
        );

        // Too old: 1 after 5 with a window of 4.
        let (mut client, mut session) = open(&s);
        let (one, _) = client.request().unwrap();
        let skipped: vec::Vec<_> = (0..4).map(|_| client.request().unwrap().0).collect();
        s.server.verify(&mut session, &skipped[3]).unwrap();
        assert_eq!(
            s.server.verify(&mut session, &one),
            Err(Error::StaleSession)
        );
        assert_eq!(session.state(), SessionState::Inactive);

        // Above nc-max: the client stops, a forged request is stale.
        let (mut client, mut session) = open(&s);
        let mut last = None;
        for _ in 0..10 {
            last = Some(client.request().unwrap().0);
        }
        assert_eq!(client.request().unwrap_err(), Error::NonceExhausted);
        let mut forged = last.unwrap();
        forged.nc = 11;
        assert_eq!(
            s.server.verify(&mut session, &forged),
            Err(Error::StaleSession)
        );
        assert_eq!(session.state(), SessionState::Inactive);
    }

    #[test]
    fn wrong_verifiers() {
        let s = setup(ServerConfig::new(space()));
        let (mut client, mut session) = open(&s);
        let (mut vfy, _) = client.request().unwrap();
        vfy.vkc[0] ^= 1;
        // The first wrong vkc rejects a key exchanging session (§11)...
        assert_eq!(s.server.verify(&mut session, &vfy), Err(Error::AuthFailed));
        assert_eq!(session.state(), SessionState::Rejected);
        vfy.vkc[0] ^= 1;
        assert_eq!(s.server.verify(&mut session, &vfy), Err(Error::AuthFailed));

        // ... but leaves an authenticated one as it was.
        let (mut client, mut session) = open(&s);
        let (vfy, _) = client.request().unwrap();
        s.server.verify(&mut session, &vfy).unwrap();
        let (mut vfy, _) = client.request().unwrap();
        vfy.vkc[5] ^= 0x80;
        assert_eq!(s.server.verify(&mut session, &vfy), Err(Error::AuthFailed));
        assert_eq!(session.state(), SessionState::Authenticated);
        vfy.vkc[5] ^= 0x80;
        s.server.verify(&mut session, &vfy).unwrap();
        // A verifier of the wrong length.
        let (mut vfy, _) = client.request().unwrap();
        vfy.vkc.pop();
        assert_eq!(s.server.verify(&mut session, &vfy), Err(Error::AuthFailed));
    }

    #[test]
    fn other_sessions_and_realms() {
        let s = setup(ServerConfig::new(space()));
        let (mut client, mut session) = open(&s);
        let (_, mut other) = open(&s);
        let (vfy, _) = client.request().unwrap();
        assert_eq!(s.server.verify(&mut other, &vfy), Err(Error::StaleSession));
        let mut vfy2 = vfy.clone();
        vfy2.space.realm = b"other".to_vec();
        assert_eq!(
            s.server.verify(&mut session, &vfy2),
            Err(Error::RealmMismatch)
        );
        s.server.verify(&mut session, &vfy).unwrap();
        session.deactivate();
        let (vfy, _) = client.request().unwrap();
        assert_eq!(
            s.server.verify(&mut session, &vfy),
            Err(Error::StaleSession)
        );

        let (mut kex_c1, _) = s.client.key_exchange(s.server.space()).unwrap();
        kex_c1.space.algorithm = Algorithm::IsoKam3EcP521Sha512;
        assert_eq!(
            s.server.key_exchange(&kex_c1, Some(&s.stored)).unwrap_err(),
            Error::RealmMismatch
        );
        // Credentials of another algorithm: answered like an unknown user
        // (RFC 8120 §11, Note 2), and the verification fails.
        let p521 = AuthRealm::new(Algorithm::IsoKam3EcP521Sha512, Validation::Host, b"r");
        let other = StoredCredentials::derive(provider(), &p521, &target(), "u", "p").unwrap();
        let (kex_c1, kex) = s.client.key_exchange(s.server.space()).unwrap();
        let (kex_s1, mut session) = s.server.key_exchange(&kex_c1, Some(&other)).unwrap();
        let mut client = kex.finish(&kex_s1).unwrap();
        let (vfy, _) = client.request().unwrap();
        assert_eq!(s.server.verify(&mut session, &vfy), Err(Error::AuthFailed));
    }

    #[test]
    fn unknown_users_get_fake_sessions() {
        let s = setup(ServerConfig::new(space()));
        let (kex_c1, kex) = s.client.key_exchange(s.server.space()).unwrap();
        let (kex_s1, mut session) = s.server.key_exchange(&kex_c1, None).unwrap();
        // The 401-KEX-S1 looks like any other: a valid element.
        provider()
            .kam_group(Algorithm::IsoKam3EcP256Sha256.group())
            .unwrap()
            .check_element(&kex_s1.ks1)
            .unwrap();
        assert_eq!(session.state(), SessionState::KeyExchanging);
        assert_eq!(session.user(), "u");
        let mut client = kex.finish(&kex_s1).unwrap();
        let (vfy, _) = client.request().unwrap();
        assert_eq!(s.server.verify(&mut session, &vfy), Err(Error::AuthFailed));
        assert_eq!(session.state(), SessionState::Rejected);
    }

    #[test]
    fn invalid_key_shares() {
        let s = setup(ServerConfig::new(space()));
        let (mut kex_c1, _) = s.client.key_exchange(s.server.space()).unwrap();
        kex_c1.kc1 = vec![0xff; 33];
        assert_eq!(
            s.server.key_exchange(&kex_c1, Some(&s.stored)).unwrap_err(),
            Error::InvalidElement
        );
        assert_eq!(
            s.server.key_exchange(&kex_c1, None).unwrap_err(),
            Error::InvalidElement
        );
        assert_eq!(Error::InvalidElement.reason(), Reason::InvalidParameters);
    }

    #[test]
    fn stored_credentials() {
        let s = setup(ServerConfig::new(space()));
        let bytes = s.stored.as_bytes().to_vec();
        let back =
            StoredCredentials::from_bytes(provider(), Algorithm::IsoKam3EcP256Sha256, &bytes)
                .unwrap();
        assert_eq!(back.as_bytes(), bytes);
        assert_eq!(back.algorithm(), Algorithm::IsoKam3EcP256Sha256);
        assert_eq!(
            StoredCredentials::from_bytes(provider(), Algorithm::IsoKam3EcP256Sha256, &[0xff; 33])
                .unwrap_err(),
            Error::InvalidElement
        );
        assert_eq!(
            StoredCredentials::from_bytes(provider(), Algorithm::IsoKam3Dl2048Sha256, &bytes)
                .unwrap_err(),
            Error::InvalidElement
        );
        let debug = alloc::format!("{:?} {:?}", s.stored, s.client);
        assert!(!debug.contains(&value::hex(&bytes)), "{debug}");
        assert!(!debug.contains("\"p\""), "{debug}");
        assert_eq!(
            StoredCredentials::derive(provider(), &space(), &target(), "", "p").unwrap_err(),
            Error::InvalidUsername
        );
        assert_eq!(
            StoredCredentials::derive(provider(), &space(), &target(), "u", "").unwrap_err(),
            Error::InvalidPassword
        );
    }
}
