//! The exchange mode of `sec_mutual_exchange`.
//!
//! The algorithm is `iso-kam3-ec-p256-sha256`: the group operations of
//! the others are slower still (the elements mode of `sec_mutual` checks
//! P-521 and MODP elements; its other modes read the messages of every
//! algorithm). The input: the
//! target, scope and validation method (with or without the TLS channel
//! binding data it needs), the server's `nc-max`, `nc-window`, `sid`
//! length, `time` and `path`, a realm, flags, a tamper selector, a
//! username, the user's `pi` and the client's key share, changes to a key
//! share, then a program of requests on the session.
//!
//! The client is computed here from the provider's group operations and
//! the functions of RFC 8120 §12 and RFC 8121 §3, written from the RFCs.
//! Every group operation is costly, so `pi` is one of four fixed values
//! (deriving it from a password runs PBKDF2 with 16384 iterations), the
//! credentials `J(pi)` and the client's key shares are computed once, and
//! so are the server, its key exchange and the client's `z` for each
//! setup: the provider's random source is seeded from what determines
//! them, which makes them functions of the input that can be cached.
//! With the right `pi` both sides derive the same `z`: the server accepts
//! `vkc` and answers the `vks` the client expects. With another `pi`, or
//! with another `K_c1` reaching the server or `K_s1` reaching the client,
//! the server refuses `vkc`; an unknown user gets a session that never
//! authenticates. A key share that is not a P-256 point (checked by
//! another decoder) is refused, by the server and by the client; the
//! server refuses another realm. The program's requests (fresh, repeated,
//! old or out-of-range `nc`, changed `vkc`, a `vkc` for another `nc`,
//! another `sid` or realm, deactivation) get the answers and session
//! states of RFC 8120 §11, checked against a model of the nonce window.
//! Every message travels through the header fields; a `sid` longer than
//! the default limit does not read back.
//!
//! In one input in 64, the library's own [`Client`] runs the whole
//! exchange instead, with a username and two passwords from the input:
//! the client and the server agree exactly when the passwords are equal
//! under OpaqueString, the client refuses a changed `vks` or another
//! `sid`, and runs out of nonce numbers past `nc-max`.

use super::oracle::{self, cached, p256_valid, t1_t2, verifier};
use super::session;
use super::{wire_challenge, wire_credentials};
use crate::input::{Input, put_short_field};
use whitetext_core::encoding::BASE64;
use whitetext_core::ext_value::ExtValue;
use whitetext_security::crypto::pake::{KamGroup, KamSecret};
use whitetext_security::crypto::{CryptoProvider, HashFunction};
use whitetext_security::mutual::{
    Algorithm, AuthRealm, Client, Error, KexC1, KexS1, Limits, MAX_NC_WINDOW, MutualChallenge,
    MutualCredentials, Reason, Server, ServerConfig, ServerSession, SessionState, Sid,
    StoredCredentials, Target, Validation, VfyC,
};
use whitetext_security::precis::OpaqueString;

/// `VK_c` starts with octet 4, `VK_s` with octet 3 (RFC 8120 §12.2).
pub(super) const VKC: u8 = 4;
pub(super) const VKS: u8 = 3;

/// The settings of an exchange read from the input.
struct Setup {
    algorithm: Algorithm,
    target: Target,
    config: ServerConfig,
    /// `vh` of RFC 8120 §7, when the target has it.
    vh: Option<Vec<u8>>,
    flags: u8,
    tamper: u16,
}

/// `text` without ASCII controls (which a quoted string cannot hold) and
/// without a leading byte order mark (which RFC 8120 §3.2.2 refuses). It
/// keeps the C1 controls, which a realm may hold and a `path` may not.
fn printable(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    let text: String = text.chars().filter(|c| !c.is_ascii_control()).collect();
    String::from(text.trim_start_matches('\u{feff}'))
}

fn setup(input: &mut Input<'_>) -> Setup {
    let algorithm = Algorithm::IsoKam3EcP256Sha256;
    let scheme = *input.pick(&["http", "https", "x-mutual"]);
    let host = *input.pick(&[
        "www.example.com",
        "example.com",
        "192.0.2.1",
        "[2001:db8::1]",
    ]);
    let port = input.u16();
    let mut target = Target::new(scheme, host, port).unwrap();
    let validation = *input.pick(&[
        Validation::Host,
        Validation::Host,
        Validation::TlsServerEndPoint,
        Validation::TlsUnique,
    ]);
    let binding = input.short_field();
    let mut vh = Some(format!("{}://{}:{}", target.scheme(), target.host(), port).into_bytes());
    if validation != Validation::Host {
        // Channel binding data from TLS, for this method or another.
        let bound = *input.pick(&[
            validation,
            Validation::TlsUnique,
            Validation::TlsServerEndPoint,
        ]);
        target = target.with_channel_binding(bound, binding.to_vec());
        vh = (bound == validation).then(|| binding.to_vec());
    }
    let scope = match input.byte() % 4 {
        0 => None,
        1 => Some(target.single_server_scope()),
        2 => Some(String::from(target.host())),
        _ => Some(format!(
            "*.{}",
            target.host().split_once('.').map_or(host, |(_, d)| d)
        )),
    };
    let realm = printable(input.short_field());
    let realm = realm.as_bytes();
    let mut space = AuthRealm::new(algorithm, validation, realm);
    if let Some(scope) = &scope {
        space = space.with_auth_scope(scope).unwrap();
    }
    let mut config = ServerConfig::new(space);
    config.nc_max = u64::from(input.u16());
    config.nc_window = u32::from(input.u16() % 4200);
    config.sid_len = usize::from(input.byte() % 70);
    config.time = u64::from(input.u32());
    config.path = input.bool().then(|| printable(input.short_field()));
    let flags = input.byte();
    let tamper = input.u16();
    Setup {
        algorithm,
        target,
        config,
        vh,
        flags,
        tamper,
    }
}

/// A credential of the algorithm, as a template whose fields the harness
/// replaces: the messages have no public constructor.
fn template(algorithm: Algorithm, extra: &str) -> MutualCredentials {
    let number = |len: usize| match algorithm {
        Algorithm::IsoKam3EcP256Sha256 | Algorithm::IsoKam3EcP521Sha512 => "00".repeat(len),
        _ => format!("\"{}\"", BASE64.encode(&vec![0; len])),
    };
    let extra = extra
        .replace("ELEMENT", &number(algorithm.group().element_len()))
        .replace("HASH", &number(algorithm.hash().output_len()));
    let text = format!(
        "Mutual version=1, algorithm={}, validation=host, realm=\"\", {extra}",
        algorithm.token()
    );
    let credentials = whitetext_core::auth::Credentials::parse(text.as_bytes()).unwrap();
    MutualCredentials::parse(&credentials, &Limits::DEFAULT).unwrap()
}

pub(super) fn kex_c1(space: &AuthRealm, user: &str, kc1: &[u8]) -> KexC1 {
    let MutualCredentials::KexC1(mut message) = template(space.algorithm, "user=u, kc1=ELEMENT")
    else {
        unreachable!();
    };
    message.space = space.clone();
    message.user = String::from(user);
    message.kc1 = kc1.to_vec();
    message
}

pub(super) fn vfy_c(space: &AuthRealm, sid: &Sid, nc: u64, vkc: Vec<u8>) -> VfyC {
    let MutualCredentials::VfyC(mut message) = template(space.algorithm, "sid=00, nc=1, vkc=HASH")
    else {
        unreachable!();
    };
    message.space = space.clone();
    message.sid = sid.clone();
    message.nc = nc;
    message.vkc = vkc;
    message
}

/// Limits wide enough for the messages of any setup.
pub(super) fn wide() -> Limits {
    let mut limits = Limits::DEFAULT;
    limits.max_string_len = 4096;
    limits.max_sid_len = 128;
    limits
}

pub(super) fn exchange(input: &mut Input<'_>) {
    let s = setup(input);
    let fixed = oracle::fixed(s.algorithm);
    // The group operations are cached under what determines them, with
    // the random source seeded from the same key.
    let key = format!("{:?}|{:?}|{:?}", s.target, s.config, s.vh);
    let server = cached(&key, |provider| {
        Server::new(provider, s.target.clone(), s.config.clone())
    });
    let provider = oracle::provider(0);
    let c = &s.config;
    // `printable` keeps the C1 controls (U+0080 to U+009F), which a server
    // refuses in a `path` as it does the ASCII ones.
    let malformed = c.nc_window == 0
        || c.nc_window > MAX_NC_WINDOW
        || c.nc_max == 0
        || c.sid_len == 0
        || c.path
            .as_ref()
            .is_some_and(|p| p.chars().any(char::is_control));
    // A `path` other than ASCII is sent in the RFC 8187 syntax, which may
    // exceed what clients read by default; an ASCII one of a short field
    // never does.
    let too_long = c.path.as_ref().is_some_and(|p| {
        !p.is_ascii() && ExtValue::new(p.clone()).encode().len() > Limits::DEFAULT.max_string_len
    });
    let server = match &*server {
        Ok(server) => {
            assert!(!malformed && !too_long);
            server
        }
        Err(e) => {
            if s.vh.is_none() {
                assert_eq!(*e, Error::ValidationUnavailable);
            } else if malformed {
                assert_eq!(*e, Error::Malformed);
            } else {
                assert!(too_long);
                assert_eq!(*e, Error::TooLong);
            }
            return;
        }
    };
    let vh = s.vh.clone().unwrap();
    let space = server.space().clone();
    let expected_scope = s.config.space.auth_scope.clone();
    assert_eq!(
        space.auth_scope,
        expected_scope.or(Some(s.target.default_scope()))
    );
    check_init(server);
    if s.flags & 0x3f == 0x3f {
        let provider = oracle::provider(oracle::fnv(&key));
        library_client(input, &s, server, provider);
        return;
    }

    let group = provider.kam_group(s.algorithm.group()).unwrap();
    let hash = provider.hash(s.algorithm.hash()).unwrap();
    let user = printable(input.short_field());
    // The user's `pi`, and the client's: another one when the flag says
    // so.
    let pi = usize::from(input.byte() % 4);
    let right = s.flags & 1 == 0;
    let client_pi = if right { pi } else { (pi + 1) % 4 };
    let j = &fixed.js[pi];
    let stored = StoredCredentials::from_bytes(provider, s.algorithm, j).unwrap();
    assert_eq!(
        (stored.as_bytes(), stored.algorithm()),
        (&j[..], s.algorithm)
    );
    let client_pi = &fixed.pis[client_pi];

    // req-KEX-C1 and 401-KEX-S1.
    let share = usize::from(input.byte() % 4);
    let (s_c1, kc1) = fixed.shares[share].clone();
    let message = kex_c1(&space, &user, &kc1);
    let written = message.to_credentials().unwrap();
    assert_eq!(
        wire_credentials(&written, &wide()),
        Ok(MutualCredentials::KexC1(message.clone()))
    );
    received_elements(input, &s, server, &message, &stored, group);
    let key = format!("{key}|{user:?}|{pi}|{share}");
    let kex = cached(&key, |_| {
        server.key_exchange(&message, Some(&stored)).unwrap()
    });
    let (kex_s1, session) = (&kex.0, kex.1.clone());
    assert_eq!(session.state(), SessionState::KeyExchanging);
    assert_eq!(
        (session.user(), session.sid()),
        (user.as_str(), &kex_s1.sid)
    );
    assert_eq!(kex_s1.space, space);
    assert_eq!(kex_s1.sid.as_bytes().len(), s.config.sid_len);
    assert_eq!(kex_s1.ks1.len(), s.algorithm.group().element_len());
    assert_eq!(group.check_element(&kex_s1.ks1), Ok(()));
    assert_eq!(
        (kex_s1.nc_max, kex_s1.nc_window, kex_s1.time),
        (c.nc_max, u64::from(c.nc_window), c.time)
    );
    assert_eq!(kex_s1.path, c.path);
    let written = kex_s1.to_challenge().unwrap();
    // Within the default `sid` limit, but long strings may be read.
    let mut limits = wide();
    limits.max_sid_len = Limits::DEFAULT.max_sid_len;
    let wired = wire_challenge(&written, &limits);
    if c.sid_len <= limits.max_sid_len {
        assert_eq!(wired, Ok(MutualChallenge::KexS1(kex_s1.clone())));
    } else {
        assert_eq!(wired, Err(Error::TooLong));
    }

    // The client's session secret.
    let (t1, t2) = t1_t2(hash, &kc1, &kex_s1.ks1);
    let z = cached(&format!("{key}|{}", right), |_| {
        group
            .client_secret(&s_c1, client_pi, &t1, &t2, &kex_s1.ks1)
            .map(|z| z.as_bytes().to_vec())
    });
    let z = match &*z {
        Ok(z) => z,
        Err(e) => {
            // Only a wrong `pi` can make the divisor 0 (negligibly).
            assert!(!right, "{e:?}");
            return;
        }
    };
    let vk = |tag: u8, nc: u64| verifier(hash, tag, &kc1, &kex_s1.ks1, z, nc, &vh);
    oracle::provider(oracle::fnv(&key) ^ 1);
    let honest = Honest {
        message: &message,
        stored: &stored,
        s_c1: &s_c1,
        pi: &fixed.pis[pi],
        other: &fixed.shares[(share + 1) % 4].1,
        vh: &vh,
        kex_s1,
        session: &session,
    };
    tamper_kex(&s, server, group, hash, &honest);
    let mut run = session::Run {
        server,
        session,
        model: session::Model::KeyExchanging,
        right,
        nc_max: c.nc_max,
        window: u64::from(c.nc_window),
        vk: &vk,
        space: &space,
    };
    run.program(input);
}

/// The 401-INIT and 401-STALE of the server read back.
fn check_init(server: &Server) {
    for reason in [Reason::Initial, Reason::StaleSession] {
        let init = server.init(reason.clone());
        assert_eq!(init.is_stale(), reason == Reason::StaleSession);
        let written = init.to_challenge().unwrap();
        let Ok(MutualChallenge::Init(read)) = wire_challenge(&written, &Limits::DEFAULT) else {
            panic!("not a 401-INIT");
        };
        assert_eq!(read, init);
        assert_eq!(&read.space, server.space());
        let list =
            whitetext_core::auth::Challenge::parse_list(written.to_header_value().as_bytes());
        let optional = MutualChallenge::parse_optional(&list.unwrap()[0], &Limits::DEFAULT);
        assert_eq!(optional.is_ok(), reason == Reason::Initial);
    }
}

/// Elements the server receives: a `K_c1` from the input, refused exactly
/// when it is not an element; a credential likewise; a message for
/// another realm; and an unknown user, whose session never authenticates.
fn received_elements(
    input: &mut Input<'_>,
    s: &Setup,
    server: &Server,
    message: &KexC1,
    stored: &StoredCredentials,
    group: &dyn KamGroup,
) {
    let len = s.algorithm.group().element_len();
    let mut element = message.kc1.clone();
    let changes = input.short_field();
    for (i, &b) in changes.iter().enumerate() {
        element[(i * 7 + usize::from(b)) % len] ^= b;
    }
    let valid = group.check_element(&element).is_ok();
    assert_eq!(valid, p256_valid(&element));
    // A valid element is answered (as the exchange below shows); the
    // check of an invalid one costs nothing.
    if !valid {
        let mut forged = message.clone();
        forged.kc1 = element.clone();
        let result = server.key_exchange(&forged, Some(stored));
        assert_eq!(result.err(), Some(Error::InvalidElement));
    }
    let provider = whitetext_security::crypto::rustcrypto::provider();
    let from_bytes = StoredCredentials::from_bytes(provider, s.algorithm, &element);
    assert_eq!(from_bytes.is_ok(), valid);
    let mut other = message.clone();
    other.space.realm.push(b'x');
    assert_eq!(
        server.key_exchange(&other, Some(stored)).err(),
        Some(Error::RealmMismatch)
    );
}

/// What the honest client of an exchange holds: its req-KEX-C1, the
/// user's credentials, its secret `S_c1`, the user's right `pi`, a key
/// share of another client, `vh`, and the server's honest 401-KEX-S1 and
/// session.
struct Honest<'a> {
    message: &'a KexC1,
    stored: &'a StoredCredentials,
    s_c1: &'a KamSecret,
    pi: &'a [u8],
    other: &'a [u8],
    vh: &'a [u8],
    kex_s1: &'a KexS1,
    session: &'a ServerSession,
}

/// Changed key shares on the way and an unknown user make the first
/// req-VFY-C fail. Each costs several group operations: the tamper
/// selector picks one, or none.
///
/// The client uses the user's right `pi` and the real `vh`, and its
/// `vkc` hashes the `K_c1` and `K_s1` the server holds, so that only `z`
/// differs from what the server computes: the client's `z` comes from the
/// key shares it saw. A positive control first runs the same computation
/// on the honest values, which the server must accept.
fn tamper_kex(
    s: &Setup,
    server: &Server,
    group: &dyn KamGroup,
    hash: &dyn HashFunction,
    h: &Honest<'_>,
) {
    let space = server.space();
    let kc1 = &h.message.kc1;
    // `z` of the client that sent `kc1` and received `ks1`, with the
    // right `pi`; `None` when the group refuses `ks1`.
    let z_seen = |ks1: &[u8]| {
        let (t1, t2) = t1_t2(hash, kc1, ks1);
        group
            .client_secret(h.s_c1, h.pi, &t1, &t2, ks1)
            .ok()
            .map(|z| z.as_bytes().to_vec())
    };
    // `vkc` for `nc` 1 over the key shares the server holds.
    let vkc = |kc1: &[u8], ks1: &[u8], z: &[u8]| verifier(hash, VKC, kc1, ks1, z, 1, h.vh);
    let verify = |session: &mut ServerSession, vkc: Vec<u8>, accepted: bool| {
        let message = vfy_c(space, &session.sid().clone(), 1, vkc);
        let result = server.verify(session, &message);
        if accepted {
            assert!(result.is_ok(), "{result:?}");
            assert_eq!(session.state(), SessionState::Authenticated);
        } else {
            assert_eq!(result.err(), Some(Error::AuthFailed));
            assert_eq!(session.state(), SessionState::Rejected);
        }
    };
    let control = || {
        let z = z_seen(&h.kex_s1.ks1).unwrap();
        verify(&mut h.session.clone(), vkc(kc1, &h.kex_s1.ks1, &z), true);
    };
    match s.tamper % 16 {
        // An unknown user: a fake session that never authenticates.
        0 => {
            let (kex_s1, mut fake) = server.key_exchange(h.message, None).unwrap();
            if let Some(z) = z_seen(&kex_s1.ks1) {
                verify(&mut fake, vkc(kc1, &kex_s1.ks1, &z), false);
            }
        }
        // The server receives another `K_c1`; the client finishes with
        // the server's answer, and `vkc` hashes the `K_c1` the server
        // received.
        1 => {
            control();
            let mut forged = h.message.clone();
            forged.kc1 = h.other.to_vec();
            let (kex_s1, mut session) = server.key_exchange(&forged, Some(h.stored)).unwrap();
            if let Some(z) = z_seen(&kex_s1.ks1) {
                verify(&mut session, vkc(&forged.kc1, &kex_s1.ks1, &z), false);
            }
        }
        // The client receives another `K_s1`, and `vkc` hashes the
        // server's; or one that is not an element, which it refuses.
        2 => {
            control();
            let mut session = h.session.clone();
            if let Some(z) = z_seen(h.other) {
                verify(&mut session, vkc(kc1, &h.kex_s1.ks1, &z), false);
            }
            let mut bad = h.other.to_vec();
            flip(&mut bad, usize::from(s.tamper >> 3), 0x40);
            if group.check_element(&bad).is_err() {
                assert!(z_seen(&bad).is_none());
            }
        }
        _ => {}
    }
}

/// Flips `mask` in the octet at `i` modulo the length of `bytes`.
pub(super) fn flip(bytes: &mut [u8], i: usize, mask: u8) {
    let n = bytes.len();
    bytes[i % n] ^= mask;
}

/// The whole exchange with the library's client, which derives `pi` from
/// the password.
fn library_client(
    input: &mut Input<'_>,
    s: &Setup,
    server: &Server,
    provider: &'static CryptoProvider,
) {
    let mut text = || String::from_utf8_lossy(input.short_field()).into_owned();
    let (user, password, stored_password) = (text(), text(), text());
    let stored =
        StoredCredentials::derive(provider, server.space(), &s.target, &user, &stored_password);
    let client = Client::new(provider, s.target.clone(), &user, &password);
    let (stored, client) = match (stored, client) {
        (Ok(stored), Ok(client)) => (stored, client),
        (stored, client) => {
            for e in [stored.err(), client.err()].into_iter().flatten() {
                assert!(matches!(e, Error::InvalidUsername | Error::InvalidPassword));
            }
            return;
        }
    };
    let same = OpaqueString.compare(&password, &stored_password) == Ok(true);
    let init = server.init(Reason::Initial).to_challenge().unwrap();
    let Ok(MutualChallenge::Init(init)) = wire_challenge(&init, &Limits::DEFAULT) else {
        panic!("not a 401-INIT");
    };
    let (kex_c1, kex) = client.key_exchange(&init.space).unwrap();
    let Ok(MutualCredentials::KexC1(kex_c1)) =
        wire_credentials(&kex_c1.to_credentials().unwrap(), &wide())
    else {
        panic!("not a req-KEX-C1");
    };
    assert_eq!(kex_c1.user, client.username());
    let (kex_s1, mut session) = server.key_exchange(&kex_c1, Some(&stored)).unwrap();
    let Ok(MutualChallenge::KexS1(kex_s1)) =
        wire_challenge(&kex_s1.to_challenge().unwrap(), &wide())
    else {
        panic!("not a 401-KEX-S1");
    };
    let mut client_session = kex.finish(&kex_s1).unwrap();
    assert_eq!(client_session.sid(), session.sid());
    for nc in 1..=3u64 {
        let request = client_session.request();
        if nc > s.config.nc_max {
            assert_eq!(request.err(), Some(Error::NonceExhausted));
            return;
        }
        let (vfy_c, pending) = request.unwrap();
        assert_eq!(pending.nc(), nc);
        let written = vfy_c.to_credentials().unwrap();
        let read = wire_credentials(&written, &wide());
        assert_eq!(read, Ok(MutualCredentials::VfyC(vfy_c.clone())));
        let result = server.verify(&mut session, &vfy_c);
        let Ok(vfy_s) = result else {
            assert!(!same);
            assert_eq!(result.err(), Some(Error::AuthFailed));
            return;
        };
        assert!(same);
        let mut forged = vfy_s.clone();
        flip(&mut forged.vks, usize::from(s.tamper), 1);
        assert_eq!(pending.verify(&forged), Err(Error::InvalidServerVerifier));
        let mut forged = vfy_s.clone();
        forged.sid = Sid::from_bytes(vec![0xff; 65]).unwrap();
        assert_eq!(pending.verify(&forged), Err(Error::SidMismatch));
        assert_eq!(pending.verify(&vfy_s), Ok(()));
    }
}

/// Seeds: exchanges with each validation method and scope, small windows
/// and `nc-max`, wrong `pi`, changed elements, P-521, and the library's
/// client.
pub(super) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    // (validation, scope, nc-max, nc-window, sid length, flags, tamper,
    // program)
    let ok = &[0u8, 0, 1, 8, 0, 0, 16, 0, 5, 0, 0, 0, 1][..];
    let mixed = &[0, 0, 0, 12, 0, 1, 20, 0, 3, 7, 0, 0, 26, 0, 0, 0, 0, 0][..];
    let old = &[24, 0, 1, 0, 0, 0, 8, 0, 0, 16, 0, 0][..];
    for (validation, scope, nc_max, window, sid_len, flags, tamper, program) in [
        (0u8, 0u8, 1000u16, 4u16, 16u8, 0u8, 0u16, ok),
        (2, 1, 100, 128, 8, 2, 1, mixed),
        (0, 2, 2, 1, 1, 1, 2, &[0, 0, 0, 0, 0, 0]),
        (0, 3, 5, 64, 64, 4, 16, old),
        (0, 0, 0, 4, 16, 0, 0, &[]),
        (3, 1, 9, 8, 16, 0, 0, &[0, 0, 0]),
        (0, 1, 9, 4097, 16, 0, 0, &[0, 0, 0]),
        (0, 1, 9, 8, 65, 0, 0, &[0, 0, 0, 0, 0, 1]),
        (0, 1, 2, 8, 16, 0x3f, 0, &[]),
        (0, 1, 2, 8, 16, 0x7f, 1, &[]),
    ] {
        let mut seed = vec![2, 0, 1];
        seed.extend_from_slice(&8080u16.to_be_bytes());
        seed.push(validation);
        put_short_field(&mut seed, b"binding");
        if validation >= 2 {
            seed.push(if validation == 2 { 0 } else { 2 });
        }
        seed.push(scope);
        put_short_field(&mut seed, b"realm@example.com");
        seed.extend_from_slice(&nc_max.to_be_bytes());
        seed.extend_from_slice(&window.to_be_bytes());
        seed.push(sid_len);
        seed.extend_from_slice(&300u32.to_be_bytes());
        seed.push(1);
        put_short_field(&mut seed, "/ /\u{e9}".as_bytes());
        seed.push(flags);
        seed.extend_from_slice(&tamper.to_be_bytes());
        if flags & 0x3f == 0x3f {
            put_short_field(&mut seed, b"alice");
            put_short_field(&mut seed, b"pencil");
            put_short_field(
                &mut seed,
                if flags & 0x40 != 0 {
                    b"Pencil"
                } else {
                    b"pencil"
                },
            );
        } else {
            put_short_field(&mut seed, "J\u{e4}s\u{f8}n".as_bytes());
            // `pi` and the client's key share.
            seed.extend_from_slice(&[1, 2]);
            put_short_field(&mut seed, if tamper == 1 { &[3, 9] } else { &[] });
            seed.extend_from_slice(program);
        }
        seeds.push(seed);
    }
    seeds
}
