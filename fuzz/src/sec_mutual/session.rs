//! The session mode of `sec_mutual_exchange`, and the requests on a
//! session that the exchange mode also runs.
//!
//! A server session that has authenticated a client is kept per
//! `nc-window` and `nc-max` (computed once: building it takes the group
//! operations of a whole exchange), and each input runs a program of up
//! to 16 requests on a copy of it: fresh, repeated, old or out-of-range
//! `nc`, changed `vkc`, a `vkc` for another `nc`, another `sid` or realm,
//! and deactivation. The answers and session states are those of RFC 8120
//! §11, checked against a model of the nonce window (RFC 8120 §6): the
//! largest `nc` received and every `nc` accepted, which the server's
//! bitmap of `nc-window` bits must agree with.
//!
//! The input: the `nc-window` (1 to 4096), an `nc-max` selector, then the
//! program, one operation and a 16-bit argument per request.

use std::collections::BTreeSet;
use std::rc::Rc;

use super::exchange::{VKC, VKS, flip, vfy_c, wide};
use super::oracle::{self, t1_t2, verifier};
use super::wire_credentials;
use crate::input::Input;
use whitetext_security::mutual::{
    Algorithm, AuthRealm, Error, MutualCredentials, Server, ServerConfig, ServerSession,
    SessionState, Sid, StoredCredentials, Target, Validation, VfyS,
};

/// The `nc-max` values a session mode input chooses from.
const NC_MAX: [u64; 4] = [3, 200, 70_000, (1 << 31) - 1];

/// A server and a session it authenticated with `nc` 1, and what the
/// client derived.
struct Entry {
    server: Server,
    session: ServerSession,
    kc1: Vec<u8>,
    ks1: Vec<u8>,
    z: Vec<u8>,
}

const VH: &[u8] = b"http://example.com:80";

fn entry(window: u32, nc_max: u64) -> Rc<Entry> {
    let algorithm = Algorithm::IsoKam3EcP256Sha256;
    let fixed = oracle::fixed(algorithm);
    oracle::cached(&format!("{window}|{nc_max}"), |provider| {
        let target = Target::new("http", "example.com", 80).unwrap();
        let space = AuthRealm::new(algorithm, Validation::Host, b"realm");
        let mut config = ServerConfig::new(space);
        config.nc_window = window;
        config.nc_max = nc_max;
        let server = Server::new(provider, target, config).unwrap();
        let stored = StoredCredentials::from_bytes(provider, algorithm, &fixed.js[0]).unwrap();
        let (s_c1, kc1) = &fixed.shares[0];
        let message = super::exchange::kex_c1(server.space(), "alice", kc1);
        let (kex_s1, mut session) = server.key_exchange(&message, Some(&stored)).unwrap();
        let group = provider.kam_group(algorithm.group()).unwrap();
        let hash = provider.hash(algorithm.hash()).unwrap();
        let (t1, t2) = t1_t2(hash, kc1, &kex_s1.ks1);
        let z = group
            .client_secret(s_c1, &fixed.pis[0], &t1, &t2, &kex_s1.ks1)
            .unwrap();
        let z = z.as_bytes().to_vec();
        let vkc = verifier(hash, VKC, kc1, &kex_s1.ks1, &z, 1, VH);
        let message = vfy_c(server.space(), session.sid(), 1, vkc);
        server.verify(&mut session, &message).unwrap();
        Entry {
            server,
            session,
            kc1: kc1.clone(),
            ks1: kex_s1.ks1,
            z,
        }
    })
}

pub(super) fn session(input: &mut Input<'_>) {
    let window = u32::from(input.u16() % 4096) + 1;
    let nc_max = *input.pick(&NC_MAX);
    let entry = entry(window, nc_max);
    let hash = whitetext_security::crypto::rustcrypto::provider()
        .hash(Algorithm::IsoKam3EcP256Sha256.hash())
        .unwrap();
    let vk = |tag: u8, nc: u64| verifier(hash, tag, &entry.kc1, &entry.ks1, &entry.z, nc, VH);
    let mut run = Run {
        server: &entry.server,
        session: entry.session.clone(),
        model: Model::Authenticated {
            largest: 1,
            seen: BTreeSet::from([1]),
        },
        right: true,
        nc_max,
        window: u64::from(window),
        vk: &vk,
        space: entry.server.space(),
    };
    assert_eq!(run.session.state(), SessionState::Authenticated);
    run.program(input);
}

/// The server session as RFC 8120 §11 describes it.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Model {
    KeyExchanging,
    Authenticated { largest: u64, seen: BTreeSet<u64> },
    Rejected,
    Inactive,
}

impl Model {
    fn state(&self) -> SessionState {
        match self {
            Self::KeyExchanging => SessionState::KeyExchanging,
            Self::Authenticated { .. } => SessionState::Authenticated,
            Self::Rejected => SessionState::Rejected,
            Self::Inactive => SessionState::Inactive,
        }
    }
}

pub(super) struct Run<'a> {
    pub(super) server: &'a Server,
    pub(super) session: ServerSession,
    pub(super) model: Model,
    /// Whether the client holds the right `pi`.
    pub(super) right: bool,
    pub(super) nc_max: u64,
    pub(super) window: u64,
    pub(super) vk: &'a dyn Fn(u8, u64) -> Vec<u8>,
    pub(super) space: &'a AuthRealm,
}

impl Run<'_> {
    /// The answer to a req-VFY-C with `nc` and a `vkc` that is right or
    /// not, and the model after it.
    fn expect(&mut self, nc: u64, valid: bool) -> Result<(), Error> {
        let (result, next) = match &self.model {
            Model::Inactive => (Err(Error::StaleSession), Model::Inactive),
            Model::Rejected => (Err(Error::AuthFailed), Model::Rejected),
            _ if nc > self.nc_max => (Err(Error::StaleSession), Model::Inactive),
            Model::Authenticated { largest, seen }
                if nc <= *largest && (*largest - nc >= self.window || seen.contains(&nc)) =>
            {
                (Err(Error::StaleSession), Model::Inactive)
            }
            Model::KeyExchanging if !valid => (Err(Error::AuthFailed), Model::Rejected),
            Model::KeyExchanging => {
                let seen = BTreeSet::from([nc]);
                (Ok(()), Model::Authenticated { largest: nc, seen })
            }
            model @ Model::Authenticated { .. } if !valid => {
                (Err(Error::AuthFailed), model.clone())
            }
            Model::Authenticated { largest, seen } => {
                let mut seen = seen.clone();
                seen.insert(nc);
                let largest = nc.max(*largest);
                (Ok(()), Model::Authenticated { largest, seen })
            }
        };
        self.model = next;
        result
    }

    /// Runs up to 16 requests from the input.
    pub(super) fn program(&mut self, input: &mut Input<'_>) {
        for _ in 0..16 {
            if input.is_empty() {
                break;
            }
            let op = input.byte();
            let arg = u64::from(input.u16());
            let largest = match &self.model {
                Model::Authenticated { largest, .. } => *largest,
                _ => 0,
            };
            let nc = match (op >> 3) % 4 {
                0 => largest + 1 + arg % 4,
                1 => largest.saturating_sub(arg % (self.window + 2)),
                2 => arg,
                _ => self.nc_max.saturating_add(arg % 3),
            };
            let sid = self.session.sid().clone();
            match op % 8 {
                // A `vkc` for another `nc`.
                4 => self.request(&sid, nc, (self.vk)(VKC, nc ^ 1), false),
                // A changed `vkc`.
                5 => {
                    let mut vkc = (self.vk)(VKC, nc);
                    flip(&mut vkc, usize::from(op), 0x80);
                    self.request(&sid, nc, vkc, false);
                }
                // Another `sid`: the session is not touched.
                6 => {
                    let mut other = sid.as_bytes().to_vec();
                    other[0] ^= 1;
                    let other = Sid::from_bytes(other).unwrap();
                    let message = vfy_c(self.space, &other, nc, (self.vk)(VKC, nc));
                    let result = self.server.verify(&mut self.session, &message);
                    assert_eq!(result.err(), Some(Error::StaleSession));
                    // Another realm: refused, the session not touched.
                    let mut message = vfy_c(self.space, &sid, nc, (self.vk)(VKC, nc));
                    message.space.realm.push(b'x');
                    let result = self.server.verify(&mut self.session, &message);
                    assert_eq!(result.err(), Some(Error::RealmMismatch));
                }
                7 if arg % 16 == 0 => {
                    self.session.deactivate();
                    self.model = Model::Inactive;
                }
                _ => self.request(&sid, nc, (self.vk)(VKC, nc), self.right),
            }
            assert_eq!(self.session.state(), self.model.state());
        }
    }

    fn request(&mut self, sid: &Sid, nc: u64, vkc: Vec<u8>, valid: bool) {
        let message = vfy_c(self.space, sid, nc, vkc);
        let written = message.to_credentials().unwrap();
        let read = wire_credentials(&written, &wide());
        assert_eq!(read, Ok(MutualCredentials::VfyC(message.clone())));
        let result = self.server.verify(&mut self.session, &message);
        let expected = self.expect(nc, valid);
        assert_eq!(result.as_ref().map(|_| ()).map_err(Clone::clone), expected);
        if let Ok(vfy_s) = result {
            assert_eq!(&vfy_s.sid, sid);
            assert_eq!(vfy_s.vks, (self.vk)(VKS, nc));
            let value = vfy_s.to_header_value().unwrap();
            assert_eq!(VfyS::parse(value.as_bytes(), &wide()), Ok(vfy_s));
        }
    }
}

/// Seeds: programs around the edges of the window (64-bit words, its
/// size), repeated and old numbers, `nc-max`, changed requests and
/// deactivation.
pub(super) fn seeds() -> Vec<Vec<u8>> {
    let valid_at = |nc: u16| [16u8, (nc >> 8) as u8, nc as u8];
    let mut seeds = Vec::new();
    for (window, nc_max, program) in [
        (63u16, 3u8, vec![valid_at(100), valid_at(37), valid_at(36)]),
        (
            64,
            3,
            vec![valid_at(200), valid_at(136), valid_at(136), valid_at(201)],
        ),
        (0, 0, vec![[0, 0, 0], [0, 0, 0], [0, 0, 1], [8, 0, 1]]),
        (4095, 0, vec![valid_at(3), valid_at(4), [24, 0, 0]]),
        (
            127,
            1,
            vec![
                [4, 0, 0],
                [5, 0, 0],
                [6, 0, 0],
                [0, 0, 0],
                [7, 0, 0],
                [0, 0, 0],
            ],
        ),
        (
            200,
            2,
            vec![
                valid_at(1000),
                valid_at(900),
                valid_at(801),
                valid_at(800),
                [8, 0, 3],
            ],
        ),
    ] {
        let mut seed = vec![0];
        seed.extend_from_slice(&window.to_be_bytes());
        seed.push(nc_max);
        seed.extend(program.concat());
        seeds.push(seed);
    }
    seeds
}
