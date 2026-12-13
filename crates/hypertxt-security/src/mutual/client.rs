//! The client side of Mutual authentication (RFC 8120 §10).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

use super::kam::{self, VKC, VKS};
use super::{
    AuthRealm, AuthScope, Error, KexC1, KexS1, Sid, Target, VfyC, VfyS, enforce_password,
    enforce_username,
};
use crate::crypto::pake::KamSecret;
use crate::crypto::{CryptoProvider, Output, constant_time_eq};

/// A client with a username and password for one server.
///
/// The password is kept, prepared, in a buffer cleared when dropped; the
/// `Debug` output shows neither the password nor anything derived from
/// it.
pub struct Client {
    provider: &'static CryptoProvider,
    target: Target,
    username: String,
    password: Zeroizing<String>,
}

impl Client {
    /// A client of `target` with `username` and `password`, prepared with
    /// the UsernameCasePreserved and OpaqueString profiles (RFC 8120 §9).
    /// Fails with [`Error::InvalidUsername`] or [`Error::InvalidPassword`]
    /// when they do not conform.
    pub fn new(
        provider: &'static CryptoProvider,
        target: Target,
        username: &str,
        password: &str,
    ) -> Result<Self, Error> {
        Ok(Self {
            provider,
            target,
            username: enforce_username(username)?,
            password: enforce_password(password)?,
        })
    }

    /// The prepared username.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The server.
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// Starts a key exchange for `space`, from a 401-INIT or 401-STALE (or
    /// directly, when the client knows the realm, RFC 8120 §2.3): returns
    /// the req-KEX-C1 to send and the state to keep for the 401-KEX-S1.
    ///
    /// Checks the challenge as §5 and §7 ask: the scope must cover the
    /// [`Target`] ([`Error::ScopeMismatch`]) and the validation method
    /// must be usable ([`Error::ValidationUnavailable`]). Fails with
    /// [`Error::UnsupportedAlgorithm`] when the provider lacks the
    /// algorithm's group or hash.
    pub fn key_exchange(&self, space: &AuthRealm) -> Result<(KexC1, ClientKex), Error> {
        let default;
        let scope = match &space.auth_scope {
            Some(scope) => {
                if !AuthScope::parse(scope)?.covers(&self.target) {
                    return Err(Error::ScopeMismatch);
                }
                scope.as_str()
            }
            None => {
                default = self.target.default_scope();
                default.as_str()
            }
        };
        let vh = self.target.vh(space.validation)?;
        let (group, hash) = kam::primitives(self.provider, space.algorithm)?;
        let pi = kam::pi(
            hash,
            space.algorithm,
            scope,
            &space.realm,
            &self.username,
            &self.password,
        )?;
        let (s_c1, kc1) = group.client_share(self.provider.random)?;
        let message = KexC1 {
            space: space.clone(),
            user: self.username.clone(),
            kc1: kc1.clone(),
        };
        let state = ClientKex {
            provider: self.provider,
            target: self.target.clone(),
            space: space.clone(),
            vh,
            pi,
            s_c1,
            kc1,
        };
        Ok((message, state))
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("target", &self.target)
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// A client between req-KEX-C1 and 401-KEX-S1: it holds the secret
/// exponent `S_c1` and the password-derived `pi`, cleared when dropped.
pub struct ClientKex {
    provider: &'static CryptoProvider,
    target: Target,
    space: AuthRealm,
    vh: Vec<u8>,
    pi: Output,
    s_c1: KamSecret,
    kc1: Vec<u8>,
}

impl ClientKex {
    /// The realm of the exchange.
    pub fn space(&self) -> &AuthRealm {
        &self.space
    }

    /// Takes the 401-KEX-S1 and computes the session secret.
    ///
    /// Fails with [`Error::RealmMismatch`] when the message names another
    /// realm, with [`Error::InvalidElement`] when `ks1` is not an element
    /// of the group (RFC 8121 §3: the client must check it), and with
    /// [`Error::Malformed`] for an `nc-max` of 0, which leaves no nonce
    /// number to use.
    pub fn finish(self, message: &KexS1) -> Result<ClientSession, Error> {
        if message.space != self.space {
            return Err(Error::RealmMismatch);
        }
        if message.nc_max == 0 {
            return Err(Error::Malformed);
        }
        let (group, hash) = kam::primitives(self.provider, self.space.algorithm)?;
        let t1 = kam::t1(hash, &self.kc1);
        let t2 = kam::t2(hash, &self.kc1, &message.ks1);
        let z = group.client_secret(
            &self.s_c1,
            self.pi.as_bytes(),
            t1.as_bytes(),
            t2.as_bytes(),
            &message.ks1,
        )?;
        Ok(ClientSession {
            provider: self.provider,
            target: self.target,
            space: self.space,
            vh: self.vh,
            sid: message.sid.clone(),
            kc1: self.kc1,
            ks1: message.ks1.clone(),
            z,
            nc_max: message.nc_max,
            next_nc: 1,
            time: message.time,
            path: message.path.clone(),
        })
    }
}

impl fmt::Debug for ClientKex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientKex")
            .field("space", &self.space)
            .finish_non_exhaustive()
    }
}

/// An established client session: the session secret `z` (cleared when
/// dropped) and the next nonce number.
///
/// RFC 8120 §10.1: when any `401` answers a req-VFY-C, the caller drops
/// the session; on a 401-STALE it starts one new key exchange.
pub struct ClientSession {
    provider: &'static CryptoProvider,
    target: Target,
    space: AuthRealm,
    vh: Vec<u8>,
    sid: Sid,
    kc1: Vec<u8>,
    ks1: Vec<u8>,
    z: KamSecret,
    nc_max: u64,
    next_nc: u64,
    time: u64,
    path: Option<String>,
}

impl ClientSession {
    /// The realm of the session.
    pub fn space(&self) -> &AuthRealm {
        &self.space
    }

    /// The session identifier.
    pub fn sid(&self) -> &Sid {
        &self.sid
    }

    /// How long, in seconds, the server suggested reusing the session.
    pub fn time(&self) -> u64 {
        self.time
    }

    /// The `path` of the 401-KEX-S1: the URIs the realm likely covers.
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// The server of the session: sessions are local to one scheme, host
    /// and port (RFC 8120 §6).
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// Whether the `path` of the 401-KEX-S1 covers `path`, the path of a
    /// request to the session's [`target`](Self::target) (anything from
    /// a `?` or `#` on is ignored), so that the client may send that
    /// request with a req-VFY-C of this session before any challenge
    /// (RFC 8120 §2.3, case B; §10.2, steps 1 to 3).
    ///
    /// An element of `path` (§4.3, the format of Digest's `domain`) is an
    /// absolute path, or an absolute URI whose scheme, host and port are
    /// the target's; others are ignored, including those outside the
    /// target that the `auth-scope` would allow, since a session serves
    /// one server only, and elements with a query or fragment. An element
    /// covers a path that it is a prefix of segment by segment: `/api`
    /// covers `/api` and `/api/x` but not `/apis`, and `/api/` covers
    /// `/api/x`. Comparisons are octet by octet (percent-encodings are
    /// not decoded), and a path with a `.` or `..` segment, which the
    /// server may resolve elsewhere, is covered by nothing. Without
    /// `path`, nothing is covered.
    pub fn covers(&self, path: &str) -> bool {
        let Some(list) = &self.path else {
            return false;
        };
        let path = path.split(['?', '#']).next().unwrap_or_default();
        if !path.starts_with('/') || has_dot_segment(path) {
            return false;
        }
        list.split_ascii_whitespace()
            .filter_map(|element| self.target.path_of(element))
            .any(|prefix| {
                path.strip_prefix(prefix).is_some_and(|rest| {
                    rest.is_empty() || prefix.ends_with('/') || rest.starts_with('/')
                })
            })
    }

    /// Builds the req-VFY-C of the next request, with a new nonce number,
    /// and the state that checks its 200-VFY-S. Fails with
    /// [`Error::NonceExhausted`] past `nc-max`: a new key exchange is
    /// needed.
    pub fn request(&mut self) -> Result<(VfyC, PendingVfy), Error> {
        let nc = self.next_nc;
        // `u64::MAX` is never sent, so that the count cannot wrap or repeat.
        if nc > self.nc_max || nc == u64::MAX {
            return Err(Error::NonceExhausted);
        }
        let (_, hash) = kam::primitives(self.provider, self.space.algorithm)?;
        let z = self.z.as_bytes();
        let vkc = kam::verifier(hash, VKC, &self.kc1, &self.ks1, z, nc, &self.vh);
        let vks = kam::verifier(hash, VKS, &self.kc1, &self.ks1, z, nc, &self.vh);
        self.next_nc = nc.saturating_add(1);
        let message = VfyC {
            space: self.space.clone(),
            sid: self.sid.clone(),
            nc,
            vkc: vkc.as_bytes().to_vec(),
        };
        let pending = PendingVfy {
            algorithm: self.space.algorithm,
            sid: self.sid.clone(),
            nc,
            vks,
        };
        Ok((message, pending))
    }
}

impl fmt::Debug for ClientSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientSession")
            .field("target", &self.target)
            .field("space", &self.space)
            .field("sid", &self.sid)
            .field("next_nc", &self.next_nc)
            .finish_non_exhaustive()
    }
}

/// Whether `path` has a `.` or `..` segment, percent-encoded or not.
fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(|segment| {
        let segment = segment.to_ascii_lowercase().replace("%2e", ".");
        segment == "." || segment == ".."
    })
}

/// A req-VFY-C waiting for its 200-VFY-S.
pub struct PendingVfy {
    algorithm: super::Algorithm,
    sid: Sid,
    nc: u64,
    vks: Output,
}

impl PendingVfy {
    /// The nonce number of the request.
    pub fn nc(&self) -> u64 {
        self.nc
    }

    /// Checks the 200-VFY-S of the request, in constant time: only then
    /// has the server proved that it holds the user's credential, and only
    /// then may the client use the response (RFC 8120 §2.2, §10.1,
    /// §17.5).
    ///
    /// Fails with [`Error::SidMismatch`] for another session and with
    /// [`Error::InvalidServerVerifier`] for a wrong `vks`. A response to a
    /// req-VFY-C without `Authentication-Info` is as invalid.
    pub fn verify(&self, message: &VfyS) -> Result<(), Error> {
        if message.sid != self.sid {
            return Err(Error::SidMismatch);
        }
        let expected = self.vks.as_bytes();
        if !constant_time_eq(&message.vks, expected) || !message.matches(self.algorithm) {
            return Err(Error::InvalidServerVerifier);
        }
        Ok(())
    }
}

impl fmt::Debug for PendingVfy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingVfy")
            .field("sid", &self.sid)
            .field("nc", &self.nc)
            .finish_non_exhaustive()
    }
}
