//! The server side of Mutual authentication (RFC 8120 §11).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::kam::{self, VKC, VKS};
use super::value::{checked_string, string_param};
use super::window::{MAX_NC_WINDOW, NcWindow};
use super::{
    Algorithm, AuthRealm, AuthScope, Error, Init, KexC1, KexS1, Limits, Reason, Sid, Target, VfyC,
    VfyS, enforce_password, enforce_username,
};
use crate::crypto::pake::KamSecret;
use crate::crypto::{CryptoProvider, constant_time_eq};

/// The server-side credential of a user: `J(pi)` (RFC 8120 §12, RFC 8121
/// §3), from which the password cannot be computed directly, so that a
/// server need not keep the password (RFC 8120 §17.5).
///
/// `J` is still secret: whoever holds it can run an offline dictionary
/// attack on the password (§17.2). It is cleared when dropped and never
/// shown by `Debug`. It is bound to the algorithm, the authentication
/// scope, the realm and the username: changing any of them needs the
/// password again.
#[derive(Clone)]
pub struct StoredCredentials {
    algorithm: Algorithm,
    j: KamSecret,
}

impl StoredCredentials {
    /// Derives the credential of `username` and `password` for `space`,
    /// as registered at `target` (whose host is the scope when `space`
    /// has no `auth-scope`), after the PRECIS preparation of RFC 8120 §9.
    ///
    /// Fails with [`Error::InvalidUsername`] or [`Error::InvalidPassword`]
    /// when they do not conform, and with [`Error::UnsupportedAlgorithm`]
    /// when the provider lacks the algorithm.
    pub fn derive(
        provider: &CryptoProvider,
        space: &AuthRealm,
        target: &Target,
        username: &str,
        password: &str,
    ) -> Result<Self, Error> {
        let username = enforce_username(username)?;
        let password = enforce_password(password)?;
        let default;
        let scope = match space.auth_scope.as_deref() {
            Some(scope) => scope,
            None => {
                default = target.default_scope();
                default.as_str()
            }
        };
        let (group, hash) = kam::primitives(provider, space.algorithm)?;
        let pi = kam::pi(
            hash,
            space.algorithm,
            scope,
            &space.realm,
            &username,
            &password,
        )?;
        Ok(Self {
            algorithm: space.algorithm,
            j: KamSecret::new(group.password_element(pi.as_bytes())?),
        })
    }

    /// A credential stored earlier ([`as_bytes`](Self::as_bytes)), checked
    /// to be an element of the algorithm's group.
    pub fn from_bytes(
        provider: &CryptoProvider,
        algorithm: Algorithm,
        j: &[u8],
    ) -> Result<Self, Error> {
        let (group, _) = kam::primitives(provider, algorithm)?;
        group.check_element(j)?;
        Ok(Self {
            algorithm,
            j: KamSecret::new(j.to_vec()),
        })
    }

    /// The algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The octets of `J(pi)`, to store.
    pub fn as_bytes(&self) -> &[u8] {
        self.j.as_bytes()
    }
}

impl fmt::Debug for StoredCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCredentials")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// The settings of a [`Server`] for one realm.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerConfig {
    /// The realm. A [`Server`] sends `auth-scope` even when this has none
    /// (it uses the host then), so that clients do not have to guess
    /// between the defaults of RFC 8120 §4.1 and §5.
    pub space: AuthRealm,
    /// `nc-max`: the largest nonce number accepted; 2^31 - 1 by default.
    pub nc_max: u64,
    /// `nc-window`: the nonce numbers below the largest one received that
    /// are still accepted; 128 by default (RFC 8120 §4.3 recommends at
    /// least 128), at most [`MAX_NC_WINDOW`].
    pub nc_window: u32,
    /// `time`: the seconds a client may reuse a session; 300 by default
    /// (§4.3 recommends at least 60). The caller expires sessions.
    pub time: u64,
    /// `path`: the space-separated URIs the realm covers, if any.
    pub path: Option<String>,
    /// The octets of a session identifier: 16 by default (128 bits, §4.3
    /// asks for at least 80).
    pub sid_len: usize,
}

impl ServerConfig {
    /// The default settings for `space`.
    pub fn new(space: AuthRealm) -> Self {
        Self {
            space,
            nc_max: (1 << 31) - 1,
            nc_window: 128,
            time: 300,
            path: None,
            sid_len: 16,
        }
    }
}

/// A server of one realm: it builds the 401 challenges, answers
/// req-KEX-C1 and verifies req-VFY-C. The caller keeps the sessions it
/// returns in a table under their `sid` (RFC 8120 §11), bounds that table
/// and the number of pending key exchanges (§17.3), and limits the
/// password trials (§17.3.1).
#[derive(Clone)]
pub struct Server {
    provider: &'static CryptoProvider,
    target: Target,
    config: ServerConfig,
    vh: Vec<u8>,
    /// The random credential of fake sessions, drawn once so that a fake
    /// key exchange costs what a real one does.
    decoy: KamSecret,
}

impl Server {
    /// A server for `config.space` at `target`.
    ///
    /// Fails with [`Error::UnsupportedAlgorithm`] when the provider lacks
    /// the algorithm, with [`Error::ValidationUnavailable`] for a TLS
    /// validation method without channel binding data, with
    /// [`Error::ScopeMismatch`] for a scope that does not cover `target`,
    /// with [`Error::Malformed`] for an `nc-window` of 0 or above
    /// [`MAX_NC_WINDOW`], an `nc-max` of 0, a `sid_len` of 0 or a `path`
    /// with a control character (which no URI holds) or a leading byte
    /// order mark (which clients refuse), and with
    /// [`Error::TooLong`] for a `path` longer, as sent, than the default
    /// [`Limits`] let clients accept (2048 octets).
    pub fn new(
        provider: &'static CryptoProvider,
        target: Target,
        mut config: ServerConfig,
    ) -> Result<Self, Error> {
        let (group, _) = kam::primitives(provider, config.space.algorithm)?;
        let vh = target.vh(config.space.validation)?;
        match &config.space.auth_scope {
            Some(scope) if !AuthScope::parse(scope)?.covers(&target) => {
                return Err(Error::ScopeMismatch);
            }
            Some(_) => {}
            None => config.space.auth_scope = Some(target.default_scope()),
        }
        if config.nc_window == 0
            || config.nc_window > MAX_NC_WINDOW
            || config.nc_max == 0
            || config.sid_len == 0
        {
            return Err(Error::Malformed);
        }
        if let Some(path) = &config.path {
            // URIs hold no control characters, which clients would only
            // read in the RFC 8187 syntax.
            if path.chars().any(char::is_control) {
                return Err(Error::Malformed);
            }
            checked_string(path)?;
            if string_param("path", path)?.value().len() > Limits::DEFAULT.max_string_len {
                return Err(Error::TooLong);
            }
        }
        let decoy = KamSecret::new(group.client_share(provider.random)?.1);
        Ok(Self {
            provider,
            target,
            config,
            vh,
            decoy,
        })
    }

    /// The realm, with the `auth-scope` the server sends.
    pub fn space(&self) -> &AuthRealm {
        &self.config.space
    }

    /// The server.
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// A 401-INIT (or 401-STALE, for [`Reason::StaleSession`]); with
    /// [`Reason::Initial`], also the challenge of an
    /// `Optional-WWW-Authenticate` (RFC 8053 §3).
    pub fn init(&self, reason: Reason) -> Init {
        Init::new(self.config.space.clone(), reason)
    }

    /// Answers a req-KEX-C1 with a 401-KEX-S1 and the session to keep
    /// under its `sid`, in the "key exchanging" state.
    ///
    /// `stored` is the credential of [`KexC1::user`], or `None` when the
    /// user is unknown: the server then answers with a fake session
    /// computed from a random credential drawn when the server was made,
    /// so that neither the response nor the work tells, and the req-VFY-C
    /// fails (RFC 8120 §11, Note 2).
    ///
    /// Fails with [`Error::RealmMismatch`] when the message names another
    /// realm, or `stored` another algorithm, and with
    /// [`Error::InvalidElement`] when `kc1` is not an element of the group
    /// or the exchange gives no valid `K_s1` (RFC 8121 §3): the caller
    /// answers 401-INIT with the reason of the error.
    pub fn key_exchange(
        &self,
        message: &KexC1,
        stored: Option<&StoredCredentials>,
    ) -> Result<(KexS1, ServerSession), Error> {
        if message.space != self.config.space {
            return Err(Error::RealmMismatch);
        }
        let algorithm = self.config.space.algorithm;
        let (group, hash) = kam::primitives(self.provider, algorithm)?;
        group.check_element(&message.kc1)?;
        let (j, fake) = match stored {
            Some(stored) if stored.algorithm == algorithm => (stored.as_bytes(), false),
            // A credential for another algorithm is answered like an
            // unknown user, so that the error does not tell which users
            // exist (RFC 8120 §11, Note 2).
            Some(_) | None => (self.decoy.as_bytes(), true),
        };
        let t1 = kam::t1(hash, &message.kc1);
        let random = self.provider.random;
        let (s_s1, ks1) = group.server_share(random, j, &message.kc1, t1.as_bytes())?;
        let sid = Sid::random(self.provider, self.config.sid_len)?;
        let reply = KexS1 {
            space: self.config.space.clone(),
            sid: sid.clone(),
            ks1: ks1.clone(),
            nc_max: self.config.nc_max,
            nc_window: u64::from(self.config.nc_window),
            time: self.config.time,
            path: self.config.path.clone(),
        };
        let session = ServerSession {
            sid,
            user: message.user.clone(),
            fake,
            kc1: message.kc1.clone(),
            ks1,
            state: State::KeyExchanging { s_s1 },
        };
        Ok((reply, session))
    }

    /// Verifies a req-VFY-C against the session found under its `sid`,
    /// and returns the 200-VFY-S to send with the response.
    ///
    /// Following RFC 8120 §11, it fails with:
    ///
    /// - [`Error::RealmMismatch`] when the message names another realm
    ///   (answer 401-INIT);
    /// - [`Error::StaleSession`] when the session is inactive, another
    ///   session's, or the nonce number is above `nc-max`, at or below the
    ///   window, or repeated; the session becomes inactive (answer
    ///   401-STALE, and drop it);
    /// - [`Error::AuthFailed`] when the session is fake or rejected, or
    ///   the verifier is wrong; a session in the "key exchanging" state
    ///   becomes rejected, an authenticated one stays as it was (answer
    ///   401-INIT).
    ///
    /// The verifier is compared in constant time, and `vks` is computed
    /// only once `vkc` checked out (RFC 8121 §5.1).
    pub fn verify(&self, session: &mut ServerSession, message: &VfyC) -> Result<VfyS, Error> {
        if message.space != self.config.space {
            return Err(Error::RealmMismatch);
        }
        if message.sid != session.sid {
            return Err(Error::StaleSession);
        }
        let nc = message.nc;
        match &session.state {
            State::Inactive => return Err(Error::StaleSession),
            State::Rejected => return Err(Error::AuthFailed),
            _ if nc > self.config.nc_max => {
                session.state = State::Inactive;
                return Err(Error::StaleSession);
            }
            State::Authenticated { window, .. } if window.check(nc).is_err() => {
                session.state = State::Inactive;
                return Err(Error::StaleSession);
            }
            _ => {}
        }
        let algorithm = self.config.space.algorithm;
        let (group, hash) = kam::primitives(self.provider, algorithm)?;
        let z = match &session.state {
            State::KeyExchanging { s_s1 } => {
                let t2 = kam::t2(hash, &session.kc1, &session.ks1);
                match group.server_secret(s_s1, &session.kc1, t2.as_bytes()) {
                    Ok(z) => z,
                    Err(_) => {
                        session.state = State::Rejected;
                        return Err(Error::AuthFailed);
                    }
                }
            }
            State::Authenticated { z, .. } => z.clone(),
            State::Rejected | State::Inactive => return Err(Error::AuthFailed),
        };
        let expected = kam::verifier(
            hash,
            VKC,
            &session.kc1,
            &session.ks1,
            z.as_bytes(),
            nc,
            &self.vh,
        );
        let valid = constant_time_eq(&message.vkc, expected.as_bytes());
        if !valid || session.fake {
            if matches!(session.state, State::KeyExchanging { .. }) {
                session.state = State::Rejected;
            }
            return Err(Error::AuthFailed);
        }
        let vks = kam::verifier(
            hash,
            VKS,
            &session.kc1,
            &session.ks1,
            z.as_bytes(),
            nc,
            &self.vh,
        );
        match &mut session.state {
            State::Authenticated { window, .. } => window.record(nc),
            state => {
                let mut window = NcWindow::new(self.config.nc_window);
                window.record(nc);
                *state = State::Authenticated { z, window };
            }
        }
        Ok(VfyS::new(
            algorithm,
            session.sid.clone(),
            vks.as_bytes().to_vec(),
        ))
    }
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server")
            .field("target", &self.target)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// The state of a server session (RFC 8120 §11).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionState {
    /// After the 401-KEX-S1, before a valid req-VFY-C. Keep such sessions
    /// unless resources run out (§11).
    KeyExchanging,
    /// A req-VFY-C checked out.
    Authenticated,
    /// The first req-VFY-C failed; the session may be dropped.
    Rejected,
    /// The session is over; drop it.
    Inactive,
}

#[derive(Clone)]
enum State {
    KeyExchanging { s_s1: KamSecret },
    Authenticated { z: KamSecret, window: NcWindow },
    Rejected,
    Inactive,
}

/// A server session, to keep under its `sid` and the realm (sessions of
/// other realms are separate, RFC 8120 §6). Its secrets (`S_s1`, then the
/// session secret `z`) are cleared when dropped and never shown by
/// `Debug`.
#[derive(Clone)]
pub struct ServerSession {
    sid: Sid,
    user: String,
    fake: bool,
    kc1: Vec<u8>,
    ks1: Vec<u8>,
    state: State,
}

impl ServerSession {
    /// The session identifier.
    pub fn sid(&self) -> &Sid {
        &self.sid
    }

    /// The username of the req-KEX-C1, as received; once the session is
    /// [`SessionState::Authenticated`], the authenticated user.
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The state.
    pub fn state(&self) -> SessionState {
        match self.state {
            State::KeyExchanging { .. } => SessionState::KeyExchanging,
            State::Authenticated { .. } => SessionState::Authenticated,
            State::Rejected => SessionState::Rejected,
            State::Inactive => SessionState::Inactive,
        }
    }

    /// Ends the session, as a server may at any time for an authenticated
    /// or rejected one (§11): later requests get 401-STALE.
    pub fn deactivate(&mut self) {
        self.state = State::Inactive;
    }
}

impl fmt::Debug for ServerSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerSession")
            .field("sid", &self.sid)
            .field("user", &self.user)
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}
