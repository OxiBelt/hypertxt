//! A service that requires Mutual authentication (RFC 8120).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use hypertxt_core::{HeaderName, HeaderValue, Request, Response, ResponseHead, StatusCode};
use hypertxt_security::crypto::CryptoProvider;
use hypertxt_security::mutual::{
    self, KexC1, Limits, MutualCredentials, Reason, Server as MutualServer, ServerConfig,
    ServerSession, SessionState, Sid, StoredCredentials, Target, Validation, VfyC,
};

use super::Service;
use super::auth::{self, AuthenticatedService};
use crate::body::Body;

/// How many sessions the session store of a [`RequireMutual`] holds by
/// default: 4096.
pub const DEFAULT_MAX_MUTUAL_SESSIONS: usize = 4096;

/// The shortest default session lifetime, whatever the `time` of the
/// configuration: RFC 8120 §6 asks a server to accept at least one
/// req-VFY-C of a session.
const MIN_DEFAULT_LIFETIME: Duration = Duration::from_secs(60);

/// Wraps an [`AuthenticatedService`] so that only requests that Mutual
/// authentication (RFC 8120, with the KAM3 algorithms of RFC 8121)
/// verifies reach it, with the identity that the caller's lookup returned.
///
/// The wrapper drives a `mutual::Server` for one realm (its
/// `mutual::ServerConfig`: algorithm, `validation=host`, realm,
/// `auth-scope`, and the `nc-max`, `nc-window`, `time` and `path` it
/// announces) at one `mutual::Target`, the scheme, host and port that
/// clients reach it at, which the verifiers are bound to (§7). It answers:
///
/// - a request without `Authorization`, or with another scheme: 401-INIT,
///   `401 (Unauthorized)` with `WWW-Authenticate: Mutual …,
///   reason=initial`;
/// - a req-KEX-C1 (`kc1`): 401-KEX-S1, `401` with a new session's `sid`,
///   the server's key share and the session's parameters; the session
///   goes into the store;
/// - a req-VFY-C (`sid`, `nc`, `vkc`) of a stored session whose verifier
///   checks out: the service's response, with `Authentication-Info`
///   holding the server's verifier `vks`, computed only once `vkc`
///   checked out (RFC 8121 §5.1);
/// - a req-VFY-C of a session that the store does not hold (unknown,
///   expired, dropped for room, refused before), or whose `nc` was used
///   before, is above `nc-max` or at or below the window: 401-STALE
///   (`reason=stale-session`), which ends the session, so that a replayed
///   request never reaches the service (§6, §11);
/// - a req-VFY-C with a wrong verifier: 401-INIT with
///   `reason=auth-failed`; a session that had not been verified yet is
///   then refused and dropped, a verified one is kept (§11);
/// - Mutual credentials of another realm, algorithm or validation method,
///   another `version`, or a `kc1` that is not an element of the group:
///   401-INIT with `reason=invalid-parameters`;
/// - credentials that do not parse, appear twice, or hold a malformed
///   or overlong Mutual parameter: `400 (Bad Request)`.
///
/// # Users
///
/// The lookup gets the user name of a req-KEX-C1, as the client sent it
/// (RFC 8120 §9 has the client prepare it), and returns the identity to
/// give the service and the user's `mutual::StoredCredentials` for the
/// realm, or `None` for an unknown user. An unknown user, or credentials
/// for another algorithm, get a 401-KEX-S1 computed from a random
/// credential, which costs the server what a real one does, and the same
/// 401-INIT with `reason=auth-failed` at the req-VFY-C as a wrong
/// password (§11, Note 2): the answers never say which of the user name
/// or the password was wrong. The lookup runs synchronously: keep the
/// credentials in memory, and make it take as long whether the user
/// exists or not.
///
/// The lookup runs again, with the session's user name, each time a
/// req-VFY-C checks out, for the identity to give the service: the
/// identity need not be `Clone`, and a user that the lookup no longer
/// knows has its session ended with a 401-INIT (`auth-failed`). A
/// changed password takes effect at the next key exchange; sessions
/// established before keep their secrets until they end.
///
/// # Sessions
///
/// The sessions live in an in-memory store under their `sid` (16 random
/// octets from the provider by default). A session expires
/// [`session_lifetime`](Self::session_lifetime) after its 401-KEX-S1: by
/// default the `time` the configuration announces (300 s), and at least
/// 60 s. Clients reuse a verified session for further requests, one
/// req-VFY-C each with a new nonce number, which the session's `nc`
/// window checks (`nc-window`, 128 by default).
///
/// The store holds at most [`max_sessions`](Self::max_sessions)
/// ([`DEFAULT_MAX_MUTUAL_SESSIONS`] by default). A session keeps the user
/// name (at most `max_string_len` of the [`Limits`], 2048 octets by
/// default), both key shares and a secret of the algorithm's group, and
/// the bitmap of its `nc` window: with P-256, a few hundred octets plus
/// the name; with the 4096-bit group, about 2 KiB plus the name. When a
/// new key exchange finds the store full, the oldest session still in
/// its key exchange is dropped, and the oldest verified session only when
/// every session held is verified. A dropped session's next req-VFY-C
/// gets 401-STALE, as an expired session's does, and the client runs a
/// new key exchange (the client of this crate does it once per request,
/// so a request whose own key exchange lost its session fails). Dropping
/// a session can only refuse its requests, never accept one: a `sid` that
/// the store does not hold is answered 401-STALE, and a new session gets
/// a new random `sid`.
///
/// Anyone can start key exchanges without credentials, even by replaying
/// a captured req-KEX-C1, each costing the server a group operation. A
/// client that sends more than `max_sessions` req-KEX-C1 per lifetime
/// does not push out verified sessions, which only users who know their
/// password create, but it does push out the key exchanges of others, so
/// that new logins fail while it lasts: size the store to the peak of
/// sessions per lifetime, and limit the rate of requests per client in
/// front of the server where that matters (§17.3). The password trials of
/// online attacks (§17.3.1) are not limited here either.
///
/// A session is verified under its own lock, so that requests of other
/// sessions do not wait for it; the store's lock is held only to find,
/// add or drop sessions.
///
/// # Transport
///
/// The server speaks only `http` until the TLS integration, and RFC 8120
/// §7 asks for `validation=host` there, which is the only method the
/// wrapper accepts. Mutual does not expose the password to an
/// eavesdropper, but nothing protects the messages: the verifiers cover
/// neither the request nor the response, so an attacker on the path can
/// read both and change them. `Authentication-Info` goes in the response
/// head, not in a `100 (Continue)` response (§4.5's SHOULD) nor a
/// trailer.
///
/// ```no_run
/// # #[cfg(feature = "rustcrypto")]
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use hypertxt::security::crypto::rustcrypto::provider;
/// use hypertxt::security::mutual::{
///     Algorithm, AuthRealm, ServerConfig, StoredCredentials, Target, Validation,
/// };
/// use hypertxt::server::{RequireMutual, Server};
/// use hypertxt::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let target = Target::new("http", "127.0.0.1", 8080)?;
/// let realm = AuthRealm::new(Algorithm::IsoKam3EcP256Sha256, Validation::Host, b"api")
///     .with_auth_scope("http://127.0.0.1:8080")?;
/// // Derived when the user set the password, and stored.
/// let pencil = StoredCredentials::derive(provider(), &realm, &target, "user", "pencil")?;
/// let service = RequireMutual::new(
///     provider(),
///     target,
///     ServerConfig::new(realm),
///     move |user: &str| (user == "user").then(|| (user.to_owned(), pencil.clone())),
///     |_request: Request<Body>, user: String| async move {
///         Response::new(ResponseHead::new(StatusCode::OK), Body::from(format!("hello {user}")))
///     },
/// )?;
/// Server::bind("127.0.0.1:8080").await?.serve(service).await?;
/// # Ok(())
/// # }
/// ```
pub struct RequireMutual<S, F> {
    inner: S,
    lookup: F,
    server: MutualServer,
    limits: Limits,
    lifetime: Duration,
    sessions: Mutex<Sessions>,
}

impl<S, F> RequireMutual<S, F> {
    /// Requires Mutual authentication in the realm of `config` at
    /// `target`, with the credentials that `lookup` returns and the groups,
    /// hashes and randomness of `provider`, before `inner` answers.
    ///
    /// Fails as `mutual::Server::new` does (an algorithm that the
    /// provider lacks, an `auth-scope` that does not cover `target`,
    /// `nc-window`, `nc-max` or the `sid` length out of range, or a `path`
    /// that a challenge cannot hold or clients would refuse as too long),
    /// and with
    /// `mutual::Error::ValidationUnavailable` for a validation method
    /// other than `host`: the TLS methods need channel bindings of each
    /// connection, which this phase cannot give.
    pub fn new(
        provider: &'static CryptoProvider,
        target: Target,
        config: ServerConfig,
        lookup: F,
        inner: S,
    ) -> Result<Self, mutual::Error> {
        if config.space.validation != Validation::Host {
            return Err(mutual::Error::ValidationUnavailable);
        }
        let lifetime = Duration::from_secs(config.time).max(MIN_DEFAULT_LIFETIME);
        let server = MutualServer::new(provider, target, config)?;
        // Checks that the challenges can be written.
        server.init(Reason::Initial).to_challenge()?;
        Ok(Self {
            inner,
            lookup,
            server,
            limits: Limits::DEFAULT,
            lifetime,
            sessions: Mutex::new(Sessions::new(DEFAULT_MAX_MUTUAL_SESSIONS)),
        })
    }

    /// The bounds of the client's messages (default `Limits::DEFAULT`:
    /// strings of at most 2048 octets, session identifiers of at most 64).
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// How long a session lasts after its 401-KEX-S1 (by default the
    /// `time` of the configuration, at least 60 s). A lifetime shorter
    /// than `time` makes clients meet 401-STALE and run key exchanges
    /// more often.
    pub fn session_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// The most sessions the store holds (default
    /// [`DEFAULT_MAX_MUTUAL_SESSIONS`]); `0` is taken as 1. When a new key
    /// exchange finds the store full, the oldest session still in its key
    /// exchange is dropped, or the oldest verified one when there is none.
    pub fn max_sessions(mut self, max: usize) -> Self {
        self.sessions
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .max = max.max(1);
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }

    // The lock guards no invariant that a panic could break: each call
    // changes the maps together, without calling out.
    fn sessions(&self) -> MutexGuard<'_, Sessions> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A 401-INIT, or 401-STALE for [`Reason::StaleSession`].
    fn init(&self, reason: Reason) -> Response<Body> {
        match self.server.init(reason).to_challenge() {
            Ok(challenge) => auth::challenge(StatusCode::UNAUTHORIZED, &[challenge]),
            Err(_) => status(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }

    /// Answers a req-KEX-C1 with the 401-KEX-S1 of a new session.
    fn key_exchange<I>(
        &self,
        message: &KexC1,
        lookup: impl Fn(&str) -> Option<(I, StoredCredentials)>,
    ) -> Response<Body> {
        if message.space != *self.server.space() {
            return self.init(Reason::InvalidParameters);
        }
        // The identity is looked up again once the session is verified.
        let stored = lookup(&message.user).map(|(_, stored)| stored);
        let (kex_s1, session) = match self.server.key_exchange(message, stored.as_ref()) {
            Ok(exchange) => exchange,
            Err(error) => return self.init(error.reason()),
        };
        let Ok(challenge) = kex_s1.to_challenge() else {
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        };
        self.sessions()
            .insert(session, Instant::now(), self.lifetime);
        auth::challenge(StatusCode::UNAUTHORIZED, &[challenge])
    }
}

fn status(status: StatusCode) -> Response<Body> {
    Response::new(ResponseHead::new(status), Body::empty())
}

impl<S, F, I> Service for RequireMutual<S, F>
where
    S: AuthenticatedService<I>,
    F: Fn(&str) -> Option<(I, StoredCredentials)> + Send + Sync + 'static,
    I: Send + 'static,
{
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        let credentials = match auth::authorization(request.headers()) {
            Ok(Some(credentials)) => credentials,
            Ok(None) => return self.init(Reason::Initial),
            Err(()) => return status(StatusCode::BAD_REQUEST),
        };
        let message = match MutualCredentials::parse(&credentials, &self.limits) {
            Ok(message) => message,
            Err(mutual::Error::NotMutual) => return self.init(Reason::Initial),
            Err(mutual::Error::Malformed | mutual::Error::TooLong) => {
                return status(StatusCode::BAD_REQUEST);
            }
            // Another version, algorithm or validation method.
            Err(error) => return self.init(error.reason()),
        };
        let message = match message {
            MutualCredentials::KexC1(message) => {
                return self.key_exchange(&message, &self.lookup);
            }
            MutualCredentials::VfyC(message) => message,
        };
        let verified = match self.verify(&message) {
            Ok(verified) => verified,
            Err(response) => return response,
        };
        let Some((identity, _)) = (self.lookup)(&verified.user) else {
            // The user is gone: end the session.
            self.sessions().remove(&message.sid, &verified.session);
            verified
                .session
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .deactivate();
            return self.init(Reason::AuthFailed);
        };
        self.sessions().promote(&message.sid, &verified.session);
        let info = verified.info;
        let mut response = self.inner.call(request, identity).await;
        response
            .headers_mut()
            .insert(HeaderName::AUTHENTICATION_INFO, info);
        response
    }
}

impl<S, F> RequireMutual<S, F> {
    /// Verifies a req-VFY-C, or gives the response that refuses it.
    fn verify(&self, message: &VfyC) -> Result<Verified, Response<Body>> {
        if message.space != *self.server.space() {
            return Err(self.init(Reason::InvalidParameters));
        }
        let entry = self
            .sessions()
            .get(&message.sid, Instant::now(), self.lifetime);
        let Some(entry) = entry else {
            return Err(self.init(Reason::StaleSession));
        };
        let (result, state, user) = {
            let mut session = entry.lock().unwrap_or_else(PoisonError::into_inner);
            let result = self.server.verify(&mut session, message);
            (result, session.state(), session.user().to_owned())
        };
        let vfy_s = match result {
            Ok(vfy_s) => vfy_s,
            Err(error) => {
                if matches!(state, SessionState::Rejected | SessionState::Inactive) {
                    self.sessions().remove(&message.sid, &entry);
                }
                return Err(self.init(error.reason()));
            }
        };
        match vfy_s.to_header_value() {
            Ok(info) => Ok(Verified {
                user,
                info,
                session: entry,
            }),
            Err(_) => Err(status(StatusCode::INTERNAL_SERVER_ERROR)),
        }
    }
}

/// A req-VFY-C that checked out.
struct Verified {
    /// The user name of the session.
    user: String,
    /// The `Authentication-Info` value, with `vks`.
    info: HeaderValue,
    session: Arc<Mutex<ServerSession>>,
}

impl<S: fmt::Debug, F> fmt::Debug for RequireMutual<S, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequireMutual")
            .field("inner", &self.inner)
            .field("server", &self.server)
            .field("limits", &self.limits)
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

/// A session in the store.
struct Entry {
    session: Arc<Mutex<ServerSession>>,
    created: Instant,
    /// The order of insertion.
    seq: u64,
    /// Whether a req-VFY-C of the session checked out.
    verified: bool,
}

/// The sessions, by `sid`.
///
/// Sessions still in their key exchange and verified ones wait in two
/// queues, by order of insertion: a new session that finds the store
/// full drops the oldest session in its key exchange, and a verified one
/// only when there is none (RFC 8120 §17.3). Anyone can start key
/// exchanges, even by replaying a req-KEX-C1, but only users who know
/// their password can verify sessions, so a flood of key exchanges does
/// not push out the sessions of users who logged in.
struct Sessions {
    map: HashMap<Sid, Entry>,
    /// The `sid` of each session in its key exchange, by order of
    /// insertion.
    pending: BTreeMap<u64, Sid>,
    /// The `sid` of each verified session, by order of insertion.
    verified: BTreeMap<u64, Sid>,
    next: u64,
    max: usize,
}

impl Sessions {
    fn new(max: usize) -> Self {
        Self {
            map: HashMap::new(),
            pending: BTreeMap::new(),
            verified: BTreeMap::new(),
            next: 0,
            max: max.max(1),
        }
    }

    /// Holds `session` at `now`: drops the sessions older than `lifetime`,
    /// then, while the store is full, the oldest in its key exchange, or
    /// the oldest verified one when none is.
    fn insert(&mut self, session: ServerSession, now: Instant, lifetime: Duration) {
        self.expire(now, lifetime);
        // A `sid` drawn twice replaces its session.
        let sid = session.sid().clone();
        if let Some(old) = self.map.remove(&sid) {
            self.unqueue(&old);
        }
        while self.map.len() >= self.max && self.drop_oldest() {}
        let seq = self.next;
        self.next += 1;
        self.pending.insert(seq, sid.clone());
        self.map.insert(
            sid,
            Entry {
                session: Arc::new(Mutex::new(session)),
                created: now,
                seq,
                verified: false,
            },
        );
    }

    /// Drops the sessions of both queues older than `lifetime` at `now`.
    fn expire(&mut self, now: Instant, lifetime: Duration) {
        for verified in [false, true] {
            loop {
                let queue = if verified {
                    &self.verified
                } else {
                    &self.pending
                };
                let Some((&seq, sid)) = queue.first_key_value() else {
                    break;
                };
                let expired = self
                    .map
                    .get(sid)
                    .is_none_or(|e| now.saturating_duration_since(e.created) >= lifetime);
                if !expired {
                    break;
                }
                let queue = if verified {
                    &mut self.verified
                } else {
                    &mut self.pending
                };
                if let Some(sid) = queue.remove(&seq) {
                    self.map.remove(&sid);
                }
            }
        }
    }

    /// The session `sid`, if it is held and younger than `lifetime` at
    /// `now`; an expired one is dropped.
    fn get(
        &mut self,
        sid: &Sid,
        now: Instant,
        lifetime: Duration,
    ) -> Option<Arc<Mutex<ServerSession>>> {
        let entry = self.map.get(sid)?;
        if now.saturating_duration_since(entry.created) < lifetime {
            return Some(entry.session.clone());
        }
        if let Some(entry) = self.map.remove(sid) {
            self.unqueue(&entry);
        }
        None
    }

    /// Moves the session `sid`, if it is still `session`, to the queue of
    /// verified sessions.
    fn promote(&mut self, sid: &Sid, session: &Arc<Mutex<ServerSession>>) {
        if let Some(entry) = self.map.get_mut(sid)
            && Arc::ptr_eq(&entry.session, session)
            && !entry.verified
        {
            entry.verified = true;
            if let Some(sid) = self.pending.remove(&entry.seq) {
                self.verified.insert(entry.seq, sid);
            }
        }
    }

    /// Drops the session `sid` if it is still `session`.
    fn remove(&mut self, sid: &Sid, session: &Arc<Mutex<ServerSession>>) {
        if self
            .map
            .get(sid)
            .is_some_and(|entry| Arc::ptr_eq(&entry.session, session))
            && let Some(entry) = self.map.remove(sid)
        {
            self.unqueue(&entry);
        }
    }

    /// Takes `entry` out of its queue.
    fn unqueue(&mut self, entry: &Entry) {
        if entry.verified {
            self.verified.remove(&entry.seq);
        } else {
            self.pending.remove(&entry.seq);
        }
    }

    /// Drops the oldest session in its key exchange, or the oldest
    /// verified one when none is; `false` when there is none.
    fn drop_oldest(&mut self) -> bool {
        let oldest = match self.pending.pop_first() {
            Some(oldest) => Some(oldest),
            None => self.verified.pop_first(),
        };
        let Some((_, sid)) = oldest else {
            return false;
        };
        self.map.remove(&sid);
        true
    }
}

#[cfg(test)]
#[cfg(feature = "rustcrypto")]
mod tests {
    use hypertxt_security::crypto::rustcrypto::provider;
    use hypertxt_security::mutual::{Algorithm, AuthRealm, Client};

    use super::*;

    fn session() -> ServerSession {
        let target = Target::new("http", "example.com", 80).unwrap();
        let realm = AuthRealm::new(Algorithm::IsoKam3EcP256Sha256, Validation::Host, b"r");
        let server =
            MutualServer::new(provider(), target.clone(), ServerConfig::new(realm)).unwrap();
        let client = Client::new(provider(), target, "user", "pencil").unwrap();
        let (kex_c1, _) = client.key_exchange(server.space()).unwrap();
        server.key_exchange(&kex_c1, None).unwrap().1
    }

    #[test]
    fn sessions_are_bounded_and_expire() {
        let lifetime = Duration::from_secs(10);
        let t0 = Instant::now();
        let mut sessions = Sessions::new(2);
        let (a, b, c) = (session(), session(), session());
        let (sa, sb, sc) = (a.sid().clone(), b.sid().clone(), c.sid().clone());
        sessions.insert(a, t0, lifetime);
        sessions.insert(b, t0, lifetime);
        // Full: `a`, the oldest, makes room.
        sessions.insert(c, t0, lifetime);
        assert_eq!((sessions.map.len(), sessions.pending.len()), (2, 2));
        assert!(sessions.get(&sa, t0, lifetime).is_none());
        let held = sessions.get(&sb, t0, lifetime).unwrap();
        // Still held: a session serves several requests.
        assert!(sessions.get(&sb, t0, lifetime).is_some());
        // Removed only if it is still the same session.
        sessions.remove(&sb, &Arc::new(Mutex::new(session())));
        assert!(sessions.get(&sb, t0, lifetime).is_some());
        sessions.remove(&sb, &held);
        assert!(sessions.get(&sb, t0, lifetime).is_none());
        // Expired: refused, and dropped.
        let later = t0 + lifetime;
        assert!(sessions.get(&sc, later, lifetime).is_none());
        assert!(sessions.map.is_empty() && sessions.pending.is_empty());
        // Expired sessions make room before younger ones.
        let (d, e, f) = (session(), session(), session());
        let (se, sf) = (e.sid().clone(), f.sid().clone());
        sessions.insert(d, t0, lifetime);
        sessions.insert(e, later, lifetime);
        sessions.insert(f, later, lifetime);
        assert!(sessions.get(&se, later, lifetime).is_some());
        assert!(sessions.get(&sf, later, lifetime).is_some());
        assert_eq!(Sessions::new(0).max, 1);
    }

    #[test]
    fn key_exchanges_do_not_push_out_verified_sessions() {
        let lifetime = Duration::from_secs(10);
        let t0 = Instant::now();
        let mut sessions = Sessions::new(3);
        let (a, b) = (session(), session());
        let (sa, sb) = (a.sid().clone(), b.sid().clone());
        sessions.insert(a, t0, lifetime);
        sessions.insert(b, t0, lifetime);
        let held_a = sessions.get(&sa, t0, lifetime).unwrap();
        let held_b = sessions.get(&sb, t0, lifetime).unwrap();
        sessions.promote(&sa, &held_a);
        sessions.promote(&sb, &held_b);
        // Promoting twice, or another session, changes nothing.
        sessions.promote(&sa, &held_a);
        sessions.promote(&sa, &Arc::new(Mutex::new(session())));
        assert_eq!((sessions.pending.len(), sessions.verified.len()), (0, 2));
        // A flood of key exchanges takes turns in the one place left.
        for _ in 0..10 {
            sessions.insert(session(), t0, lifetime);
        }
        assert_eq!((sessions.pending.len(), sessions.verified.len()), (1, 2));
        assert!(sessions.get(&sa, t0, lifetime).is_some());
        assert!(sessions.get(&sb, t0, lifetime).is_some());
        // A store full of verified sessions drops the oldest of them.
        let mut full = Sessions::new(1);
        let c = session();
        let sc = c.sid().clone();
        full.insert(c, t0, lifetime);
        let held_c = full.get(&sc, t0, lifetime).unwrap();
        full.promote(&sc, &held_c);
        full.insert(session(), t0, lifetime);
        assert!(full.get(&sc, t0, lifetime).is_none());
        assert_eq!((full.pending.len(), full.verified.len()), (1, 0));
        // Expired verified sessions go too, and removal finds their queue.
        let later = t0 + lifetime;
        sessions.remove(&sb, &held_b);
        assert_eq!(sessions.verified.len(), 1);
        sessions.insert(session(), later, lifetime);
        assert!(sessions.get(&sa, later, lifetime).is_none());
        assert_eq!((sessions.map.len(), sessions.verified.len()), (1, 0));
    }
}
