//! A service that requires SCRAM authentication (RFC 7804).

use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use whitetext_core::auth::Challenge;
use whitetext_core::{HeaderName, Request, Response, ResponseHead, StatusCode};
use whitetext_security::crypto::CryptoProvider;
use whitetext_security::precis::UsernameCaseMapped;
use whitetext_security::scram::{
    self, ClientFirst, Limits, Mechanism, ScramChallenge, ScramCredentials, ServerFirst,
    StoredCredentials,
};
use zeroize::Zeroizing;

use super::Service;
use super::auth::{self, AuthenticatedService};
use crate::body::Body;

/// How many exchanges the session store holds by default: 4096.
pub const DEFAULT_MAX_SESSIONS: usize = 4096;

/// How long an exchange waits for its client-final-message by default:
/// 60 seconds.
const DEFAULT_SESSION_LIFETIME: Duration = Duration::from_secs(60);

/// The iteration count of the made-up credentials of unknown users by
/// default: 4096, the minimum of RFC 7677 §4.
const DEFAULT_UNKNOWN_USER_ITERATIONS: u32 = 4096;

/// The largest client-first-message the server takes, in octets: a user
/// name and a nonce of a few dozen octets each fit many times over, and
/// it bounds what a session keeps for a client that has not proved
/// anything.
pub const MAX_CLIENT_FIRST_LEN: usize = 512;

/// Wraps an [`AuthenticatedService`] so that only requests that complete
/// a SCRAM exchange (RFC 7804, over the messages of RFC 5802) reach it,
/// with the identity that the caller's lookup returned.
///
/// An exchange takes two requests. The wrapper answers:
///
/// - a request without credentials, or with another scheme or a
///   mechanism it does not offer: `401 (Unauthorized)` with one challenge
///   per mechanism, with the realm (`WWW-Authenticate: SCRAM-SHA-256
///   realm="…"`);
/// - a client-first-message (credentials without `sid`): `401` with a
///   new session's `sid` and the server-first-message (the salt and the
///   iteration count of the user's credentials) in `data`;
/// - a client-final-message (`sid` and `data`): the service's response
///   with `Authentication-Info` holding the server-final-message (RFC
///   7804 §5), which proves to the client that the server holds the
///   user's keys, if the proof verifies; otherwise the first `401`, with
///   a fresh challenge;
/// - credentials that do not parse, appear twice or hold a message that
///   does not follow RFC 5802 §7 (a bad encoding, a mandatory extension,
///   a channel binding flag other than `n`): `400 (Bad Request)`.
///
/// A client-first-message with a `realm` other than the server's, or
/// with an authorization identity (`a=`) other than the user name, gets
/// the first `401`: the lookup cannot authorize another identity.
///
/// The wrapper never says which of the user name or the password was
/// wrong: an unknown user gets a server-first-message as a known one
/// does, from made-up credentials (`StoredCredentials::fake`, with a salt
/// derived from the server's secret and the name, and random keys), and
/// the same `401` at the proof. The made-up credentials pass for real
/// ones only if real credentials have salts of `scram::SALT_LEN` octets
/// (as `StoredCredentials::generate` draws them) and the iteration count
/// of [`unknown_user_iterations`](Self::unknown_user_iterations) (4096 by
/// default).
///
/// # Lookup
///
/// The lookup gets the user name of the client-first-message (enforced
/// with UsernameCasePreserved, and with UsernameCaseMapped too after
/// [`username_case_mapped`](Self::username_case_mapped)) and the
/// mechanism, and
/// returns the identity to give the service and the user's
/// `StoredCredentials` for that mechanism, or `None` for an unknown user.
/// The made-up credentials of an unknown user derive from the same name,
/// so the lookup must not map names any further (by case, say): two
/// spellings of a known user would then get one salt, and two of an
/// unknown user two, which tells them apart. Use
/// [`username_case_mapped`](Self::username_case_mapped) for names without
/// regard to case. Credentials of another mechanism than the one asked
/// for count as an unknown user.
///
/// It runs once per client-first-message, synchronously: keep the
/// credentials in memory, and make it take as long whether the user
/// exists or not. The server does no key derivation: the stored
/// credentials hold the derived keys, and the cost of PBKDF2 stays with
/// the client, as SCRAM intends. The identity is kept with the exchange
/// until the client-final-message.
///
/// # Sessions
///
/// The state of each exchange between its two messages goes into an
/// in-memory store under its `sid` (12 random octets from the provider).
/// A client-final-message takes its session out of the store, whatever
/// the outcome, so each `sid` is used once: a replay gets the first
/// `401`. A session expires [`session_lifetime`](Self::session_lifetime)
/// (60 s by default) after its server-first-message.
///
/// The store holds at most [`max_sessions`](Self::max_sessions)
/// ([`DEFAULT_MAX_SESSIONS`] by default). A session keeps the messages of its
/// exchange: with a client-first-message of at most [`MAX_CLIENT_FIRST_LEN`]
/// octets, a few kilobytes at most, plus the identity, so about 8 MiB for a
/// full default store. When a new exchange finds it full, the oldest session is
/// dropped: its client-final-message then gets the first `401`, as an expired
/// one does, and that request fails. Dropping a session can only refuse its
/// exchange, never accept anything. Anyone can start exchanges without
/// credentials, so a client that sends more than `max_sessions`
/// client-first-messages per session lifetime makes the exchanges of others
/// fail: size the store to the peak of exchanges per lifetime, and limit the
/// rate of requests per client in front of the server where that matters.
///
/// The one round-trip reauthentication of RFC 7804 §5.1 (`sr`, `ttl`) is
/// not offered: every request runs a full exchange. The server speaks
/// only `http` until the TLS integration: SCRAM does not send the
/// password, but an eavesdropper can run an offline dictionary attack on
/// an exchange it sees, and nothing protects the messages (RFC 7804 §8).
///
/// ```no_run
/// # #[cfg(feature = "rustcrypto")]
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::security::scram::{Mechanism, StoredCredentials};
/// use whitetext::server::{RequireScram, Server};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// // Derived when the user set the password, and stored.
/// let pencil = StoredCredentials::generate(provider(), Mechanism::ScramSha256, "pencil", 4096)?;
/// // At least 32 octets of secret randomness, kept by the server.
/// let secret = [0x42; 32];
/// let service = RequireScram::new(
///     provider(),
///     "api",
///     &secret,
///     move |user: &str, mechanism: Mechanism| {
///         (user == "user" && mechanism == pencil.mechanism())
///             .then(|| (user.to_owned(), pencil.clone()))
///     },
///     |_request: Request<Body>, user: String| async move {
///         Response::new(ResponseHead::new(StatusCode::OK), Body::from(format!("hello {user}")))
///     },
/// )?;
/// Server::bind("127.0.0.1:8080").await?.serve(service).await?;
/// # Ok(())
/// # }
/// ```
pub struct RequireScram<S, F> {
    inner: S,
    lookup: F,
    provider: &'static CryptoProvider,
    realm: Vec<u8>,
    mechanisms: Vec<Mechanism>,
    /// The first challenge of each mechanism.
    challenges: Vec<Challenge>,
    secret: Zeroizing<Vec<u8>>,
    unknown_user_iterations: u32,
    case_mapped: bool,
    limits: Limits,
    lifetime: Duration,
    sessions: Mutex<Sessions>,
}

impl<S, F> RequireScram<S, F> {
    /// Requires SCRAM-SHA-256 authentication in `realm`, with the
    /// credentials that `lookup` returns and the hashes and randomness of
    /// `provider`, before `inner` answers. `secret` derives the salts of
    /// unknown users: at least `scram::MIN_SECRET_LEN` (32) octets of
    /// secret randomness, kept across restarts.
    ///
    /// Fails with `scram::Error::Crypto` for a shorter secret or a
    /// provider without `SHA-256`, and with `scram::Error::Malformed` for
    /// a realm that a quoted string cannot hold.
    pub fn new(
        provider: &'static CryptoProvider,
        realm: impl Into<Vec<u8>>,
        secret: &[u8],
        lookup: F,
        inner: S,
    ) -> Result<Self, scram::Error> {
        let mechanism = Mechanism::ScramSha256;
        // Checks the secret and the provider.
        StoredCredentials::fake(provider, mechanism, secret, "", 1)?;
        let realm = realm.into();
        let challenges = challenges(&realm, &[mechanism])?;
        Ok(Self {
            inner,
            lookup,
            provider,
            realm,
            mechanisms: vec![mechanism],
            challenges,
            secret: Zeroizing::new(secret.to_vec()),
            unknown_user_iterations: DEFAULT_UNKNOWN_USER_ITERATIONS,
            case_mapped: false,
            limits: Limits::DEFAULT,
            lifetime: DEFAULT_SESSION_LIFETIME,
            sessions: Mutex::new(Sessions::new(DEFAULT_MAX_SESSIONS)),
        })
    }

    /// The mechanisms offered, in the order of the challenges (default
    /// `SCRAM-SHA-256` only). `SCRAM-SHA-1` is legacy (RFC 7804 §8): add
    /// it after `SCRAM-SHA-256` for existing credential stores only.
    ///
    /// Fails with `scram::Error::UnsupportedMechanism` for an empty list,
    /// and with `scram::Error::Crypto` if the provider lacks a
    /// mechanism's hash.
    pub fn mechanisms(mut self, mechanisms: &[Mechanism]) -> Result<Self, scram::Error> {
        let mut list: Vec<Mechanism> = Vec::with_capacity(mechanisms.len());
        for &mechanism in mechanisms {
            if !list.contains(&mechanism) {
                StoredCredentials::fake(self.provider, mechanism, &self.secret, "", 1)?;
                list.push(mechanism);
            }
        }
        if list.is_empty() {
            return Err(scram::Error::UnsupportedMechanism);
        }
        self.challenges = challenges(&self.realm, &list)?;
        self.mechanisms = list;
        Ok(self)
    }

    /// The iteration count of the made-up credentials of unknown users
    /// (default 4096, and never less, the least that RFC 7677 §4 allows):
    /// set it to that of the real credentials, or the count tells unknown
    /// users from known ones.
    pub fn unknown_user_iterations(mut self, iterations: u32) -> Self {
        self.unknown_user_iterations = iterations.max(DEFAULT_UNKNOWN_USER_ITERATIONS);
        self
    }

    /// Whether user names are matched without regard to case (default
    /// `false`): the name of the client-first-message is enforced with
    /// the UsernameCaseMapped profile (RFC 8265 §3.3) before the lookup
    /// and the made-up credentials of unknown users get it. A name that
    /// the profile refuses gets `400`.
    pub fn username_case_mapped(mut self, mapped: bool) -> Self {
        self.case_mapped = mapped;
        self
    }

    /// The bounds of the client's messages (default `Limits::DEFAULT`:
    /// at most 4096 octets each, and a client-first-message at most
    /// [`MAX_CLIENT_FIRST_LEN`] whatever the limits).
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// How long an exchange waits for its client-final-message after the
    /// server-first-message (default 60 s).
    pub fn session_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// The most exchanges the session store holds (default
    /// [`DEFAULT_MAX_SESSIONS`]); `0` is taken as 1. When a new exchange
    /// finds the store full, the oldest session is dropped.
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

    /// `401` with the first challenge of each mechanism.
    fn challenge(&self) -> Response<Body> {
        auth::challenge(StatusCode::UNAUTHORIZED, &self.challenges)
    }

    /// Answers a client-first-message with the server-first-message of a
    /// new session.
    fn start<I: Send + 'static>(
        &self,
        credentials: &ScramCredentials,
        lookup: impl Fn(&str, Mechanism) -> Option<(I, StoredCredentials)>,
    ) -> Response<Body> {
        let mechanism = credentials.mechanism;
        let mut limits = self.limits;
        limits.max_message_len = limits.max_message_len.min(MAX_CLIENT_FIRST_LEN);
        let Ok(first) = ClientFirst::parse(mechanism, &credentials.data, &limits) else {
            return status(StatusCode::BAD_REQUEST);
        };
        if credentials.realm.as_ref().is_some_and(|r| *r != self.realm)
            || first.authzid().is_some_and(|a| a != first.username())
        {
            return self.challenge();
        }
        let name = if self.case_mapped {
            match UsernameCaseMapped.enforce(first.username()) {
                Ok(name) => Zeroizing::new(name),
                Err(_) => return status(StatusCode::BAD_REQUEST),
            }
        } else {
            Zeroizing::new(first.username().to_owned())
        };
        // Made up for every user, so that known and unknown users cost
        // the same.
        let Ok(fake) = StoredCredentials::fake(
            self.provider,
            mechanism,
            &self.secret,
            &name,
            self.unknown_user_iterations,
        ) else {
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let (identity, stored) = match lookup(&name, mechanism) {
            // Credentials of another mechanism would fail the exchange in
            // another way than an unknown user's.
            Some((identity, stored)) if stored.mechanism() == mechanism => {
                (Some(Box::new(identity) as Identity), stored)
            }
            _ => (None, fake),
        };
        let state = match ServerFirst::new(self.provider, &first, &stored) {
            Ok(state) => state,
            // Credentials of another mechanism, or the random source.
            Err(_) => return status(StatusCode::INTERNAL_SERVER_ERROR),
        };
        let Ok(challenge) = state.challenge() else {
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        };
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(state, identity, Instant::now(), self.lifetime);
        auth::challenge(StatusCode::UNAUTHORIZED, &[challenge])
    }
}

/// The first challenge of each mechanism, with `realm`.
fn challenges(realm: &[u8], mechanisms: &[Mechanism]) -> Result<Vec<Challenge>, scram::Error> {
    mechanisms
        .iter()
        .map(|&mechanism| {
            let mut challenge = ScramChallenge::new(mechanism);
            challenge.realm = Some(realm.to_vec());
            challenge.to_challenge()
        })
        .collect()
}

fn status(status: StatusCode) -> Response<Body> {
    Response::new(ResponseHead::new(status), Body::empty())
}

impl<S, F, I> Service for RequireScram<S, F>
where
    S: AuthenticatedService<I>,
    F: Fn(&str, Mechanism) -> Option<(I, StoredCredentials)> + Send + Sync + 'static,
    I: Send + 'static,
{
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        let credentials = match auth::authorization(request.headers()) {
            Ok(Some(credentials)) => credentials,
            Ok(None) => return self.challenge(),
            Err(()) => return status(StatusCode::BAD_REQUEST),
        };
        let credentials = match ScramCredentials::parse(&credentials, &self.limits) {
            Ok(credentials) => credentials,
            Err(scram::Error::UnsupportedMechanism) => return self.challenge(),
            Err(_) => return status(StatusCode::BAD_REQUEST),
        };
        if !self.mechanisms.contains(&credentials.mechanism) {
            return self.challenge();
        }
        let Some(sid) = &credentials.sid else {
            return self.start(&credentials, &self.lookup);
        };
        let pending = self
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(sid, Instant::now(), self.lifetime);
        let Some(pending) = pending else {
            // Unknown, expired, dropped for room, or used.
            return self.challenge();
        };
        if pending.state.check_session(&credentials).is_err() {
            return self.challenge();
        }
        let verified = match pending.state.verify_credentials(&credentials) {
            Ok(verified) => verified,
            Err(
                scram::Error::Malformed
                | scram::Error::TooLong
                | scram::Error::ExtensionsNotSupported,
            ) => return status(StatusCode::BAD_REQUEST),
            Err(_) => return self.challenge(),
        };
        // An unknown user has made-up keys, which no proof verifies.
        let Some(identity) = pending.identity.and_then(|i| i.downcast::<I>().ok()) else {
            return self.challenge();
        };
        let Ok(info) = verified.authentication_info() else {
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let mut response = self.inner.call(request, *identity).await;
        response
            .headers_mut()
            .insert(HeaderName::AUTHENTICATION_INFO, info);
        response
    }
}

impl<S: fmt::Debug, F> fmt::Debug for RequireScram<S, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequireScram")
            .field("inner", &self.inner)
            .field("realm", &self.realm.escape_ascii().to_string())
            .field("mechanisms", &self.mechanisms)
            .field("unknown_user_iterations", &self.unknown_user_iterations)
            .field("username_case_mapped", &self.case_mapped)
            .field("limits", &self.limits)
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

/// The identity that the lookup gave for an exchange.
type Identity = Box<dyn Any + Send>;

/// An exchange waiting for its client-final-message.
struct Pending {
    state: ServerFirst,
    /// `None` for an unknown user.
    identity: Option<Identity>,
    created: Instant,
    /// The order of insertion.
    seq: u64,
}

/// The exchanges waiting for their client-final-message, by `sid`.
struct Sessions {
    map: HashMap<String, Pending>,
    /// The `sid` of each session held, by order of insertion.
    order: BTreeMap<u64, String>,
    next: u64,
    max: usize,
}

impl Sessions {
    fn new(max: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: BTreeMap::new(),
            next: 0,
            max: max.max(1),
        }
    }

    /// Holds `state` at `now`: drops the sessions older than `lifetime`,
    /// then the oldest while the store is full.
    fn insert(
        &mut self,
        state: ServerFirst,
        identity: Option<Identity>,
        now: Instant,
        lifetime: Duration,
    ) {
        while let Some((_, sid)) = self.order.first_key_value()
            && self
                .map
                .get(sid)
                .is_none_or(|p| now.saturating_duration_since(p.created) >= lifetime)
        {
            self.drop_oldest();
        }
        // A `sid` drawn twice replaces its session.
        let sid = state.sid().to_owned();
        if let Some(old) = self.map.remove(&sid) {
            self.order.remove(&old.seq);
        }
        while self.map.len() >= self.max && self.drop_oldest() {}
        let seq = self.next;
        self.next += 1;
        self.order.insert(seq, sid.clone());
        self.map.insert(
            sid,
            Pending {
                state,
                identity,
                created: now,
                seq,
            },
        );
    }

    /// Takes the session `sid` out of the store, if it is held and
    /// younger than `lifetime` at `now`.
    fn take(&mut self, sid: &str, now: Instant, lifetime: Duration) -> Option<Pending> {
        let pending = self.map.remove(sid)?;
        self.order.remove(&pending.seq);
        (now.saturating_duration_since(pending.created) < lifetime).then_some(pending)
    }

    /// Drops the oldest session; `false` when there is none.
    fn drop_oldest(&mut self) -> bool {
        let Some((_, sid)) = self.order.pop_first() else {
            return false;
        };
        self.map.remove(&sid);
        true
    }
}

#[cfg(test)]
#[cfg(feature = "rustcrypto")]
mod tests {
    use whitetext_security::crypto::rustcrypto::provider;

    use super::*;

    fn state(sid: &str) -> ServerFirst {
        let mechanism = Mechanism::ScramSha256;
        let first = ClientFirst::parse(mechanism, b"n,,n=user,r=abc", &Limits::DEFAULT).unwrap();
        let stored = StoredCredentials::fake(provider(), mechanism, &[1; 32], "user", 1).unwrap();
        ServerFirst::with_nonce(provider(), &first, &stored, "def", sid).unwrap()
    }

    #[test]
    fn sessions_are_bounded_used_once_and_expire() {
        let lifetime = Duration::from_secs(10);
        let t0 = Instant::now();
        let mut sessions = Sessions::new(2);
        sessions.insert(state("a"), None, t0, lifetime);
        sessions.insert(state("b"), None, t0, lifetime);
        // Full: `a`, the oldest, makes room.
        sessions.insert(state("c"), None, t0, lifetime);
        assert_eq!(sessions.map.len(), 2);
        assert_eq!(sessions.order.len(), 2);
        assert!(sessions.take("a", t0, lifetime).is_none());
        assert!(sessions.take("b", t0, lifetime).is_some());
        // Used once.
        assert!(sessions.take("b", t0, lifetime).is_none());
        assert_eq!(sessions.order.len(), 1);
        // Expired: refused, and dropped.
        let later = t0 + lifetime;
        assert!(sessions.take("c", later, lifetime).is_none());
        assert!(sessions.map.is_empty() && sessions.order.is_empty());
        // Expired sessions make room before younger ones.
        sessions.insert(state("d"), None, t0, lifetime);
        sessions.insert(state("e"), None, later, lifetime);
        sessions.insert(state("f"), None, later, lifetime);
        assert!(sessions.take("e", later, lifetime).is_some());
        assert!(sessions.take("f", later, lifetime).is_some());
        // The same `sid` again replaces the session.
        sessions.insert(state("g"), None, later, lifetime);
        sessions.insert(state("g"), None, later, lifetime);
        assert_eq!((sessions.map.len(), sessions.order.len()), (1, 1));
        assert_eq!(Sessions::new(0).max, 1);
    }

    #[test]
    fn unknown_users_never_get_fewer_than_4096_iterations() {
        let service = RequireScram::new(
            provider(),
            "r",
            &[7; 32],
            |_: &str, _: Mechanism| None::<((), StoredCredentials)>,
            |_: Request<Body>, (): ()| async {
                Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
            },
        )
        .unwrap();
        assert_eq!(service.unknown_user_iterations, 4096);
        let service = service.unknown_user_iterations(100);
        assert_eq!(service.unknown_user_iterations, 4096);
        let service = service.unknown_user_iterations(10_000);
        assert_eq!(service.unknown_user_iterations, 10_000);
    }
}
