//! An authenticator for Mutual authentication (RFC 8120).

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use whitetext_core::auth::Credentials;
use whitetext_core::{HeaderName, RequestHead, ResponseHead, StatusCode};
use whitetext_security::crypto::CryptoProvider;
use whitetext_security::mutual::{
    self, AuthRealm, Client as MutualClient, ClientKex, ClientSession, Limits, MutualChallenge,
    PendingVfy, Sid, Target, Validation, VfyS,
};
use zeroize::Zeroizing;

use super::auth::{AuthError, AuthSession, Authenticator, Completed, Unauthorized, join};
use super::space::ProtectionSpace;

/// The most sessions kept for reuse; the oldest makes room for a new one.
const MAX_SESSIONS: usize = 8;

/// The most request paths remembered per session (RFC 8120 §5.1); the
/// oldest makes room for a new one.
const MAX_PATHS: usize = 16;

/// Answers Mutual challenges (RFC 8120, with the KAM3 algorithms of RFC
/// 8121) of one [`ProtectionSpace`] with a user name and a password,
/// checks that the server holds the user's credential, and reuses the
/// sessions it establishes.
///
/// Mutual takes two round trips after the first challenge, so the
/// authenticator works only through the session it gives each request
/// ([`Authenticator::session`]); [`Authenticator::respond`] answers
/// nothing. A first request goes:
///
/// 1. without credentials; the server answers 401-INIT, a `401` with a
///    `Mutual` challenge naming the algorithm, the validation method, the
///    authentication scope (`auth-scope`) and the realm;
/// 2. with a req-KEX-C1, the user name and the client's key share in
///    `Authorization: Mutual`; the server answers 401-KEX-S1, a `401` with
///    a session (`sid`) and its key share;
/// 3. with a req-VFY-C, the session and a verifier (`vkc`) for a new
///    nonce number (`nc`), which proves that the client knows the
///    password; the server answers with `Authentication-Info` holding its
///    own verifier (`vks`), which proves that it holds the user's
///    credential.
///
/// The response to a req-VFY-C must carry that proof: a response other
/// than `401` without `Authentication-Info`, or whose `vks` is not the
/// one of the session and nonce number, fails the request with
/// `ErrorKind::Authentication` (RFC 8120 §2.2: the client must not use
/// such a response), and so does a response other than `401` to a
/// req-KEX-C1, since the server left the exchange it asked for (§10.1).
/// `Authentication-Info` in a trailer section is not seen (§4.5 forbids
/// it there). A response that the client's cache answered on its own is
/// not checked; when the server confirmed a stored response with a `304`,
/// the `304` is.
///
/// # Challenges answered
///
/// A 401-INIT is answered when its request went to the space's origin,
/// its realm is the space's (any realm of the origin if the space has
/// none), its validation method is `host` (`tls-server-end-point` and
/// `tls-unique` need TLS channel bindings, which this phase of whitetext
/// cannot give), its algorithm is one that the provider supports, and
/// its `auth-scope` covers the origin (RFC 8120 §5; a wildcard scope over
/// a public suffix such as `*.com` is not detected). The first such
/// challenge is answered, whatever its `reason`. The value `vh` that
/// binds the verifiers to the server (§7) is the request's scheme, host
/// and port.
///
/// A request answers at most what RFC 8120 §10 lets it: one req-KEX-C1
/// (§10.1), the req-VFY-C of its 401-KEX-S1, and before the key exchange
/// one req-VFY-C of a kept session. A `401` to a req-KEX-C1 other than
/// the 401-KEX-S1 of its realm, and any `401` to a req-VFY-C (a 401-INIT
/// with `reason=auth-failed` when the server refused the password, say)
/// goes to the caller, so the password is not tried twice; the
/// exceptions are a 401-STALE to a req-VFY-C of a kept session, which gets
/// a new key exchange, and a `401` to a req-VFY-C of a kept session that
/// holds only 401-INIT challenges of other realms, which the request
/// answers once as if it had gone without credentials. A `401` is never
/// authenticated, whatever it says, and a refused password is not
/// forgotten: the next request tries it again, from a new key exchange.
///
/// Only the responses to Mutual credentials are checked. A response to a
/// request that went without them (no kept session covered it, and the
/// server did not answer `401`) proves nothing about the server: the
/// client cannot tell a public resource from one whose challenge an
/// attacker on the path removed.
///
/// # Sessions
///
/// A session whose `vks` verified is kept, shared by every request
/// behind a lock, for the `time` that the server's 401-KEX-S1 suggested
/// (none if it is 0), for at most 8 realms (the oldest session makes
/// room for a new one), one per realm. A request then goes out with a
/// req-VFY-C of that session and the next nonce number from
/// [`AuthSession::initial`], which saves the key exchange and the first
/// challenge (RFC 8120 §2.3, case B), when:
///
/// - it goes to the session's server (scheme, host and port: sessions
///   are local to a server, §6), which its protection space admits for
///   the session's realm;
/// - its path is covered by the `path` of the 401-KEX-S1 (§4.3, read by
///   `mutual::ClientSession::covers`: absolute paths and URIs of the
///   server, compared segment by segment, a path with a dot segment
///   matching nothing), or is the path of a request that the session
///   authenticated before (the last 16 are remembered, §5.1);
/// - exactly one kept session matches it (§5.1 leaves the choice open:
///   with two, the request goes without credentials).
///
/// Without `path` in the 401-KEX-S1, only the paths of authenticated
/// requests are covered, since a req-VFY-C to a resource that Mutual does
/// not protect gets a response without `vks`, which fails the request.
/// The same goes for a `path` broader than the realm: with `path="/"`,
/// every request to the server goes with a req-VFY-C, and the requests
/// for its public resources fail.
///
/// When the server answers a 401-INIT to a request without credentials for the
/// realm of a kept session, the request answers with a req-VFY-C of that
/// session (§10.2, steps 7 and 8). A `401` to a req-VFY-C of a kept session
/// discards the session (§10.1), unless it holds only 401-INIT challenges of
/// other realms: the request was then in another realm than the session's,
/// which stays (once per request: a second such `401`, to the session the
/// request then reused, discards that one). On a 401-STALE, the request runs
/// one new key exchange. A session whose nonce numbers ran out (`nc-max`) or
/// whose response failed its check is discarded too.
///
/// # Transport
///
/// Mutual never sends the password, nor anything that an eavesdropper or
/// a fake server could test passwords against offline (RFC 8120 §17.1),
/// and `validation=host` keeps a malicious server from relaying a
/// client's exchange to another server. Over `http`, though, nothing
/// protects the messages: the verifiers cover neither the request nor
/// the response (their method, target, fields and content), so an
/// attacker on the path reads everything, and can change a request that
/// the server will authenticate or a response that the client will
/// accept with a valid `vks`. The authenticator therefore answers only for
/// an `https` origin unless [`allow_insecure_http`](Self::allow_insecure_http)
/// says otherwise, as the other password schemes do, so that a caller
/// does not take for authenticated the messages of a connection that an
/// attacker controls. The client speaks `http` only until the TLS
/// integration, so it needs that opt-in for now: use it only on networks
/// where active attackers are not a concern, such as loopback.
///
/// Once the client speaks `https`, RFC 8120 §7 asks for
/// `tls-server-end-point` there, which needs the TLS integration's
/// channel bindings: until then, the authenticator would answer `host`
/// over `https` too.
///
/// The user name and password are cleared when the authenticator is
/// dropped, the kept session secrets when their sessions are, and none
/// of them is shown by `Debug`.
///
/// ```no_run
/// # #[cfg(feature = "rustcrypto")]
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client::{Client, MutualAuthenticator, ProtectionSpace};
/// use whitetext::security::crypto::rustcrypto::provider;
///
/// let space = ProtectionSpace::new("http://127.0.0.1:8080")?.with_realm("api");
/// let authenticator =
///     MutualAuthenticator::new(provider(), space, "user", "pencil")?.allow_insecure_http(true);
/// let client = Client::builder().authenticator(authenticator).build();
/// // A key exchange, then one round trip per request on the session.
/// let response = client.get("http://127.0.0.1:8080/resource").await?;
/// let again = client.get("http://127.0.0.1:8080/resource").await?;
/// # Ok(())
/// # }
/// ```
pub struct MutualAuthenticator {
    provider: &'static CryptoProvider,
    space: ProtectionSpace,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    allow_insecure_http: bool,
    limits: Limits,
    sessions: Mutex<Vec<Kept>>,
}

/// A session kept for reuse.
struct Kept {
    session: ClientSession,
    /// When its 401-KEX-S1 arrived.
    since: Instant,
    /// The paths of requests that it authenticated, the newest last.
    paths: Vec<String>,
}

impl Kept {
    fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.since) >= Duration::from_secs(self.session.time())
    }

    fn is(&self, target: &Target, sid: &Sid) -> bool {
        self.session.target() == target && self.session.sid() == sid
    }
}

impl MutualAuthenticator {
    /// An authenticator that sends `username` and `password` to `space`,
    /// with the groups, hashes and randomness of `provider`.
    ///
    /// Fails with `mutual::Error::InvalidUsername` if the user name does
    /// not conform to UsernameCasePreserved, userpart by userpart, or with
    /// `mutual::Error::InvalidPassword` if the password does not conform
    /// to OpaqueString (RFC 8120 §9, with RFC 8265), so that such a name
    /// fails here rather than at the first challenge. Challenges of an
    /// algorithm that the provider lacks go unanswered.
    pub fn new(
        provider: &'static CryptoProvider,
        space: ProtectionSpace,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self, mutual::Error> {
        let username = Zeroizing::new(username.into());
        let password = Zeroizing::new(password.into());
        let probe = Target::new("http", "localhost", 80)?;
        MutualClient::new(provider, probe, &username, &password)?;
        Ok(Self {
            provider,
            space,
            username,
            password,
            allow_insecure_http: false,
            limits: Limits::DEFAULT,
            sessions: Mutex::new(Vec::new()),
        })
    }

    /// Whether the credentials may be used with an `http` origin (default
    /// `false`). Mutual does not expose the password there, but nothing
    /// protects the requests and responses that it authenticates, which
    /// an attacker on the path can read and change. Until the TLS
    /// integration, the client speaks only `http`, so the authenticator
    /// answers nothing without it.
    pub fn allow_insecure_http(mut self, allowed: bool) -> Self {
        self.allow_insecure_http = allowed;
        self
    }

    /// The bounds of the server's messages (default `Limits::DEFAULT`:
    /// strings of at most 2048 octets, session identifiers of at most 64).
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The protection space the credentials are for.
    pub fn space(&self) -> &ProtectionSpace {
        &self.space
    }

    /// Forgets the kept sessions: the next requests start with a key
    /// exchange.
    pub fn forget_sessions(&self) {
        self.lock().clear();
    }

    // The lock guards no invariant that a panic could break: each kept
    // session changes by one call of `ClientSession`.
    fn lock(&self) -> MutexGuard<'_, Vec<Kept>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether credentials for `space` may answer to `request`.
    fn admits(&self, request: &RequestHead, space: &AuthRealm) -> bool {
        space.validation == Validation::Host
            && self
                .space
                .admits(request, Some(&space.realm), self.allow_insecure_http)
    }

    /// A req-VFY-C of the one kept session that covers `request`.
    fn preempt(&self, request: &RequestHead) -> Option<(Credentials, Reused)> {
        let target = target(request)?;
        let path = request.path.as_ref()?.path();
        let mut kept = self.lock();
        let now = Instant::now();
        kept.retain(|k| !k.expired(now));
        let mut matching = kept.iter().enumerate().filter(|(_, k)| {
            k.session.target() == &target
                && self.admits(request, k.session.space())
                && (k.session.covers(path) || k.paths.iter().any(|p| p == path))
        });
        let (i, _) = matching.next()?;
        if matching.next().is_some() {
            // Which realm the path is in is not known.
            return None;
        }
        next_request(&mut kept, i)
    }

    /// A req-VFY-C of the kept session of `space` at `target`.
    fn reuse(&self, target: &Target, space: &AuthRealm) -> Option<(Credentials, Reused)> {
        let mut kept = self.lock();
        let now = Instant::now();
        kept.retain(|k| !k.expired(now));
        let i = kept
            .iter()
            .position(|k| k.session.target() == target && k.session.space() == space)?;
        next_request(&mut kept, i)
    }

    /// Keeps `session`, which `path` authenticated, in place of the
    /// session of its server and realm.
    fn keep(&self, session: ClientSession, since: Instant, path: Option<String>) {
        if session.time() == 0 {
            return;
        }
        let mut kept = self.lock();
        kept.retain(|k| {
            k.session.target() != session.target() || k.session.space() != session.space()
        });
        if kept.len() >= MAX_SESSIONS {
            kept.remove(0);
        }
        kept.push(Kept {
            session,
            since,
            paths: path.into_iter().collect(),
        });
    }

    /// Remembers that the session `sid` of `target` authenticated `path`.
    fn remember(&self, target: &Target, sid: &Sid, path: Option<String>) {
        let Some(path) = path else {
            return;
        };
        let mut kept = self.lock();
        if let Some(k) = kept.iter_mut().find(|k| k.is(target, sid))
            && !k.paths.contains(&path)
        {
            if k.paths.len() >= MAX_PATHS {
                k.paths.remove(0);
            }
            k.paths.push(path);
        }
    }

    /// Discards the session `sid` of `target`.
    fn discard(&self, target: &Target, sid: &Sid) {
        self.lock().retain(|k| !k.is(target, sid));
    }
}

/// The next req-VFY-C of kept session `i`, which is discarded if it has
/// no nonce numbers left.
fn next_request(kept: &mut Vec<Kept>, i: usize) -> Option<(Credentials, Reused)> {
    let session = &mut kept.get_mut(i)?.session;
    let Ok((vfy, pending)) = session.request() else {
        kept.remove(i);
        return None;
    };
    let reused = Reused {
        target: session.target().clone(),
        space: session.space().clone(),
        sid: session.sid().clone(),
        pending,
    };
    Some((vfy.to_credentials().ok()?, reused))
}

/// The server of `request`, for `vh` (RFC 8120 §7).
fn target(request: &RequestHead) -> Option<Target> {
    let (scheme, authority) = (request.scheme.as_ref()?, request.authority.as_ref()?);
    let port = authority.port().or(scheme.default_port())?;
    Target::new(scheme.as_str(), authority.host(), port).ok()
}

impl Authenticator for MutualAuthenticator {
    /// Answers nothing: Mutual takes several round trips, which only the
    /// session of [`Authenticator::session`] can follow.
    fn respond(&self, _unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        None
    }

    fn session(&self, _request: &RequestHead) -> Option<Box<dyn AuthSession + '_>> {
        Some(Box::new(MutualSession {
            authenticator: self,
            state: State::Start,
            exchanged: false,
            rerouted: false,
        }))
    }
}

/// A req-VFY-C sent from a kept session.
struct Reused {
    target: Target,
    space: AuthRealm,
    sid: Sid,
    pending: PendingVfy,
}

/// Where the exchange of a request stands.
enum State {
    /// No Mutual credentials sent.
    Start,
    /// A req-KEX-C1 sent.
    Kex(ClientKex),
    /// A req-VFY-C of a kept session sent.
    Reused(Reused),
    /// A req-VFY-C of the session of this request's key exchange sent.
    Fresh {
        session: ClientSession,
        since: Instant,
        pending: PendingVfy,
    },
    /// Nothing more to answer or check.
    Done,
}

/// The authentication of one request by a [`MutualAuthenticator`].
struct MutualSession<'a> {
    authenticator: &'a MutualAuthenticator,
    state: State,
    /// Whether the request sent a req-KEX-C1: only one per request
    /// (RFC 8120 §10.1).
    exchanged: bool,
    /// Whether a req-VFY-C of a kept session met the 401-INIT of other
    /// realms only, which the request then answered: only once.
    rerouted: bool,
}

impl MutualSession<'_> {
    /// Answers a 401-INIT to a request without Mutual credentials: a
    /// req-VFY-C of a kept session of the realm, or a req-KEX-C1.
    fn start(
        &mut self,
        request: &RequestHead,
        challenges: &[MutualChallenge],
    ) -> Option<Credentials> {
        let auth = self.authenticator;
        let target = target(request)?;
        for challenge in challenges {
            let MutualChallenge::Init(init) = challenge else {
                continue;
            };
            if !auth.admits(request, &init.space) {
                continue;
            }
            if let Some((credentials, reused)) = auth.reuse(&target, &init.space) {
                self.state = State::Reused(reused);
                return Some(credentials);
            }
            if let Some(credentials) = self.exchange(request, &target, &init.space) {
                return Some(credentials);
            }
        }
        None
    }

    /// A req-KEX-C1 for `space`.
    fn exchange(
        &mut self,
        request: &RequestHead,
        target: &Target,
        space: &AuthRealm,
    ) -> Option<Credentials> {
        let auth = self.authenticator;
        if self.exchanged || !auth.admits(request, space) {
            return None;
        }
        let client = MutualClient::new(
            auth.provider,
            target.clone(),
            &auth.username,
            &auth.password,
        )
        .ok()?;
        let (kex_c1, kex) = client.key_exchange(space).ok()?;
        let credentials = kex_c1.to_credentials().ok()?;
        self.exchanged = true;
        self.state = State::Kex(kex);
        Some(credentials)
    }
}

impl AuthSession for MutualSession<'_> {
    fn initial(&mut self, request: &RequestHead) -> Option<Credentials> {
        let (credentials, reused) = self.authenticator.preempt(request)?;
        self.state = State::Reused(reused);
        Some(credentials)
    }

    fn respond(&mut self, unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        let auth = self.authenticator;
        let challenges: Vec<MutualChallenge> = unauthorized
            .challenges
            .iter()
            .filter_map(|c| MutualChallenge::parse(c, &auth.limits).ok())
            .collect();
        match std::mem::replace(&mut self.state, State::Done) {
            State::Start => self.start(unauthorized.request, &challenges),
            State::Kex(kex) => {
                // Only the 401-KEX-S1 of the exchange's realm.
                let kex_s1 = challenges.iter().find_map(|c| match c {
                    MutualChallenge::KexS1(k) if k.space == *kex.space() => Some(k),
                    _ => None,
                })?;
                let since = Instant::now();
                let mut session = kex.finish(kex_s1).ok()?;
                let (vfy, pending) = session.request().ok()?;
                let credentials = vfy.to_credentials().ok()?;
                self.state = State::Fresh {
                    session,
                    since,
                    pending,
                };
                Some(credentials)
            }
            State::Reused(reused) => {
                if !self.rerouted
                    && let Some(others) = other_realms(&challenges, &reused.space)
                {
                    // The request is in another realm than the session
                    // that covered it (RFC 8120 §5.1 leaves that a
                    // guess): the server did not judge the session,
                    // which stays, and the request answers as a request
                    // without credentials would.
                    self.rerouted = true;
                    return self.start(unauthorized.request, &others);
                }
                // A `401` to a req-VFY-C: the session is unusable.
                auth.discard(&reused.target, &reused.sid);
                let stale = challenges.iter().any(|c| {
                    matches!(c, MutualChallenge::Init(init)
                        if init.is_stale() && init.space == reused.space)
                });
                if !stale {
                    return None;
                }
                self.exchange(unauthorized.request, &reused.target, &reused.space)
            }
            // A `401` to the req-VFY-C of a new session: the server
            // refused the password, and another try would be another
            // guess.
            State::Fresh { .. } | State::Done => None,
        }
    }

    fn finish(&mut self, completed: &Completed<'_>) -> Result<(), AuthError> {
        // The server's own answer to the last message: the response, or
        // the `304` that confirmed a stored one.
        let response = match (completed.from_cache, completed.revalidated) {
            (false, _) => completed.response,
            (true, Some(confirmation)) => confirmation,
            (true, None) => return Ok(()),
        };
        let auth = self.authenticator;
        let state = std::mem::replace(&mut self.state, State::Done);
        if response.status == StatusCode::UNAUTHORIZED {
            if let State::Reused(reused) = &state {
                auth.discard(&reused.target, &reused.sid);
            }
            return Ok(());
        }
        let path = completed.request.path.as_ref().map(|p| p.path().to_owned());
        match state {
            State::Start | State::Done => Ok(()),
            // The server answered the req-KEX-C1 with something other than
            // its 401-KEX-S1: the exchange it asked for did not happen, and
            // nothing proves who answered (RFC 8120 §10.1).
            State::Kex(_) => Err(MutualFailure::SkippedExchange.into()),
            State::Reused(reused) => match check(response, &reused.pending, &auth.limits) {
                Ok(()) => {
                    auth.remember(&reused.target, &reused.sid, path);
                    Ok(())
                }
                Err(error) => {
                    auth.discard(&reused.target, &reused.sid);
                    Err(error)
                }
            },
            State::Fresh {
                session,
                since,
                pending,
            } => {
                check(response, &pending, &auth.limits)?;
                auth.keep(session, since, path);
                Ok(())
            }
        }
    }
}

/// The 401-INIT challenges of `challenges`, if they are all of other
/// realms than `space`.
fn other_realms(challenges: &[MutualChallenge], space: &AuthRealm) -> Option<Vec<MutualChallenge>> {
    let mut others = Vec::new();
    for challenge in challenges {
        match challenge {
            MutualChallenge::Init(init) if init.space != *space => others.push(challenge.clone()),
            _ => return None,
        }
    }
    (!others.is_empty()).then_some(others)
}

/// Checks the 200-VFY-S of `response` against the req-VFY-C of `pending`.
fn check(response: &ResponseHead, pending: &PendingVfy, limits: &Limits) -> Result<(), AuthError> {
    let info = join(response.headers.get_all(HeaderName::AUTHENTICATION_INFO))
        .ok_or(MutualFailure::MissingVks)?;
    let vfy_s = VfyS::parse(&info, limits)?;
    pending.verify(&vfy_s)?;
    Ok(())
}

/// Why a response fails a request, besides a `mutual::Error`.
#[derive(Debug)]
enum MutualFailure {
    /// The response to a req-VFY-C has no `Authentication-Info`: the
    /// server did not prove that it holds the user's credential.
    MissingVks,
    /// The response to a req-KEX-C1 is not a `401`.
    SkippedExchange,
}

impl fmt::Display for MutualFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingVks => "Mutual: the response to a req-VFY-C has no vks",
            Self::SkippedExchange => "Mutual: the server answered a req-KEX-C1 without a challenge",
        })
    }
}

impl std::error::Error for MutualFailure {}

impl fmt::Debug for MutualAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MutualAuthenticator")
            .field("space", &self.space)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}
