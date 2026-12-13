//! A service that requires Digest credentials (RFC 7616).

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use whitetext_core::{HeaderName, Request, Response, ResponseHead, StatusCode};
use whitetext_security::digest_auth::{
    self, Algorithm, DigestCredentials, DigestServer, NonceCheck, NonceKey, NonceUse, Qop,
    RequestInfo, StoredSecret, Username,
};

use super::Service;
use super::auth::{self, AuthenticatedService};
use crate::body::Body;

/// How long a nonce is valid by default: 300 seconds.
const DEFAULT_NONCE_LIFETIME: Duration = Duration::from_secs(300);

/// How many nonces the replay store holds by default: 16384.
pub const DEFAULT_MAX_NONCES: usize = 16_384;

/// How many nonce counts of a nonce the replay store tells apart: 64.
///
/// The window spans 64 counts, the highest seen included, so counts that
/// arrive out of order are each accepted once while they are less than 64
/// below the highest; a lower count is refused as a replay.
pub const NONCE_COUNT_WINDOW: u32 = 64;

/// Wraps an [`AuthenticatedService`] so that only requests with Digest
/// credentials (RFC 7616) that verify reach it, with the identity that
/// the caller's lookup returned.
///
/// The wrapper drives a `DigestServer` of the caller (its realm,
/// algorithms, `userhash`, `opaque` and `domain`) with the quality of
/// protection `auth` only: `auth-int` would need the whole request body
/// before the service runs and the whole response body before its head
/// is sent. It answers:
///
/// - a request without credentials, or with another scheme: `401
///   (Unauthorized)` with one challenge per algorithm and a fresh nonce;
/// - wrong credentials (unknown user, wrong password, a nonce that is not
///   the server's, a replayed nonce count): the same `401`;
/// - credentials on a nonce that expired: `401` with `stale=true`, which
///   clients answer without asking the user (§3.3);
/// - improper credentials (an `Authorization` that does not parse or
///   appears twice, missing parameters, an algorithm or `opaque` the
///   server did not offer, a `uri` that is not the request target):
///   `400 (Bad Request)`;
/// - verified credentials: the service's response with
///   `Authentication-Info` (`rspauth`, `qop`, `cnonce`, `nc`; §3.5),
///   which lets the client check that the server knows the password.
///
/// # Lookup
///
/// The lookup gets the user name (enforced under `charset=UTF-8`, or the
/// hash of `userhash=true`) and the algorithm, and returns the identity
/// to give the service and the user's `StoredSecret`, a password or an
/// `H(A1)` (which `DigestServer::ha1` computes), or `None` for an unknown
/// user. It is synchronous, as `DigestServer::verify` calls it between
/// steps that take the same time for known and unknown users: keep the
/// secrets in memory, and make the lookup take as long whether the user
/// exists or not.
///
/// # Nonces and replays
///
/// Nonces come from the caller's `NonceKey`: a timestamp and a MAC under
/// the server's secret, bound to the realm, so they need no state until a
/// client uses them. They are valid for
/// [`nonce_lifetime`](Self::nonce_lifetime) (300 s by default), by the
/// system clock in seconds. Servers that share the key's secret accept
/// each other's nonces.
///
/// The nonce counts of verified requests go into an in-memory store, so
/// that a replayed request is refused (§3.3, §5.5): per nonce, the
/// highest count and which of the [`NONCE_COUNT_WINDOW`] counts up to it
/// were seen, so that concurrent requests may arrive out of order. A
/// request refused for its nonce's age, or for a nonce further in the
/// future than the key's clock skew, is recorded too. The store holds at
/// most [`max_nonces`](Self::max_nonces) nonces ([`DEFAULT_MAX_NONCES`]
/// by default, a few hundred octets each), and forgets a nonce in two
/// ways:
///
/// - once it is older than the lifetime, when the nonce is stale anyway;
/// - when a new nonce needs room in a full store: the nonce issued first
///   (the oldest by its timestamp, whatever its use) makes way for one
///   issued in the same second or later.
///
/// The store keeps the latest issue time of a nonce it forgot, or refused
/// as stale without holding it, and takes any nonce issued then or before
/// that it does not hold for stale. So a request recorded once is never
/// accepted again, whatever the system clock does: the replay gets
/// `stale=true` or is refused. The one request the store does not record
/// is one on a nonce further ahead of the clock than both the clock skew
/// and the lifetime, which it refuses: such a request is accepted if
/// replayed once the clock is within the skew of the nonce's time. Such a
/// nonce exists only if the clock stepped back by more than the lifetime
/// since issuing it, or a server sharing the key has a clock that far
/// ahead.
///
/// A request on a new nonce issued after that time, and no earlier than
/// the oldest nonce the store holds, is never refused for want of room.
/// Other new nonces get `stale=true`: the client of this crate answers
/// one `401` per request, so a stale answer to the credentials it sent
/// in reply to a challenge makes its request fail. A client that can
/// authenticate, and so make the server verify requests on fresh nonces,
/// can fill the store with nonces of the current second, and so make the
/// requests of other clients fail as stale while it sustains more than
/// `max_nonces` verified requests in one issue second. Size `max_nonces`
/// to the peak of verified requests per second (the client of this crate
/// uses a new nonce for every request); the default is far above what
/// one server verifies in practice. Servers with users that do not trust
/// each other should also limit the rate of requests per identity, in
/// the service or in front of the server. Each server keeps its own
/// store, so a request replayed to another server that shares the key is
/// not detected.
///
/// The store forgets nonces by their timestamps, so a nonce ahead of the
/// clock, from a server sharing the key whose clock is ahead (within the
/// skew), or issued before the clock stepped back, can push that issue
/// time past the clock: the server's own nonces are then all stale until
/// its clock passes it.
///
/// The server speaks only `http` until the TLS integration: Digest
/// protects the password but not the messages (RFC 7616 §5).
///
/// ```no_run
/// # #[cfg(feature = "rustcrypto")]
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::security::crypto::rustcrypto::provider;
/// use whitetext::security::digest_auth::{
///     Algorithm, DigestServer, NonceKey, StoredSecret, Username,
/// };
/// use whitetext::server::{RequireDigest, Server};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let server = DigestServer::new(provider(), "api@example.org")?
///     .with_algorithms(&[Algorithm::Sha512_256, Algorithm::Sha256])?;
/// // At least 32 octets of secret randomness, kept by the server.
/// let secret = [0x42; 32];
/// let nonces = NonceKey::new(provider(), &secret)?;
/// let service = RequireDigest::new(
///     server,
///     nonces,
///     |user: &Username, _algorithm: Algorithm| match user {
///         Username::Plain(name) if name == "Mufasa" => {
///             Some((name.clone(), StoredSecret::password("Mufasa", "Circle of Life")))
///         }
///         _ => None,
///     },
///     |_request: Request<Body>, user: String| async move {
///         Response::new(ResponseHead::new(StatusCode::OK), Body::from(format!("hello {user}")))
///     },
/// )?;
/// Server::bind("127.0.0.1:8080").await?.serve(service).await?;
/// # Ok(())
/// # }
/// ```
pub struct RequireDigest<S, F> {
    inner: S,
    lookup: F,
    server: DigestServer,
    nonces: NonceKey,
    /// The realm, the context the nonces are bound to.
    realm: Vec<u8>,
    lifetime: u64,
    counts: Mutex<NonceCounts>,
}

impl<S, F> RequireDigest<S, F> {
    /// Requires Digest credentials that `server` verifies with `lookup`,
    /// on nonces of `nonces` bound to the server's realm, before `inner`
    /// answers.
    ///
    /// The server's qualities of protection become `auth` only; this
    /// fails if the server refuses that (`DigestServer::with_qops`).
    pub fn new(
        server: DigestServer,
        nonces: NonceKey,
        lookup: F,
        inner: S,
    ) -> Result<Self, digest_auth::Error> {
        let server = server.with_qops(&[Qop::Auth])?;
        let realm = server.realm().to_vec();
        Ok(Self {
            inner,
            lookup,
            server,
            nonces,
            realm,
            lifetime: DEFAULT_NONCE_LIFETIME.as_secs(),
            counts: Mutex::new(NonceCounts::new(DEFAULT_MAX_NONCES)),
        })
    }

    /// How long a nonce is valid, in whole seconds (default 300 s). A
    /// request on an older one gets `stale=true`.
    ///
    /// The fraction of a second is dropped: under 1 s, a nonce is valid
    /// only in the second it was issued in, so most clients get a stale
    /// nonce on their first answer and fail if the next challenge is
    /// late too. Keep it to several seconds at least.
    pub fn nonce_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime.as_secs();
        self
    }

    /// The most nonces the replay store holds (default
    /// [`DEFAULT_MAX_NONCES`]); `0` is taken as 1, since the store must
    /// hold the nonce of a request to accept it.
    pub fn max_nonces(mut self, max: usize) -> Self {
        self.counts
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .max = max.max(1);
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// `401` with the challenges on a fresh nonce.
    fn challenge(&self, now: u64, stale: bool) -> Response<Body> {
        let challenges = self
            .nonces
            .issue(now, &self.realm)
            .and_then(|nonce| self.server.challenges(nonce.as_bytes(), stale));
        match challenges {
            Ok(challenges) => auth::challenge(StatusCode::UNAUTHORIZED, &challenges),
            Err(_) => status(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }

    /// Whether the nonce of verified credentials is fresh and its count
    /// new.
    ///
    /// The count goes into the store whenever the nonce is the server's,
    /// stale or from the future included, so that a request refused now
    /// is not accepted later if the clock steps back or catches up with
    /// the nonce. A nonce further in the future than both the clock skew
    /// and the lifetime is refused without being recorded, so that
    /// forgetting it cannot set the store's floor that far ahead.
    fn check_nonce(&self, nonce: &NonceUse<'_>, now: u64) -> NonceCheck {
        let (check, issued) =
            self.nonces
                .check_issued(nonce.nonce, now, self.lifetime, &self.realm);
        let Some(issued) = issued else {
            return NonceCheck::Invalid;
        };
        if check == NonceCheck::Invalid && issued.saturating_sub(now) > self.lifetime {
            return NonceCheck::Invalid;
        }
        let recorded = self
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(nonce.nonce, issued, nonce.nc, now, self.lifetime);
        match check {
            // From further in the future than the clock skew: recorded,
            // but refused.
            NonceCheck::Invalid => NonceCheck::Invalid,
            _ => recorded,
        }
    }
}

fn status(status: StatusCode) -> Response<Body> {
    Response::new(ResponseHead::new(status), Body::empty())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl<S, F, I> Service for RequireDigest<S, F>
where
    S: AuthenticatedService<I>,
    F: Fn(&Username, Algorithm) -> Option<(I, StoredSecret)> + Send + Sync + 'static,
    I: Send,
{
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        let now = unix_now();
        let credentials = match auth::authorization(request.headers()) {
            Ok(Some(credentials)) => credentials,
            Ok(None) => return self.challenge(now, false),
            Err(()) => return status(StatusCode::BAD_REQUEST),
        };
        let credentials = match DigestCredentials::parse(&credentials) {
            Ok(credentials) => credentials,
            Err(digest_auth::Error::NotDigest) => return self.challenge(now, false),
            Err(_) => return status(StatusCode::BAD_REQUEST),
        };
        let head = &request.head;
        // The request-target: the origin form, or the authority of
        // `CONNECT`.
        let target = match (&head.path, &head.authority) {
            (Some(path), _) => path.as_str(),
            (None, Some(authority)) => authority.as_str(),
            (None, None) => return status(StatusCode::BAD_REQUEST),
        };
        let info = RequestInfo::new(head.method.as_str(), target);
        let mut identity = None;
        let verified = self.server.verify(
            &credentials,
            &info,
            |user, algorithm| {
                let (id, secret) = (self.lookup)(user, algorithm)?;
                identity = Some(id);
                Some(secret)
            },
            |nonce| self.check_nonce(nonce, now),
        );
        let (verified, identity) = match (verified, identity) {
            (Ok(verified), Some(identity)) => (verified, identity),
            (Ok(_), None) => return status(StatusCode::INTERNAL_SERVER_ERROR),
            (Err(e), _) if e.status() == StatusCode::UNAUTHORIZED => {
                return self.challenge(now, e.is_stale());
            }
            (Err(e), _) => return status(e.status()),
        };
        let info = verified.authentication_info(None, None);
        // `H(A1)` is cleared now rather than after the service.
        drop(verified);
        let mut response = self.inner.call(request, identity).await;
        if let Ok(info) = info {
            response
                .headers_mut()
                .insert(HeaderName::AUTHENTICATION_INFO, info);
        }
        response
    }
}

impl<S: fmt::Debug, F> fmt::Debug for RequireDigest<S, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequireDigest")
            .field("inner", &self.inner)
            .field("server", &self.server)
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

/// The nonce counts seen per nonce, for refusing replays.
///
/// Every nonce that the store forgets, for its age or to make room, or
/// refuses as stale without holding it, is issued at or before `floor`;
/// a nonce it does not hold that was issued then or before may have been
/// seen, so it is stale.
struct NonceCounts {
    /// The counts and issue time of each nonce held.
    windows: HashMap<Vec<u8>, (u64, Window)>,
    /// The nonces held, by issue time, the oldest first.
    by_issue: BTreeSet<(u64, Vec<u8>)>,
    /// The latest issue time of a nonce forgotten or refused as stale
    /// without being held, if any.
    floor: Option<u64>,
    max: usize,
}

impl NonceCounts {
    fn new(max: usize) -> Self {
        Self {
            windows: HashMap::new(),
            by_issue: BTreeSet::new(),
            floor: None,
            max: max.max(1),
        }
    }

    /// Records `nc` on `nonce`, issued at `issued`, at `now`:
    /// [`NonceCheck::Invalid`] if it was seen (or is below the window of
    /// the highest count), [`NonceCheck::Stale`] if the nonce is older
    /// than `lifetime` or not held and issued no later than a forgotten
    /// one, and [`NonceCheck::Valid`] otherwise. Nonces older than
    /// `lifetime` are forgotten first; when the store is full, the
    /// oldest nonce makes room for one issued in the same second or
    /// later.
    ///
    /// Whatever `now` does between calls, a count recorded once is never
    /// [`NonceCheck::Valid`] again: its nonce stays held with the count
    /// seen, or is not held and issued no later than `floor`, which never
    /// goes down. A nonce refused as stale that is not held raises the
    /// floor to its issue time for that reason.
    fn record(
        &mut self,
        nonce: &[u8],
        issued: u64,
        nc: u32,
        now: u64,
        lifetime: u64,
    ) -> NonceCheck {
        while let Some((oldest, _)) = self.by_issue.first()
            && now.saturating_sub(*oldest) > lifetime
        {
            self.forget_oldest();
        }
        if now.saturating_sub(issued) > lifetime {
            // Not held, since older nonces were forgotten just now: the
            // floor keeps the request refused if the clock steps back.
            self.raise_floor(issued);
            return NonceCheck::Stale;
        }
        if let Some((_, window)) = self.windows.get_mut(nonce) {
            return if window.accept(nc) {
                NonceCheck::Valid
            } else {
                NonceCheck::Invalid
            };
        }
        if self.floor.is_some_and(|floor| issued <= floor) {
            return NonceCheck::Stale;
        }
        if self.windows.len() >= self.max {
            match self.by_issue.first() {
                Some((oldest, _)) if *oldest <= issued => self.forget_oldest(),
                // Older than all the store holds: refused, and so
                // forgotten at once.
                _ => {
                    self.raise_floor(issued);
                    return NonceCheck::Stale;
                }
            }
        }
        self.windows
            .insert(nonce.to_vec(), (issued, Window::new(nc)));
        self.by_issue.insert((issued, nonce.to_vec()));
        NonceCheck::Valid
    }

    /// Forgets the nonce issued first.
    fn forget_oldest(&mut self) {
        if let Some((issued, nonce)) = self.by_issue.pop_first() {
            self.windows.remove(&nonce);
            self.raise_floor(issued);
        }
    }

    fn raise_floor(&mut self, issued: u64) {
        self.floor = Some(self.floor.map_or(issued, |floor| floor.max(issued)));
    }
}

/// The counts seen on one nonce: the highest, and a bit for each of the
/// [`NONCE_COUNT_WINDOW`] counts below and at it (bit `k` for `max - k`).
struct Window {
    max: u32,
    seen: u64,
}

impl Window {
    fn new(nc: u32) -> Self {
        Self { max: nc, seen: 1 }
    }

    /// Whether `nc` is new, and records it.
    fn accept(&mut self, nc: u32) -> bool {
        if nc > self.max {
            let shift = nc - self.max;
            self.seen = self.seen.checked_shl(shift).unwrap_or(0) | 1;
            self.max = nc;
            return true;
        }
        let below = self.max - nc;
        if below >= NONCE_COUNT_WINDOW {
            return false;
        }
        let bit = 1u64 << below;
        let new = self.seen & bit == 0;
        self.seen |= bit;
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_refuse_repeats() {
        let mut w = Window::new(1);
        assert!(!w.accept(1));
        assert!(w.accept(3));
        assert!(w.accept(2));
        assert!(!w.accept(2));
        assert!(!w.accept(3));
        assert!(w.accept(66));
        // 66 - 64 = 2 is outside the window now.
        assert!(!w.accept(2));
        assert!(w.accept(4));
        assert!(!w.accept(4));
        assert!(w.accept(u32::MAX));
        assert!(!w.accept(u32::MAX));
        assert!(!w.accept(66));
    }

    #[test]
    fn counts_are_bounded_and_forgotten() {
        let mut counts = NonceCounts::new(2);
        assert_eq!(counts.record(b"a", 100, 1, 100, 10), NonceCheck::Valid);
        assert_eq!(counts.record(b"a", 100, 1, 100, 10), NonceCheck::Invalid);
        assert_eq!(counts.record(b"b", 105, 1, 105, 10), NonceCheck::Valid);
        // Full: the oldest, `a`, makes room for a newer nonce.
        assert_eq!(counts.record(b"c", 106, 1, 106, 10), NonceCheck::Valid);
        assert_eq!(counts.floor, Some(100));
        // `a` is forgotten, so any use of it is stale now.
        assert_eq!(counts.record(b"a", 100, 2, 106, 10), NonceCheck::Stale);
        assert_eq!(counts.record(b"z", 100, 1, 106, 10), NonceCheck::Stale);
        assert_eq!(counts.record(b"b", 105, 2, 106, 10), NonceCheck::Valid);
        // Older than all the store holds: stale, and never accepted later.
        assert_eq!(counts.record(b"d", 101, 1, 106, 10), NonceCheck::Stale);
        assert_eq!(counts.floor, Some(101));
        // Too old under the store's clock.
        assert_eq!(counts.record(b"e", 95, 1, 106, 10), NonceCheck::Stale);
        // Nonces older than the lifetime are forgotten, raising the floor.
        assert_eq!(counts.record(b"f", 117, 1, 117, 10), NonceCheck::Valid);
        assert_eq!(counts.windows.len(), 1);
        assert_eq!(counts.by_issue.len(), 1);
        assert_eq!(counts.floor, Some(106));
        // A request computed before that, on a nonce forgotten since, is
        // stale rather than new.
        assert_eq!(counts.record(b"c", 106, 2, 115, 10), NonceCheck::Stale);
        assert_eq!(counts.record(b"x", 1000, 1, 1000, 10), NonceCheck::Valid);
        assert_eq!(counts.windows.len(), 1);
    }

    #[test]
    fn a_refused_request_is_never_accepted_later() {
        // The review's case: one nonce held; a request on a newer one
        // makes room rather than being refused, and a replay of either is
        // refused for as long as the nonce is valid.
        let mut counts = NonceCounts::new(1);
        assert_eq!(counts.record(b"n1", 0, 1, 0, 3), NonceCheck::Valid);
        assert_eq!(counts.record(b"n2", 1, 1, 1, 3), NonceCheck::Valid);
        for now in 1..=4 {
            assert_ne!(counts.record(b"n1", 0, 1, now, 3), NonceCheck::Valid);
            assert_ne!(counts.record(b"n2", 1, 1, now, 3), NonceCheck::Valid);
        }
        // A nonce of the same second as the oldest held makes room too;
        // a nonce of the same second as a forgotten one is stale.
        let mut counts = NonceCounts::new(1);
        assert_eq!(counts.record(b"n1", 0, 1, 0, 3), NonceCheck::Valid);
        assert_eq!(counts.record(b"n2", 0, 1, 0, 3), NonceCheck::Valid);
        assert_eq!(counts.floor, Some(0));
        assert_eq!(counts.record(b"n1", 0, 2, 2, 3), NonceCheck::Stale);
        assert_eq!(counts.record(b"n3", 0, 1, 2, 3), NonceCheck::Stale);
        assert_eq!(counts.record(b"n2", 0, 1, 2, 3), NonceCheck::Invalid);
        assert_eq!(counts.record(b"n2", 0, 2, 2, 3), NonceCheck::Valid);
        // At least one nonce is held.
        assert_eq!(
            NonceCounts::new(0).record(b"n", 0, 1, 0, 3),
            NonceCheck::Valid
        );
    }

    #[test]
    fn a_request_refused_as_stale_stays_refused() {
        // Stale by age: the floor keeps it refused if the clock steps
        // back by a second.
        let mut counts = NonceCounts::new(16);
        assert_eq!(counts.record(b"r", 100, 1, 104, 3), NonceCheck::Stale);
        assert_eq!(counts.floor, Some(100));
        assert_eq!(counts.record(b"r", 100, 1, 103, 3), NonceCheck::Stale);
        assert_eq!(counts.record(b"r", 100, 1, 100, 3), NonceCheck::Stale);
        // The floor never goes down.
        assert_eq!(counts.record(b"s", 90, 1, 104, 3), NonceCheck::Stale);
        assert_eq!(counts.floor, Some(100));
    }
}

/// Tests through `RequireDigest::check_nonce`, with real nonces.
#[cfg(test)]
#[cfg(feature = "rustcrypto")]
mod nonce_tests {
    use std::collections::HashSet;

    use whitetext_security::crypto::rustcrypto::provider;

    use super::*;

    const REALM: &str = "r";

    fn require(max: usize, lifetime: u64, skew: u64) -> RequireDigest<(), ()> {
        let server = DigestServer::new(provider(), REALM).unwrap();
        let nonces = NonceKey::new(provider(), &[7; 32])
            .unwrap()
            .with_clock_skew(skew);
        RequireDigest::new(server, nonces, (), ())
            .unwrap()
            .nonce_lifetime(Duration::from_secs(lifetime))
            .max_nonces(max)
    }

    fn issue(r: &RequireDigest<(), ()>, at: u64) -> String {
        r.nonces.issue(at, REALM.as_bytes()).unwrap()
    }

    fn check(r: &RequireDigest<(), ()>, nonce: &str, nc: u32, now: u64) -> NonceCheck {
        let nonce = NonceUse {
            nonce: nonce.as_bytes(),
            nc,
            cnonce: b"c",
        };
        r.check_nonce(&nonce, now)
    }

    #[test]
    fn requests_are_refused_once_seen() {
        // A full store makes room for a newer nonce; neither request can
        // be replayed.
        let r = require(1, 3, 0);
        let (n1, n2) = (issue(&r, 100), issue(&r, 101));
        assert_eq!(check(&r, &n1, 1, 100), NonceCheck::Valid);
        assert_eq!(check(&r, &n2, 1, 101), NonceCheck::Valid);
        for now in 101..=110 {
            assert_ne!(check(&r, &n1, 1, now), NonceCheck::Valid);
            assert_ne!(check(&r, &n2, 1, now), NonceCheck::Valid);
        }
        // The same second: the second nonce takes the place of the first.
        let r = require(1, 3, 0);
        let (n1, n2) = (issue(&r, 100), issue(&r, 100));
        assert_eq!(check(&r, &n1, 1, 100), NonceCheck::Valid);
        assert_eq!(check(&r, &n2, 1, 100), NonceCheck::Valid);
        for now in 100..=110 {
            assert_ne!(check(&r, &n1, 1, now), NonceCheck::Valid);
            assert_ne!(check(&r, &n2, 1, now), NonceCheck::Valid);
        }
        // Nonces of other keys and contexts are invalid, and not held.
        let r = require(1, 3, 0);
        let other = NonceKey::new(provider(), &[8; 32]).unwrap();
        let foreign = other.issue(100, REALM.as_bytes()).unwrap();
        assert_eq!(check(&r, &foreign, 1, 100), NonceCheck::Invalid);
        let elsewhere = r.nonces.issue(100, b"other").unwrap();
        assert_eq!(check(&r, &elsewhere, 1, 100), NonceCheck::Invalid);
        assert_eq!(check(&r, "nonce", 1, 100), NonceCheck::Invalid);
        assert!(r.counts.lock().unwrap().windows.is_empty());
    }

    #[test]
    fn a_stale_request_is_refused_after_the_clock_steps_back() {
        let r = require(16, 3, 0);
        let n = issue(&r, 100);
        assert_eq!(check(&r, &n, 1, 104), NonceCheck::Stale);
        assert_eq!(check(&r, &n, 1, 103), NonceCheck::Stale);
        assert_eq!(check(&r, &n, 1, 100), NonceCheck::Stale);
    }

    #[test]
    fn requests_on_nonces_from_the_future() {
        // Ahead by more than the skew but no more than the lifetime:
        // refused and recorded, so still refused once the clock catches
        // up.
        let r = require(16, 10, 2);
        let n = issue(&r, 100);
        assert_eq!(check(&r, &n, 1, 95), NonceCheck::Invalid);
        assert_eq!(check(&r, &n, 1, 100), NonceCheck::Invalid);
        assert_eq!(check(&r, &n, 2, 100), NonceCheck::Valid);
        assert_eq!(check(&r, &n, 2, 98), NonceCheck::Invalid);
        // Within the skew: accepted.
        let n = issue(&r, 100);
        assert_eq!(check(&r, &n, 1, 98), NonceCheck::Valid);
        assert_eq!(check(&r, &n, 1, 100), NonceCheck::Invalid);
        // Ahead by more than the skew and the lifetime: refused without
        // being recorded, the one request the store does not remember.
        let n = issue(&r, 100);
        assert_eq!(check(&r, &n, 1, 89), NonceCheck::Invalid);
        assert_eq!(r.counts.lock().unwrap().windows.len(), 2);
        assert_eq!(check(&r, &n, 1, 100), NonceCheck::Valid);
        assert_eq!(check(&r, &n, 1, 100), NonceCheck::Invalid);
    }

    #[test]
    fn a_peer_ahead_can_make_own_nonces_stale() {
        // A server sharing the key whose clock is 5 s ahead fills the
        // store: forgetting its nonces sets the floor past this clock,
        // and this server's own nonces are stale until it catches up.
        let r = require(2, 300, 5);
        for _ in 0..3 {
            let peer = issue(&r, 1005);
            assert_eq!(check(&r, &peer, 1, 1000), NonceCheck::Valid);
        }
        assert_eq!(r.counts.lock().unwrap().floor, Some(1005));
        let own = issue(&r, 1003);
        assert_eq!(check(&r, &own, 1, 1003), NonceCheck::Stale);
        let own = issue(&r, 1006);
        assert_eq!(check(&r, &own, 1, 1006), NonceCheck::Valid);
    }

    #[test]
    fn a_store_sized_for_the_rate_refuses_nothing() {
        // Ten requests a second, each on a fresh nonce: a store of ten
        // nonces or more takes every one at the first try.
        for max in [10, 16] {
            let r = require(max, 300, 5);
            for i in 0..300 {
                let now = 10_000 + i / 10;
                let n = issue(&r, now);
                assert_eq!(check(&r, &n, 1, now), NonceCheck::Valid);
            }
        }
        // Beyond: each request past `max` in a second is stale.
        let r = require(4, 300, 5);
        let results: Vec<_> = (0..6)
            .map(|_| check(&r, &issue(&r, 10_000), 1, 10_000))
            .collect();
        assert_eq!(results[..4], [NonceCheck::Valid; 4]);
        assert_eq!(results[4..], [NonceCheck::Valid, NonceCheck::Stale]);
    }

    /// A xorshift generator, for a fixed sequence of cases.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n.max(1)
        }
    }

    /// A random sequence of requests, with the clock moving both ways by
    /// small and large steps and nonces from this server and from one
    /// ahead within the skew: no request whose count reached the store is
    /// accepted twice, and the store stays bounded.
    fn model(seed: u64) {
        let mut rng = Rng(seed);
        let max = 1 + rng.below(4) as usize;
        let lifetime = rng.below(6);
        let skew = rng.below(4);
        let r = require(max, lifetime, skew);
        let jump = 2 * lifetime + skew + 4;
        let mut now = 1_000u64;
        // Each nonce with its issue time.
        let mut nonces: Vec<(String, u64)> = Vec::new();
        let mut recorded = HashSet::new();
        for step in 0..200 {
            match rng.below(12) {
                0..=3 => now += rng.below(3),
                4 => now = now.saturating_sub(rng.below(3)),
                5 => now += rng.below(jump),
                6 => now = now.saturating_sub(rng.below(jump)),
                _ => {}
            }
            if nonces.is_empty() || rng.below(3) == 0 {
                let at = now + rng.below(skew + 1);
                nonces.push((issue(&r, at), at));
            }
            let i = rng.below(nonces.len() as u64) as usize;
            let (nonce, at) = (&nonces[i].0, nonces[i].1);
            let nc = 1 + rng.below(4) as u32;
            let result = check(&r, nonce, nc, now);
            let case = format!("seed {seed} step {step}: nonce {i} of {at}, nc {nc}, now {now}");
            if result == NonceCheck::Valid {
                assert!(!recorded.contains(&(i, nc)), "replay accepted, {case}");
                assert!(now.saturating_sub(at) <= lifetime, "{case}");
                assert!(at.saturating_sub(now) <= skew, "{case}");
            }
            // Every request is recorded but one on a nonce further ahead
            // than both the skew and the lifetime.
            if at <= now + skew || at - now <= lifetime {
                recorded.insert((i, nc));
            }
            let counts = r.counts.lock().unwrap();
            assert!(counts.windows.len() <= max, "{case}");
            assert_eq!(counts.windows.len(), counts.by_issue.len(), "{case}");
        }
    }

    #[test]
    fn replays_are_refused_whatever_the_clock_does() {
        for seed in 1..=200u64 {
            model(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        }
    }
}
