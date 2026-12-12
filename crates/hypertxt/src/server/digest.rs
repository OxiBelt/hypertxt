//! A service that requires Digest credentials (RFC 7616).

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hypertxt_core::{HeaderName, Request, Response, ResponseHead, StatusCode};
use hypertxt_security::digest_auth::{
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

/// How far below the highest nonce count of a nonce a count may be and
/// still be accepted once: 64.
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
/// highest count and which of the [`NONCE_COUNT_WINDOW`] counts below it
/// were seen, so that concurrent requests may arrive out of order. A
/// nonce is forgotten once it would be stale anyway (its lifetime and the
/// key's clock skew after it was first seen). The store holds at most
/// [`max_nonces`](Self::max_nonces) nonces ([`DEFAULT_MAX_NONCES`] by
/// default, a few hundred octets each); when it is full of nonces that
/// are still valid, a request on a new nonce is answered as stale until
/// room frees up, rather than accepted without replay protection. Size it
/// for the authenticated requests per nonce lifetime: the client of this
/// crate uses a new nonce for every request. Each server keeps its own
/// store, so a request replayed to another server that shares the key is
/// not detected.
///
/// The server speaks only `http` until the TLS integration: Digest
/// protects the password but not the messages (RFC 7616 §5).
///
/// ```no_run
/// # #[cfg(feature = "rustcrypto")]
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use hypertxt::security::crypto::rustcrypto::provider;
/// use hypertxt::security::digest_auth::{
///     Algorithm, DigestServer, NonceKey, StoredSecret, Username,
/// };
/// use hypertxt::server::{RequireDigest, Server};
/// use hypertxt::{Body, Request, Response, ResponseHead, StatusCode};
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
    pub fn nonce_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime.as_secs();
        self
    }

    /// The most nonces the replay store holds (default
    /// [`DEFAULT_MAX_NONCES`]).
    pub fn max_nonces(mut self, max: usize) -> Self {
        self.counts
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .max = max;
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
    fn check_nonce(&self, nonce: &NonceUse<'_>, now: u64) -> NonceCheck {
        match self
            .nonces
            .check(nonce.nonce, now, self.lifetime, &self.realm)
        {
            NonceCheck::Valid => {
                let forget_after = self.lifetime.saturating_add(self.nonces.clock_skew());
                self.counts
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .record(nonce.nonce, nonce.nc, now, forget_after)
            }
            other => other,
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
struct NonceCounts {
    windows: HashMap<Vec<u8>, Window>,
    /// The nonces in the order they were first seen, with that time.
    order: VecDeque<(u64, Vec<u8>)>,
    max: usize,
}

impl NonceCounts {
    fn new(max: usize) -> Self {
        Self {
            windows: HashMap::new(),
            order: VecDeque::new(),
            max,
        }
    }

    /// Records `nc` on `nonce` at `now`: [`NonceCheck::Invalid`] if it was
    /// seen (or is too far below the highest count),
    /// [`NonceCheck::Stale`] if the store is full, and
    /// [`NonceCheck::Valid`] otherwise. Nonces first seen more than
    /// `forget_after` before `now` are forgotten first.
    fn record(&mut self, nonce: &[u8], nc: u32, now: u64, forget_after: u64) -> NonceCheck {
        while let Some((seen, _)) = self.order.front()
            && now.saturating_sub(*seen) > forget_after
        {
            if let Some((_, old)) = self.order.pop_front() {
                self.windows.remove(&old);
            }
        }
        if let Some(window) = self.windows.get_mut(nonce) {
            return if window.accept(nc) {
                NonceCheck::Valid
            } else {
                NonceCheck::Invalid
            };
        }
        if self.windows.len() >= self.max {
            return NonceCheck::Stale;
        }
        self.windows.insert(nonce.to_vec(), Window::new(nc));
        self.order.push_back((now, nonce.to_vec()));
        NonceCheck::Valid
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
        assert_eq!(counts.record(b"a", 1, 100, 10), NonceCheck::Valid);
        assert_eq!(counts.record(b"a", 1, 100, 10), NonceCheck::Invalid);
        assert_eq!(counts.record(b"b", 1, 105, 10), NonceCheck::Valid);
        // Full of nonces that are still valid.
        assert_eq!(counts.record(b"c", 1, 110, 10), NonceCheck::Stale);
        assert_eq!(counts.record(b"a", 2, 110, 10), NonceCheck::Valid);
        // `a` is forgotten after 10 s, which makes room.
        assert_eq!(counts.record(b"c", 1, 111, 10), NonceCheck::Valid);
        assert_eq!(counts.windows.len(), 2);
        assert_eq!(counts.order.len(), 2);
        assert_eq!(counts.record(b"x", 1, 1000, 10), NonceCheck::Valid);
        assert_eq!(counts.windows.len(), 1);
    }
}
