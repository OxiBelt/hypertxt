//! An authenticator for Digest access authentication (RFC 7616).

use std::fmt;
use std::sync::{Mutex, PoisonError};

use hypertxt_core::auth::{Challenge, Credentials};
use hypertxt_security::crypto::{CryptoProvider, HashAlgorithm};
use hypertxt_security::digest_auth::{self, Algorithm, DigestChallenge, DigestClient, Qop};
use zeroize::Zeroizing;

use super::auth::{Authenticator, Unauthorized};
use super::space::ProtectionSpace;

/// The most realms of the origin whose sessions are kept; that of the
/// realm seen first is dropped for a new one.
const MAX_SESSIONS: usize = 8;

/// Answers `Digest` challenges (RFC 7616) of one [`ProtectionSpace`] with
/// a user name and a password.
///
/// Among the `Digest` challenges of a `401` whose request went to the
/// space's origin and whose realm is the space's (any realm of the origin
/// if the space has none), it answers the strongest that the provider
/// supports: `SHA-512-256`, then `SHA-256`, and `MD5` only after
/// [`allow_md5`](Self::allow_md5) (RFC 7616 §3.7, as
/// `DigestChallenge::choose` ranks them). Under `charset=UTF-8`, the user
/// name and password go through the PRECIS profiles (§4); with
/// `userhash=true`, the user name is sent hashed (§3.4.4). The quality of
/// protection is `auth`: the authenticator does not see the request body,
/// so it cannot answer a server that takes `auth-int` only.
///
/// It keeps one session per realm (up to 8; that of the realm seen first
/// is dropped for a new realm), shared by every request and guarded by a
/// lock: the same challenge again (the same nonce, algorithm, `opaque`
/// and other parameters) continues the session's nonce count rather than
/// starting it again, which the server would take for a replay; one with
/// `stale=true` renews the nonce of the session; any other starts a new
/// session for the realm.
///
/// # Downgrades
///
/// A forged challenge must not move the authenticator to `MD5` or make it
/// send the user name in the clear. So it does not answer:
///
/// - a new challenge of a realm with a session, `stale=true` or not, with
///   a weaker algorithm than the session's or without the `userhash` the
///   session had;
/// - a challenge of a realm without a session (a new realm, or one whose
///   session was dropped) with a weaker algorithm than the strongest the
///   authenticator has used, or without `userhash` once it has used
///   `userhash`.
///
/// The second rule holds when the space has no realm, where a forged
/// challenge could name a new realm, and after challenges of other realms
/// dropped a session. Its cost is that the realms of an origin are held to
/// the strongest algorithm any of them used: limit the space to one realm
/// ([`ProtectionSpace::with_realm`]) when the realms differ.
///
/// A refused challenge stays refused: the `401` goes back to the caller,
/// and so does every later one until the server offers what the
/// authenticator expects. If the server really changed (a new
/// configuration that no longer offers `SHA-512-256`, say), call
/// [`reset`](Self::reset), or build a new authenticator, once the change
/// is confirmed by other means.
///
/// The client sends a request without credentials first and answers the
/// `401` once, so each request costs a challenge. The server's proof in
/// `Authentication-Info` (`rspauth`) is not checked, and its `nextnonce`
/// is not taken: the client has no hook that shows responses to the
/// authenticator yet.
///
/// The password does not travel in clear text, but a server or
/// eavesdropper can try passwords against what it sees, and nothing
/// protects the messages (RFC 7616 §5), so the authenticator answers only
/// for an `https` origin unless
/// [`allow_insecure_http`](Self::allow_insecure_http) says otherwise. The
/// client speaks `http` only until the TLS integration, so it needs that
/// opt-in for now: use it only on networks where eavesdroppers are not a
/// concern, such as loopback.
///
/// The user name and password are cleared when the authenticator is
/// dropped and are not shown by `Debug`.
///
/// ```no_run
/// # #[cfg(feature = "rustcrypto")]
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use hypertxt::client::{Client, DigestAuthenticator, ProtectionSpace};
/// use hypertxt::security::crypto::rustcrypto::provider;
///
/// let space = ProtectionSpace::new("http://127.0.0.1:8080")?.with_realm("api@example.org");
/// let authenticator = DigestAuthenticator::new(provider(), space, "Mufasa", "Circle of Life")?
///     .allow_insecure_http(true);
/// let client = Client::builder().authenticator(authenticator).build();
/// let response = client.get("http://127.0.0.1:8080/dir/index.html").await?;
/// # Ok(())
/// # }
/// ```
pub struct DigestAuthenticator {
    provider: &'static CryptoProvider,
    space: ProtectionSpace,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    allow_insecure_http: bool,
    allow_md5: bool,
    sessions: Mutex<Sessions>,
}

/// The sessions of a [`DigestAuthenticator`] and the floor of their
/// challenges.
#[derive(Default)]
struct Sessions {
    /// One per realm, in the order the realms were first seen.
    list: Vec<DigestClient>,
    /// The strongest algorithm used, and whether `userhash` was used.
    floor: Option<(u8, bool)>,
}

impl Sessions {
    /// Whether `challenge` is below the floor.
    fn refuses(&self, challenge: &DigestChallenge) -> bool {
        self.floor.is_some_and(|(strongest, userhash)| {
            strength(challenge.algorithm()) < strongest || (userhash && !challenge.userhash())
        })
    }

    /// Raises the floor to the challenge of session `i`.
    fn raise(&mut self, i: usize) {
        let Some(session) = self.list.get(i) else {
            return;
        };
        let challenge = session.challenge();
        let (strongest, userhash) = self.floor.unwrap_or((0, false));
        self.floor = Some((
            strongest.max(strength(challenge.algorithm())),
            userhash || challenge.userhash(),
        ));
    }
}

impl DigestAuthenticator {
    /// An authenticator that sends `username` and `password` to `space`,
    /// with the hashes of `provider`.
    ///
    /// Fails if the user name holds a colon or either holds a control
    /// character (RFC 7616 §3.4); if they do not conform to the PRECIS
    /// profiles that a server's `charset=UTF-8` applies (§4:
    /// UsernameCasePreserved for each space-separated part of the user
    /// name, OpaqueString for the password, which must not be empty), so
    /// that such a name fails here rather than at the first challenge; or
    /// if the provider lacks `SHA-256`, which RFC 7616 makes mandatory
    /// (§3.7).
    pub fn new(
        provider: &'static CryptoProvider,
        space: ProtectionSpace,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self, digest_auth::Error> {
        let username = Zeroizing::new(username.into());
        let password = Zeroizing::new(password.into());
        let probe = DigestChallenge::new("r", "n", Algorithm::Sha256, &[Qop::Auth])?;
        DigestClient::new(provider, probe.clone(), &username, &password)?;
        DigestClient::new(
            provider,
            probe.with_charset_utf8(true),
            &username,
            &password,
        )?;
        Ok(Self {
            provider,
            space,
            username,
            password,
            allow_insecure_http: false,
            allow_md5: false,
            sessions: Mutex::new(Sessions::default()),
        })
    }

    /// Whether the credentials may be sent to an `http` origin (default
    /// `false`). Until the TLS integration, the client speaks only
    /// `http`, so the authenticator answers nothing without it.
    pub fn allow_insecure_http(mut self, allowed: bool) -> Self {
        self.allow_insecure_http = allowed;
        self
    }

    /// Whether `MD5` and `MD5-sess` challenges are answered (default
    /// `false`): RFC 7616 §3.2 keeps them for backward compatibility
    /// only, and NOT RECOMMENDED.
    pub fn allow_md5(mut self, allowed: bool) -> Self {
        self.allow_md5 = allowed;
        self
    }

    /// The protection space the credentials are for.
    pub fn space(&self) -> &ProtectionSpace {
        &self.space
    }

    /// Forgets the sessions and the strongest algorithm and `userhash`
    /// used, so that the next challenge is answered as if it were the
    /// first, whatever its algorithm.
    ///
    /// It undoes the protection against downgrades: call it only once
    /// the server's change is confirmed by other means, not because a
    /// challenge was refused.
    ///
    /// ```
    /// # #[cfg(feature = "rustcrypto")]
    /// # {
    /// use hypertxt::client::{DigestAuthenticator, ProtectionSpace};
    /// use hypertxt::security::crypto::rustcrypto::provider;
    ///
    /// let space = ProtectionSpace::new("https://api.example.org")?;
    /// let authenticator = DigestAuthenticator::new(provider(), space, "Mufasa", "Circle of Life")?;
    /// // The server moved from SHA-512-256 to SHA-256, as its operators
    /// // announced.
    /// authenticator.reset();
    /// # }
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn reset(&self) {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        *sessions = Sessions::default();
    }

    /// The `Authorization` for `method` and `target` on `challenge`, with
    /// the session of its realm.
    fn authorize(
        &self,
        challenge: DigestChallenge,
        method: &str,
        target: &str,
    ) -> Option<Credentials> {
        // The lock guards no invariant that a panic could break: each
        // session is changed by one call of `DigestClient`.
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let found = sessions
            .list
            .iter()
            .position(|s| s.challenge().realm() == challenge.realm());
        let i = match found {
            Some(i) => {
                let session = sessions.list.get_mut(i)?;
                let current = session.challenge();
                if !same_challenge(current, &challenge) {
                    if challenge.stale() {
                        session.update_challenge(challenge).ok()?;
                    } else if strength(challenge.algorithm()) < strength(current.algorithm())
                        || (current.userhash() && !challenge.userhash())
                    {
                        return None;
                    } else {
                        *session = self.session(challenge)?;
                    }
                }
                i
            }
            None => {
                if sessions.refuses(&challenge) {
                    return None;
                }
                let session = self.session(challenge)?;
                if sessions.list.len() >= MAX_SESSIONS {
                    sessions.list.remove(0);
                }
                sessions.list.push(session);
                sessions.list.len() - 1
            }
        };
        sessions.raise(i);
        sessions
            .list
            .get_mut(i)?
            .authorize(method, target, None)
            .ok()
            .map(|a| a.credentials)
    }

    fn session(&self, challenge: DigestChallenge) -> Option<DigestClient> {
        DigestClient::new(self.provider, challenge, &self.username, &self.password).ok()
    }
}

/// Whether `challenge` is the challenge of `current` again, but for
/// `stale`: then the session goes on with its nonce count.
fn same_challenge(current: &DigestChallenge, challenge: &DigestChallenge) -> bool {
    current.nonce() == challenge.nonce()
        && challenge.clone().with_stale(current.stale()) == *current
}

/// The client's preference among the hashes, as
/// `DigestChallenge::choose` ranks them.
fn strength(algorithm: Algorithm) -> u8 {
    match algorithm.hash_algorithm() {
        HashAlgorithm::Sha512_256 => 3,
        HashAlgorithm::Sha256 => 2,
        _ => 1,
    }
}

impl Authenticator for DigestAuthenticator {
    fn respond(&self, unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        let request = unauthorized.request;
        // The request-target as the client sends it: the origin form.
        let target = request.path.as_ref()?.as_str();
        let admitted: Vec<Challenge> = unauthorized
            .challenges
            .iter()
            .filter(|c| {
                DigestChallenge::parse(c).is_ok_and(|d| {
                    self.space
                        .admits(request, Some(d.realm()), self.allow_insecure_http)
                })
            })
            .cloned()
            .collect();
        let challenge = DigestChallenge::choose(&admitted, self.provider, self.allow_md5)?;
        self.authorize(challenge, request.method.as_str(), target)
    }
}

impl fmt::Debug for DigestAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DigestAuthenticator")
            .field("space", &self.space)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("allow_md5", &self.allow_md5)
            .finish_non_exhaustive()
    }
}
