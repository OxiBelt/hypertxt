//! An authenticator for Digest access authentication (RFC 7616).

use std::fmt;
use std::sync::{Mutex, PoisonError};

use hypertxt_core::auth::{Challenge, Credentials};
use hypertxt_security::crypto::{CryptoProvider, HashAlgorithm};
use hypertxt_security::digest_auth::{self, Algorithm, DigestChallenge, DigestClient, Qop};
use zeroize::Zeroizing;

use super::auth::{Authenticator, Unauthorized};
use super::space::ProtectionSpace;

/// The most realms of the origin whose sessions are kept; the oldest is
/// dropped for a new one.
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
/// It keeps one session per realm (up to 8, the oldest dropped first),
/// shared by every request and guarded by a lock: a challenge with the
/// nonce of a session continues its nonce count rather than starting it
/// again, which the server would take for a replay, and one with
/// `stale=true` renews the nonce of the session. A session refuses a new
/// challenge of its realm with a weaker algorithm or without the
/// `userhash` it had, so that a forged challenge cannot move it to `MD5`
/// or expose the user name; such a challenge is not answered.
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
    /// The sessions, the most recently created last.
    sessions: Mutex<Vec<DigestClient>>,
}

impl DigestAuthenticator {
    /// An authenticator that sends `username` and `password` to `space`,
    /// with the hashes of `provider`.
    ///
    /// Fails if the user name holds a colon or either holds a control
    /// character (RFC 7616 §3.4), or the provider lacks `SHA-256`, which
    /// RFC 7616 makes mandatory (§3.7).
    pub fn new(
        provider: &'static CryptoProvider,
        space: ProtectionSpace,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self, digest_auth::Error> {
        let username = Zeroizing::new(username.into());
        let password = Zeroizing::new(password.into());
        let probe = DigestChallenge::new("r", "n", Algorithm::Sha256, &[Qop::Auth])?;
        DigestClient::new(provider, probe, &username, &password)?;
        Ok(Self {
            provider,
            space,
            username,
            password,
            allow_insecure_http: false,
            allow_md5: false,
            sessions: Mutex::new(Vec::new()),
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
            .iter()
            .position(|s| s.challenge().realm() == challenge.realm());
        let session = match found {
            Some(i) => {
                let session = sessions.get_mut(i)?;
                let current = session.challenge();
                if current.nonce() != challenge.nonce() {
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
                session
            }
            None => {
                let session = self.session(challenge)?;
                if sessions.len() >= MAX_SESSIONS {
                    sessions.remove(0);
                }
                sessions.push(session);
                sessions.last_mut()?
            }
        };
        session
            .authorize(method, target, None)
            .ok()
            .map(|a| a.credentials)
    }

    fn session(&self, challenge: DigestChallenge) -> Option<DigestClient> {
        DigestClient::new(self.provider, challenge, &self.username, &self.password).ok()
    }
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
