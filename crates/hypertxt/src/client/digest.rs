//! An authenticator for Digest access authentication (RFC 7616).

use std::fmt;
use std::sync::{Mutex, PoisonError};

use hypertxt_core::auth::{Challenge, Credentials};
use hypertxt_core::{HeaderName, HeaderValue, RequestHead, StatusCode};
use hypertxt_security::crypto::{CryptoProvider, HashAlgorithm};
use hypertxt_security::digest_auth::{
    self, Algorithm, Authorization, DigestChallenge, DigestClient, MutualAuth, Qop, ResponseCheck,
};
use zeroize::Zeroizing;

use super::auth::{AuthError, AuthSession, Authenticator, Completed, Unauthorized};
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
/// The client sends a request without credentials first, so each request
/// costs a challenge, unless [`preemptive`](Self::preemptive) says
/// otherwise. A request answers up to two challenges, and a challenge of
/// the realm it already sent credentials for only with `stale=true` (the
/// server found the nonce stale): without it, the server refused the
/// credentials, and the `401` goes to the caller rather than another try
/// of the password.
///
/// # The server's proof
///
/// The response to an authenticated request is checked before the client
/// returns it ([`Authenticator::session`]): when its `Authentication-Info`
/// holds `rspauth`, that must prove the server knows the password, and
/// must be for the request (its `qop`, `cnonce` and `nc`); otherwise the
/// request fails with `ErrorKind::Authentication` (RFC 7616 §3.5). Its
/// `nextnonce` replaces the session's nonce for the requests that follow.
/// A response without `rspauth` proves nothing about the server; it is
/// accepted, unless [`require_server_proof`](Self::require_server_proof)
/// says otherwise. A `401` is not checked, nor a response that the
/// client's cache answered on its own; when the server confirmed a stored
/// response with a `304`, the `304` is checked. The proof covers the
/// response's status and fields as little as its body: it shows that the
/// server knew the password, not that nobody changed the response on the
/// way (§5.8).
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
    require_server_proof: bool,
    preemptive: bool,
    sessions: Mutex<Sessions>,
}

/// The sessions of a [`DigestAuthenticator`] and the floor of their
/// challenges.
#[derive(Default)]
struct Sessions {
    /// One per realm, in the order the realms were first seen.
    list: Vec<DigestClient>,
    /// The realms whose session the server accepted: a response other
    /// than `401` came back to credentials of the session. Only those
    /// answer before a challenge.
    accepted: Vec<Vec<u8>>,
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
            require_server_proof: false,
            preemptive: false,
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

    /// Whether a response to an authenticated request must prove that the
    /// server knows the password with `rspauth` in `Authentication-Info`
    /// (default `false`): with it, a response other than `401` without
    /// that proof (or, for a stored response that the server confirmed,
    /// a `304` without it) fails the request with
    /// `ErrorKind::Authentication`, and its `nextnonce` is not taken.
    ///
    /// RFC 7616 §3.5 makes the proof optional for the server, so turn it
    /// on only for servers that send it. Without it, an attacker on the
    /// path can remove the proof from a response and the client does not
    /// notice.
    pub fn require_server_proof(mut self, required: bool) -> Self {
        self.require_server_proof = required;
        self
    }

    /// Whether a request is sent with credentials before any challenge
    /// when a session can answer for it (default `false`), saving the
    /// round trip of the challenge: the session of the space's realm, or
    /// the only session if the space has no realm, if the server accepted
    /// its credentials before and the request goes to the space's origin
    /// and to a URI of the session challenge's `domain` (the whole origin
    /// without one, RFC 7616 §3.3).
    ///
    /// "Accepted" means that a response other than `401` came back to the
    /// realm's credentials (a `403` or a `500` too), and with its proof if
    /// [`require_server_proof`](Self::require_server_proof) asks for one.
    ///
    /// When the server answers such a request with a challenge of the
    /// realm without `stale=true` and a new nonce, the request answers it
    /// once, and the realm answers before a challenge again only once the
    /// server accepts its credentials. RFC 7616 §3.3 reads a challenge
    /// without `stale=true` as a refusal of the user name or password, but
    /// these credentials did not answer a challenge of this exchange: the
    /// server may have forgotten their nonce (after a restart or with a
    /// new key) without saying it is stale. The cost is a second try of
    /// the password when the server did refuse it (after a password
    /// change, say), once per request sent before the server's refusal
    /// came back. A challenge with the nonce the credentials used is a
    /// refusal, and is not answered.
    ///
    /// It is what makes the server's `nextnonce` useful: the next request
    /// goes out with it. The server may still find the nonce stale, and
    /// the request then answers the new challenge.
    pub fn preemptive(mut self, preemptive: bool) -> Self {
        self.preemptive = preemptive;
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
    ) -> Option<Authorization> {
        // The lock guards no invariant that a panic could break: each
        // session is changed by one call of `DigestClient`.
        let mut guard = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let sessions = &mut *guard;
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
                        let realm = session.challenge().realm();
                        sessions.accepted.retain(|r| r != realm);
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
                    let dropped = sessions.list.remove(0);
                    let realm = dropped.challenge().realm();
                    sessions.accepted.retain(|r| r != realm);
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
    }

    /// The `Authorization` to send `request` with before any challenge,
    /// with its realm.
    fn preempt(&self, request: &RequestHead) -> Option<(Vec<u8>, Authorization)> {
        if !self.preemptive {
            return None;
        }
        let target = request.path.as_ref()?.as_str();
        let mut guard = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let sessions = &mut *guard;
        let accepted = &sessions.accepted;
        let mut matching = sessions.list.iter_mut().filter(|s| {
            let challenge = s.challenge();
            accepted.iter().any(|r| r == challenge.realm())
                && self
                    .space
                    .admits(request, Some(challenge.realm()), self.allow_insecure_http)
                && in_domain(request, challenge.domain())
        });
        let session = matching.next()?;
        if matching.next().is_some() {
            // Which realm the target is in is not known.
            return None;
        }
        let realm = session.challenge().realm().to_vec();
        let authorization = session
            .authorize(request.method.as_str(), target, None)
            .ok()?;
        Some((realm, authorization))
    }

    /// The challenge to answer among those of `unauthorized`.
    fn choose(&self, unauthorized: &Unauthorized<'_>) -> Option<DigestChallenge> {
        let request = unauthorized.request;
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
        DigestChallenge::choose(&admitted, self.provider, self.allow_md5)
    }

    /// The `Authorization` that answers `challenge` to `request`, with its
    /// realm.
    fn answer(
        &self,
        request: &RequestHead,
        challenge: DigestChallenge,
    ) -> Option<(Vec<u8>, Authorization)> {
        // The request-target as the client sends it: the origin form.
        let target = request.path.as_ref()?.as_str();
        let realm = challenge.realm().to_vec();
        let authorization = self.authorize(challenge, request.method.as_str(), target)?;
        Some((realm, authorization))
    }

    /// Checks the `Authentication-Info` value of the response to the
    /// request of `check`, with the session of `realm` if it is still the
    /// one that made the request, so that its `nextnonce` is taken. When
    /// the proof is required, a value without it changes nothing.
    fn verify(
        &self,
        realm: &[u8],
        check: &ResponseCheck,
        value: &[u8],
    ) -> Result<MutualAuth, digest_auth::Error> {
        if self.require_server_proof
            && check.verify(self.provider, value, None)? == MutualAuth::NotProvided
        {
            return Ok(MutualAuth::NotProvided);
        }
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        match sessions
            .list
            .iter_mut()
            .find(|s| s.challenge().realm() == realm)
        {
            Some(session) => session.verify_authentication_info(check, value, None),
            None => check.verify(self.provider, value, None),
        }
    }

    /// Marks the session of `realm` as accepted by the server, or not.
    fn accept(&self, realm: &[u8], accepted: bool) {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let known = sessions.accepted.iter().any(|r| r == realm);
        if accepted && !known && sessions.list.iter().any(|s| s.challenge().realm() == realm) {
            sessions.accepted.push(realm.to_vec());
        } else if !accepted && known {
            sessions.accepted.retain(|r| r != realm);
        }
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

/// Whether `request` goes to a URI of `domain`, the protection space of a
/// challenge (RFC 7616 §3.3): every URI of the origin when it is empty, or
/// one that has a URI of the list as a prefix, a path being relative to
/// the origin. An absolute URI is compared as written, so one whose
/// scheme or host differs in case only does not match; a target with a
/// dot segment (`.` or `..`) matches nothing but an empty list.
fn in_domain(request: &RequestHead, domain: &[String]) -> bool {
    if domain.is_empty() {
        return true;
    }
    let (Some(scheme), Some(authority), Some(path)) =
        (&request.scheme, &request.authority, &request.path)
    else {
        return false;
    };
    let path = path.as_str();
    if has_dot_segment(path) {
        // Its prefix may not be the path the server resolves.
        return false;
    }
    let absolute = format!("{}://{}{path}", scheme.as_str(), authority.as_str());
    domain.iter().any(|uri| {
        if uri.starts_with('/') {
            path.starts_with(uri.as_str())
        } else {
            absolute.starts_with(uri.as_str())
        }
    })
}

/// Whether the path of `target` (before any query) has a `.` or `..`
/// segment, percent-encoded or not.
fn has_dot_segment(target: &str) -> bool {
    let path = target.split(['?', '#']).next().unwrap_or_default();
    path.split('/').any(|segment| {
        let segment = segment.to_ascii_lowercase().replace("%2e", ".");
        segment == "." || segment == ".."
    })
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
    /// Answers one challenge, without the checks of the session that the
    /// client uses (`Authenticator::session`).
    fn respond(&self, unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        let challenge = self.choose(unauthorized)?;
        self.answer(unauthorized.request, challenge)
            .map(|(_, a)| a.credentials)
    }

    fn session(&self, _request: &RequestHead) -> Option<Box<dyn AuthSession + '_>> {
        Some(Box::new(DigestSession {
            authenticator: self,
            answers: 0,
            last: None,
            preempted: false,
        }))
    }
}

/// The most challenges a request answers: the first, and one more after
/// a stale nonce (or a challenge of another realm).
const MAX_ANSWERS: u8 = 2;

/// The authentication of one request by a [`DigestAuthenticator`].
struct DigestSession<'a> {
    authenticator: &'a DigestAuthenticator,
    answers: u8,
    /// The realm and the check of the last `Authorization` sent.
    last: Option<(Vec<u8>, ResponseCheck)>,
    /// Whether the first attempt went with credentials, before any
    /// challenge.
    preempted: bool,
}

impl AuthSession for DigestSession<'_> {
    fn initial(&mut self, request: &RequestHead) -> Option<Credentials> {
        let (realm, authorization) = self.authenticator.preempt(request)?;
        self.last = Some((realm, authorization.check));
        self.preempted = true;
        Some(authorization.credentials)
    }

    fn respond(&mut self, unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        if self.answers >= MAX_ANSWERS {
            return None;
        }
        let challenge = self.authenticator.choose(unauthorized)?;
        if let Some((realm, _)) = &self.last
            && challenge.realm() == realm.as_slice()
            && !challenge.stale()
        {
            if !(self.preempted && self.answers == 0) {
                // The server refused the credentials of the realm: another
                // answer would be another guess of the password.
                return None;
            }
            // Credentials sent before the challenge went on a nonce of an
            // earlier exchange. The realm no longer answers before a
            // challenge until the server accepts its credentials again.
            self.authenticator.accept(realm, false);
            if sent_nonce(unauthorized.request).as_deref() == Some(challenge.nonce()) {
                // The server still knows the nonce: it refused the
                // credentials.
                return None;
            }
            // The server may have forgotten the nonce (a restart, a new
            // key) rather than found it stale: one answer.
        }
        let (realm, authorization) = self.authenticator.answer(unauthorized.request, challenge)?;
        self.answers += 1;
        self.last = Some((realm, authorization.check));
        Some(authorization.credentials)
    }

    fn finish(&mut self, completed: &Completed<'_>) -> Result<(), AuthError> {
        let Some((realm, check)) = &self.last else {
            return Ok(());
        };
        // The server's own answer to the credentials: the response, or the
        // `304` that confirmed a stored one.
        let response = match (completed.from_cache, completed.revalidated) {
            (false, _) => completed.response,
            (true, Some(confirmation)) => confirmation,
            (true, None) => return Ok(()),
        };
        if response.status == StatusCode::UNAUTHORIZED {
            return Ok(());
        }
        let info = join(response.headers.get_all(HeaderName::AUTHENTICATION_INFO));
        let proved = match info {
            Some(info) => self.authenticator.verify(realm, check, &info)?,
            None => MutualAuth::NotProvided,
        };
        if proved == MutualAuth::NotProvided && self.authenticator.require_server_proof {
            return Err(digest_auth::Error::MissingParameter("rspauth").into());
        }
        self.authenticator.accept(realm, true);
        Ok(())
    }
}

/// The `nonce` of the `Digest` credentials that `request` carried.
fn sent_nonce(request: &RequestHead) -> Option<Vec<u8>> {
    let value = request.headers.get(HeaderName::AUTHORIZATION)?;
    let credentials = Credentials::parse(value.as_bytes()).ok()?;
    if !credentials.scheme_is("Digest") {
        return None;
    }
    credentials.param("nonce").map(<[u8]>::to_vec)
}

/// The field lines of a list-based field as one value (RFC 9110 §5.3), or
/// `None` without any.
fn join<'v>(lines: impl Iterator<Item = &'v HeaderValue>) -> Option<Vec<u8>> {
    let mut joined: Option<Vec<u8>> = None;
    for line in lines {
        match &mut joined {
            Some(joined) => {
                joined.extend_from_slice(b", ");
                joined.extend_from_slice(line.as_bytes());
            }
            None => joined = Some(line.as_bytes().to_vec()),
        }
    }
    joined
}

impl fmt::Debug for DigestAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DigestAuthenticator")
            .field("space", &self.space)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("allow_md5", &self.allow_md5)
            .field("require_server_proof", &self.require_server_proof)
            .field("preemptive", &self.preemptive)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypertxt_core::{Method, Uri};

    fn head(uri: &str) -> RequestHead {
        RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap())
    }

    #[test]
    fn domains() {
        let request = head("http://example.com:8080/api/v1/x?y");
        let domain = |uris: &[&str]| -> bool {
            let uris: Vec<String> = uris.iter().map(|&u| u.to_owned()).collect();
            in_domain(&request, &uris)
        };
        assert!(domain(&[]));
        assert!(domain(&["/api/"]));
        assert!(domain(&["/other", "/api/v1/x?y"]));
        assert!(!domain(&["/other"]));
        assert!(!domain(&["/api/v1/x?y&z"]));
        assert!(domain(&["http://example.com:8080/api"]));
        assert!(!domain(&["http://example.com/api"]));
        assert!(!domain(&["https://example.com:8080/api"]));
        assert!(!domain(&["http://example.org:8080/"]));
        for dotted in ["/a/../api/x", "/api/./x", "/api/%2E%2e/x", "/api/x/.."] {
            assert!(!in_domain(
                &head(&format!("http://example.com:8080{dotted}")),
                &["/".to_owned()]
            ));
            assert!(in_domain(
                &head(&format!("http://example.com:8080{dotted}")),
                &[]
            ));
        }
        assert!(domain(&["/api/v1/x?y"]));
        assert!(in_domain(
            &head("http://example.com:8080/a?b=/../"),
            &["/a".to_owned()]
        ));
        let mut no_path = request.clone();
        no_path.path = None;
        assert!(!in_domain(&no_path, &["/".to_owned()]));
    }
}
