//! An authenticator for SCRAM (RFC 7804).

use std::fmt;

use whitetext_core::auth::Credentials;
use whitetext_core::{HeaderName, RequestHead, StatusCode};
use whitetext_security::crypto::CryptoProvider;
use whitetext_security::scram::{
    self, Client as ScramClient, ClientFinal, Limits, Mechanism, ScramChallenge, ScramInfo,
};
use zeroize::Zeroizing;

use super::auth::{AuthError, AuthSession, Authenticator, Completed, Unauthorized, join};
use super::space::ProtectionSpace;

/// Answers SCRAM challenges (RFC 7804, over the messages of RFC 5802) of
/// one [`ProtectionSpace`] with a user name and a password, and checks
/// that the server holds the user's keys.
///
/// SCRAM takes two round trips, so the authenticator works only through
/// the session it gives each request ([`Authenticator::session`]);
/// [`Authenticator::respond`] answers nothing. A request goes:
///
/// 1. without credentials; the server answers `401` with a SCRAM
///    challenge;
/// 2. with the client-first-message (the user name and a nonce) in
///    `Authorization: SCRAM-SHA-256 data=…`, with the challenge's `realm`
///    if it had one; the server answers `401` with a session (`sid`) and
///    the server-first-message (a salt and an iteration count);
/// 3. with the `sid` and the client-final-message, which proves that the
///    client knows the password; the server answers with
///    `Authentication-Info` holding the server-final-message, which
///    proves that the server holds the user's keys.
///
/// The response of the third step must carry that proof: a response
/// other than `401` without `Authentication-Info`, or whose signature
/// does not verify, fails the request with `ErrorKind::Authentication`
/// (RFC 5802 §5 makes the server's authentication part of the exchange,
/// so it cannot be turned off). `Authentication-Info` in a trailer
/// section (RFC 7804 §6) is not seen, so such a response fails too. A
/// response that the client's cache answered on its own is not checked;
/// when the server confirmed a stored response with a `304`, the `304`
/// is.
///
/// The first challenge answered is a `SCRAM-SHA-256` challenge (RFC
/// 7677) whose request went to the space's origin and whose realm is the
/// space's (any realm of the origin if the space has none).
/// `SCRAM-SHA-1` is answered only after [`allow_sha1`](Self::allow_sha1),
/// and only when the `401` holds no `SCRAM-SHA-256` challenge at all.
/// The second challenge must be of the same mechanism, carry `sid` and
/// `data`, and keep the realm if it names one; its iteration count must
/// be within the [`Limits`] ([`limits`](Self::limits)). A request answers
/// these two challenges at most: anything else, a `401` after the
/// client-final-message (the server refused the password) included, goes
/// to the caller. The body of a request answered again must be held in
/// memory.
///
/// The client derives the keys from the password (PBKDF2 with the
/// server's iteration count, up to [`Limits::max_iterations`]) when the
/// second challenge arrives, synchronously in the request's task: a high
/// count costs the client time, which is SCRAM's intent, and a malicious
/// server (or anyone on the path, over `http`) can make each request
/// spend up to the limit, which holds the runtime's worker thread
/// meanwhile and delays the tasks that share it (RFC 7804 §8). Lower
/// `max_iterations` for servers that use lower counts.
///
/// # What the proof covers
///
/// Once the client sent its client-final-message, the response must
/// carry the server's proof, or the request fails; a response other than
/// a `401` to the client-first-message fails it too, since the server
/// left the exchange it asked for. A response to a request that the
/// server never challenged is not authenticated at all: the client
/// cannot tell the caller which responses were, so a caller that needs
/// the server authenticated must know that the resource requires SCRAM.
///
/// Each request runs a new exchange: the one round-trip reauthentication
/// of RFC 7804 §5.1 (`sr`, `ttl`) is not implemented, and no credentials
/// go out before a challenge.
///
/// The password does not travel, but an eavesdropper who sees an
/// exchange can run an offline dictionary attack on it, and nothing
/// protects the messages (RFC 7804 §8), so the authenticator answers
/// only for an `https` origin unless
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
/// use whitetext::client::{Client, ProtectionSpace, ScramAuthenticator};
/// use whitetext::security::crypto::rustcrypto::provider;
///
/// let space = ProtectionSpace::new("http://127.0.0.1:8080")?.with_realm("api");
/// let authenticator =
///     ScramAuthenticator::new(provider(), space, "user", "pencil")?.allow_insecure_http(true);
/// let client = Client::builder().authenticator(authenticator).build();
/// let response = client.get("http://127.0.0.1:8080/resource").await?;
/// # Ok(())
/// # }
/// ```
pub struct ScramAuthenticator {
    provider: &'static CryptoProvider,
    space: ProtectionSpace,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    allow_insecure_http: bool,
    allow_sha1: bool,
    limits: Limits,
}

impl ScramAuthenticator {
    /// An authenticator that sends `username` and `password` to `space`,
    /// with the hashes and random nonces of `provider`.
    ///
    /// Fails with `scram::Error::InvalidUsername` if the user name does
    /// not conform to UsernameCasePreserved, userpart by userpart, or with
    /// `scram::Error::InvalidPassword` if the password does not conform to
    /// OpaqueString (RFC 8265, which replaces the SASLprep of RFC 5802 and
    /// RFC 7804 §2.2), so that such a name fails here rather than at the
    /// first challenge; and with `scram::Error::Crypto` if the provider
    /// lacks `SHA-256`, which RFC 7804 §4 makes mandatory.
    pub fn new(
        provider: &'static CryptoProvider,
        space: ProtectionSpace,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self, scram::Error> {
        let username = Zeroizing::new(username.into());
        let password = Zeroizing::new(password.into());
        ScramClient::with_nonce(
            provider,
            Mechanism::ScramSha256,
            &username,
            &password,
            "probe",
        )?;
        Ok(Self {
            provider,
            space,
            username,
            password,
            allow_insecure_http: false,
            allow_sha1: false,
            limits: Limits::DEFAULT,
        })
    }

    /// Whether the credentials may be used with an `http` origin (default
    /// `false`). Without TLS, an eavesdropper who sees an exchange can
    /// run an offline dictionary attack on the password (RFC 7804 §8).
    /// Until the TLS integration, the client speaks only `http`, so the
    /// authenticator answers nothing without it.
    pub fn allow_insecure_http(mut self, allowed: bool) -> Self {
        self.allow_insecure_http = allowed;
        self
    }

    /// Whether `SCRAM-SHA-1` challenges are answered (default `false`):
    /// RFC 7804 registers it for existing credential stores only (§8).
    /// Even then, it is answered only when the `401` holds no
    /// `SCRAM-SHA-256` challenge.
    pub fn allow_sha1(mut self, allowed: bool) -> Self {
        self.allow_sha1 = allowed;
        self
    }

    /// The bounds of the server's messages (default `Limits::DEFAULT`):
    /// the iteration counts accepted (4096 to 1,000,000) and the longest
    /// message.
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The protection space the credentials are for.
    pub fn space(&self) -> &ProtectionSpace {
        &self.space
    }

    /// The mechanism and realm of the first challenge to answer among
    /// those of `unauthorized`.
    fn choose(&self, unauthorized: &Unauthorized<'_>) -> Option<(Mechanism, Option<Vec<u8>>)> {
        let parsed: Vec<ScramChallenge> = unauthorized
            .challenges
            .iter()
            .filter_map(|c| ScramChallenge::parse(c, &self.limits).ok())
            .collect();
        let sha256_offered = parsed.iter().any(|c| c.mechanism == Mechanism::ScramSha256);
        parsed
            .into_iter()
            .filter(|c| match c.mechanism {
                Mechanism::ScramSha256 => true,
                Mechanism::ScramSha1 => self.allow_sha1 && !sha256_offered,
                _ => false,
            })
            .filter(|c| c.sid.is_none() && c.data.is_none())
            .find(|c| {
                self.space.admits(
                    unauthorized.request,
                    c.realm.as_deref(),
                    self.allow_insecure_http,
                )
            })
            .map(|c| (c.mechanism, c.realm))
    }
}

impl Authenticator for ScramAuthenticator {
    /// Answers nothing: SCRAM takes two round trips, which only the
    /// session of [`Authenticator::session`] can follow.
    fn respond(&self, _unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        None
    }

    fn session(&self, _request: &RequestHead) -> Option<Box<dyn AuthSession + '_>> {
        Some(Box::new(ScramSession {
            authenticator: self,
            state: State::Start,
        }))
    }
}

/// Where the exchange of a request stands.
enum State {
    /// No credentials sent.
    Start,
    /// The client-first-message sent, with the realm it named.
    First {
        client: ScramClient,
        realm: Option<Vec<u8>>,
    },
    /// The client-final-message sent, in the session `sid`.
    Final { client: ClientFinal, sid: String },
    /// Nothing more to answer or check.
    Done,
}

/// The authentication of one request by a [`ScramAuthenticator`].
struct ScramSession<'a> {
    authenticator: &'a ScramAuthenticator,
    state: State,
}

impl ScramSession<'_> {
    /// The client-first-message for the first challenge.
    fn first(&mut self, unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        let auth = self.authenticator;
        let (mechanism, realm) = auth.choose(unauthorized)?;
        let client = ScramClient::new(auth.provider, mechanism, &auth.username, &auth.password)
            .ok()?
            .with_limits(auth.limits);
        let credentials = client.credentials(realm.as_deref()).ok()?;
        self.state = State::First { client, realm };
        Some(credentials)
    }

    /// The client-final-message for the challenge with the
    /// server-first-message.
    fn last(
        &mut self,
        client: ScramClient,
        realm: Option<Vec<u8>>,
        unauthorized: &Unauthorized<'_>,
    ) -> Option<Credentials> {
        let auth = self.authenticator;
        if !auth.space.admits(
            unauthorized.request,
            realm.as_deref(),
            auth.allow_insecure_http,
        ) {
            return None;
        }
        let mechanism = client.mechanism();
        let (sid, data) = unauthorized
            .challenges
            .iter()
            .filter_map(|c| ScramChallenge::parse(c, &auth.limits).ok())
            .filter(|c| c.mechanism == mechanism)
            .filter(|c| c.realm.is_none() || c.realm == realm)
            .find_map(|c| Some((c.sid?, c.data?)))?;
        let client = client.handle_server_first(&data).ok()?;
        let credentials = client.credentials(Some(&sid)).ok()?;
        self.state = State::Final { client, sid };
        Some(credentials)
    }
}

impl AuthSession for ScramSession<'_> {
    fn respond(&mut self, unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        match std::mem::replace(&mut self.state, State::Done) {
            State::Start => self.first(unauthorized),
            State::First { client, realm } => self.last(client, realm, unauthorized),
            // A `401` to the client-final-message: the server refused the
            // proof, and another try would be another guess.
            State::Final { .. } | State::Done => None,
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
        if response.status == StatusCode::UNAUTHORIZED {
            return Ok(());
        }
        let (client, sid) = match &self.state {
            State::Final { client, sid } => (client, sid),
            // The server answered the client-first-message with something
            // other than its server-first-message: the exchange it asked
            // for did not happen, and nothing proves who answered.
            State::First { .. } => return Err(SkippedExchange.into()),
            State::Start | State::Done => return Ok(()),
        };
        let info = join(response.headers.get_all(HeaderName::AUTHENTICATION_INFO))
            .ok_or(MissingServerFinal)?;
        let info = ScramInfo::parse(&info, &self.authenticator.limits)?;
        if info.sid.as_ref().is_some_and(|s| s != sid) {
            return Err(scram::Error::SessionMismatch.into());
        }
        client.verify_server_final(&info.data)?;
        self.state = State::Done;
        Ok(())
    }
}

/// The response to the client-final-message has no
/// `Authentication-Info`: the server did not prove that it holds the
/// user's keys.
#[derive(Debug)]
struct MissingServerFinal;

impl fmt::Display for MissingServerFinal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SCRAM: the response has no server-final-message")
    }
}

impl std::error::Error for MissingServerFinal {}

/// The response to the client-first-message is not a `401`: the server
/// left the exchange it had asked for.
#[derive(Debug)]
struct SkippedExchange;

impl fmt::Display for SkippedExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SCRAM: the server answered the client-first-message without a challenge")
    }
}

impl std::error::Error for SkippedExchange {}

impl fmt::Debug for ScramAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScramAuthenticator")
            .field("space", &self.space)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("allow_sha1", &self.allow_sha1)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}
