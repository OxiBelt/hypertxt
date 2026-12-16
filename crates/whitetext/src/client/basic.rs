//! An authenticator for the `Basic` scheme (RFC 7617).

use std::fmt;

use whitetext_core::auth::Credentials;
use whitetext_security::basic::{self, BasicChallenge};
use zeroize::Zeroizing;

use super::auth::{Authenticator, Unauthorized};
use super::space::ProtectionSpace;

/// Answers `Basic` challenges (RFC 7617) of one [`ProtectionSpace`] with a
/// user-id and a password.
///
/// It answers the first `Basic` challenge of a `401` whose request went to
/// the space's origin and whose realm is the space's (any realm of the
/// origin if the space has none). Under the challenge's
/// `charset="UTF-8"`, the user-id is enforced with the PRECIS
/// UsernameCasePreserved profile and the password with OpaqueString (RFC
/// 7617 §2.1); a user-id or password that does not conform is not sent.
/// Without it, they are sent as their UTF-8 octets.
///
/// The password travels in clear text, only base64-encoded (RFC 7617 §4),
/// so the authenticator answers only for an `https` origin unless
/// [`allow_insecure_http`](Self::allow_insecure_http) says otherwise. The
/// client speaks `http` only until the TLS integration, so it needs that
/// opt-in for now: use it only on networks where eavesdroppers are not a
/// concern, such as loopback.
///
/// The user-id and password are cleared when the authenticator is
/// dropped and are not shown by `Debug`; the `Authorization` values sent
/// are not cleared.
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client::{BasicAuthenticator, Client, ProtectionSpace};
///
/// let space = ProtectionSpace::new("http://127.0.0.1:8080")?.with_realm("api");
/// let authenticator = BasicAuthenticator::new(space, "aladdin", "open sesame")?
///     // Over `http`, the password can be read on the way.
///     .allow_insecure_http(true);
/// let client = Client::builder().authenticator(authenticator).build();
/// let response = client.get("http://127.0.0.1:8080/private").await?;
/// # Ok(())
/// # }
/// ```
pub struct BasicAuthenticator {
    space: ProtectionSpace,
    user_id: Zeroizing<String>,
    password: Zeroizing<String>,
    allow_insecure_http: bool,
}

impl BasicAuthenticator {
    /// An authenticator that sends `user_id` and `password` to `space`.
    ///
    /// Fails if the user-id holds a colon or either holds a control
    /// character (RFC 7617 §2), which no encoding can send.
    pub fn new(
        space: ProtectionSpace,
        user_id: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self, basic::Error> {
        let user_id = Zeroizing::new(user_id.into());
        let password = Zeroizing::new(password.into());
        // The checks of `basic::credentials`, without encoding the
        // password into a value that would outlive this call.
        if user_id
            .chars()
            .chain(password.chars())
            .any(char::is_control)
        {
            return Err(basic::Error::ControlCharacter);
        }
        if user_id.contains(':') {
            return Err(basic::Error::ColonInUserId);
        }
        Ok(Self {
            space,
            user_id,
            password,
            allow_insecure_http: false,
        })
    }

    /// Whether the credentials may be sent to an `http` origin, in clear
    /// text (default `false`). Until the TLS integration, the client
    /// speaks only `http`, so the authenticator answers nothing without
    /// it.
    pub fn allow_insecure_http(mut self, allowed: bool) -> Self {
        self.allow_insecure_http = allowed;
        self
    }

    /// The protection space the credentials are for.
    pub fn space(&self) -> &ProtectionSpace {
        &self.space
    }
}

impl Authenticator for BasicAuthenticator {
    fn respond(&self, unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        let challenge = unauthorized
            .challenges
            .iter()
            .filter_map(|c| BasicChallenge::parse(c).ok())
            .find(|c| {
                self.space.admits(
                    unauthorized.request,
                    Some(c.realm()),
                    self.allow_insecure_http,
                )
            })?;
        challenge.credentials(&self.user_id, &self.password).ok()
    }
}

impl fmt::Debug for BasicAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicAuthenticator")
            .field("space", &self.space)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish_non_exhaustive()
    }
}
