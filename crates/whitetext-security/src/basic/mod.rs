//! The `Basic` HTTP authentication scheme (RFC 7617).
//!
//! A client sends a user-id and a password as base64 of `user-id ":"
//! password` in a `token68` (RFC 7617 §2); a server challenges with a
//! `realm` and, optionally, `charset="UTF-8"` (§2.1).
//!
//! - Client: [`BasicChallenge::parse`] (or [`BasicChallenge::find`])
//!   reads a challenge, and [`BasicChallenge::credentials`] builds the
//!   [`Credentials`] to send in `Authorization` (or
//!   `Proxy-Authorization`). [`credentials`] and [`credentials_from_octets`]
//!   build them without a challenge, to send them preemptively (§2.2).
//! - Server: [`BasicChallenge::new`] and [`BasicChallenge::to_challenge`]
//!   build the challenge of a `401` (or `407`) response, and
//!   [`UserPass::decode`] reads received credentials;
//!   [`UserPass::enforced_user_id`] gives the user-id to look up and
//!   [`UserPass::password_matches`] checks the password.
//!
//! # Character encoding
//!
//! RFC 7617 leaves the encoding of the user-pass undefined, except that it
//! must be compatible with US-ASCII (§2). With [`Charset::Utf8`], the
//! `charset="UTF-8"` of a challenge, the user-id is enforced with the
//! PRECIS UsernameCasePreserved profile and the password with OpaqueString
//! (§2.1, which cites RFC 7613, obsoleted by RFC 8265 without change to
//! these profiles) before both are encoded in UTF-8; a user-id made of
//! space-separated userparts is enforced part by part (RFC 8265 §3.5).
//! With [`Charset::Unspecified`], the strings are sent as their UTF-8
//! octets, unchanged; [`credentials_from_octets`] sends octets of another
//! encoding, such as ISO-8859-1. The same choice applies on the server
//! side, to the charset that the server announced.
//!
//! Whatever the encoding, a user-id may not hold a colon, which separates
//! it from the password, and neither may hold a control character (§2).
//! This module refuses such strings; it also refuses the C1 controls
//! (U+0080 to U+009F), which the PRECIS profiles disallow too.
//!
//! # Security
//!
//! The password travels in clear text: Basic must not protect sensitive
//! information without TLS (RFC 7617 §4). This module does not check the
//! transport; the TLS integration of the high-level API will. A server
//! should store a salted, slow hash of each password rather than the
//! password, and check [`UserPass::enforced_password`] against it; the
//! plain comparison of [`UserPass::password_matches`] is for the
//! applications that keep the password itself.
//!
//! The decoded user-pass is held in a buffer cleared when dropped, and no
//! `Debug` output shows it. The base64 `token68` of the [`Credentials`]
//! is a `String` of `whitetext-core`, which is not cleared.
//!
//! ```
//! use whitetext_core::auth::{Challenge, Credentials};
//! use whitetext_security::basic::{BasicChallenge, Charset, UserPass};
//!
//! // Client: answer the challenge of RFC 7617 §2.1.
//! let challenges = Challenge::parse_list(br#"Basic realm="foo", charset="UTF-8""#)?;
//! let challenge = BasicChallenge::find(&challenges).unwrap();
//! assert_eq!(challenge.charset(), Charset::Utf8);
//! let credentials = challenge.credentials("test", "123\u{a3}")?;
//! assert_eq!(credentials.to_header_value(), "Basic dGVzdDoxMjPCow==");
//!
//! // Server: read the credentials and check them.
//! let received = Credentials::parse(b"Basic dGVzdDoxMjPCow==")?;
//! let user_pass = UserPass::decode(&received)?;
//! assert_eq!(user_pass.enforced_user_id(Charset::Utf8)?, "test");
//! assert!(user_pass.password_matches("123\u{a3}", Charset::Utf8));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::auth::{AuthData, AuthParam, Challenge, Credentials};
use whitetext_core::encoding::BASE64;
use whitetext_core::field;
use zeroize::Zeroizing;

use crate::crypto::constant_time_eq;
use crate::precis;
use crate::userpass::{self, PrepareError};

#[cfg(test)]
mod tests;

/// The default limit on the decoded user-pass of received credentials:
/// 4096 octets. HTTP field size limits usually bound it already; this
/// bound holds whatever they are.
pub const DEFAULT_MAX_USER_PASS_LEN: usize = 4096;

/// The name of the scheme.
pub const SCHEME: &str = "Basic";

/// The character encoding of the user-pass (RFC 7617 §2.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Charset {
    /// No `charset` parameter: the encoding is left to the parties. This
    /// module sends and reads UTF-8 octets without any normalization.
    #[default]
    Unspecified,
    /// `charset="UTF-8"`: UTF-8, with the user-id enforced as
    /// UsernameCasePreserved and the password as OpaqueString (RFC 8265).
    Utf8,
}

/// An error of the `Basic` scheme.
///
/// No variant shows any part of a user-id or password.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The challenge or credentials are of another scheme.
    NotBasic,
    /// The challenge has no `realm` parameter (RFC 7617 §2), or holds a
    /// parameter twice.
    InvalidChallenge,
    /// A realm that cannot be sent in a quoted string.
    InvalidRealm,
    /// The credentials are not a `token68` of strict base64 (RFC 4648 §4).
    InvalidEncoding,
    /// The decoded user-pass is longer than the limit.
    TooLong,
    /// The decoded user-pass holds no colon.
    MissingColon,
    /// The user-id holds a colon (RFC 7617 §2).
    ColonInUserId,
    /// The user-id or the password holds a control character (RFC 7617
    /// §2).
    ControlCharacter,
    /// The user-id or the password is not UTF-8, where UTF-8 is expected.
    InvalidUtf8,
    /// The user-id does not conform to UsernameCasePreserved, or the
    /// password to OpaqueString (RFC 8265).
    Precis(precis::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotBasic => f.write_str("Basic: not the Basic scheme"),
            Self::InvalidChallenge => f.write_str("Basic: invalid challenge"),
            Self::InvalidRealm => f.write_str("Basic: invalid realm"),
            Self::InvalidEncoding => f.write_str("Basic: credentials are not strict base64"),
            Self::TooLong => f.write_str("Basic: user-pass too long"),
            Self::MissingColon => f.write_str("Basic: user-pass without a colon"),
            Self::ColonInUserId => f.write_str("Basic: user-id with a colon"),
            Self::ControlCharacter => f.write_str("Basic: control character in user-pass"),
            Self::InvalidUtf8 => f.write_str("Basic: user-pass is not UTF-8"),
            Self::Precis(e) => write!(f, "Basic: {e}"),
        }
    }
}

impl core::error::Error for Error {}

impl From<PrepareError> for Error {
    fn from(e: PrepareError) -> Self {
        match e {
            PrepareError::Precis(e) => Self::Precis(e),
            PrepareError::Colon => Self::ColonInUserId,
        }
    }
}

/// A `Basic` challenge (RFC 7617 §2, §2.1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BasicChallenge {
    realm: Vec<u8>,
    charset: Charset,
}

impl BasicChallenge {
    /// A challenge for `realm`, without `charset`. Fails if the realm
    /// holds a byte that a quoted string cannot carry (a control
    /// character other than tab, or DEL).
    pub fn new(realm: impl Into<Vec<u8>>) -> Result<Self, Error> {
        let realm = realm.into();
        if !realm.iter().all(|&b| field::is_quoted_pair_char(b)) {
            return Err(Error::InvalidRealm);
        }
        Ok(Self {
            realm,
            charset: Charset::Unspecified,
        })
    }

    /// The challenge with `charset`.
    pub fn with_charset(mut self, charset: Charset) -> Self {
        self.charset = charset;
        self
    }

    /// Reads a `Basic` challenge. The `realm` is required; `charset` is
    /// [`Charset::Utf8`] if it is `UTF-8` in any case, and unspecified if
    /// absent or of another value, which is reserved (§2.1). Other
    /// parameters are ignored, as recipients must (§2).
    pub fn parse(challenge: &Challenge) -> Result<Self, Error> {
        if !challenge.scheme_is(SCHEME) {
            return Err(Error::NotBasic);
        }
        let realm = challenge.realm().ok_or(Error::InvalidChallenge)?;
        let charset = match challenge.param("charset") {
            Some(v) if v.eq_ignore_ascii_case(b"UTF-8") => Charset::Utf8,
            _ => Charset::Unspecified,
        };
        Ok(Self {
            realm: realm.to_vec(),
            charset,
        })
    }

    /// The first `Basic` challenge of `challenges` that parses.
    pub fn find(challenges: &[Challenge]) -> Option<Self> {
        challenges.iter().find_map(|c| Self::parse(c).ok())
    }

    /// The realm.
    pub fn realm(&self) -> &[u8] {
        &self.realm
    }

    /// The character encoding the server expects.
    pub fn charset(&self) -> Charset {
        self.charset
    }

    /// The challenge to send in `WWW-Authenticate` (or
    /// `Proxy-Authenticate`), with a `401` (or `407`) status: `Basic
    /// realm="..."`, and `charset="UTF-8"` with [`Charset::Utf8`].
    // The constructors and the parser checked the realm, and the scheme
    // and parameter names are distinct tokens: building cannot fail.
    #[allow(clippy::expect_used)]
    pub fn to_challenge(&self) -> Challenge {
        let mut params = Vec::with_capacity(2);
        params.push(AuthParam::quoted("realm", self.realm.clone()).expect("checked realm"));
        if self.charset == Charset::Utf8 {
            params.push(AuthParam::quoted("charset", "UTF-8").expect("constant parameter"));
        }
        Challenge::new(SCHEME, AuthData::Params(params)).expect("valid challenge")
    }

    /// The credentials for `user_id` and `password`, in the encoding of
    /// this challenge: see [`credentials`].
    pub fn credentials(&self, user_id: &str, password: &str) -> Result<Credentials, Error> {
        credentials(user_id, password, self.charset)
    }
}

/// Builds `Basic` credentials for `user_id` and `password` (RFC 7617 §2).
///
/// With [`Charset::Utf8`], the user-id is enforced as
/// UsernameCasePreserved (part by part, for space-separated userparts) and
/// the password as OpaqueString, and both are sent in UTF-8 (§2.1). With
/// [`Charset::Unspecified`], both are sent as their UTF-8 octets,
/// unchanged.
///
/// Fails if the user-id holds a colon, either holds a control character
/// (§2), or, with UTF-8, a PRECIS rule does not hold.
pub fn credentials(user_id: &str, password: &str, charset: Charset) -> Result<Credentials, Error> {
    match charset {
        Charset::Utf8 => {
            check_controls(user_id, password)?;
            let user_id = userpass::enforce_username(user_id)?;
            let password = userpass::enforce_password(password)?;
            encode(user_id.as_bytes(), password.as_bytes())
        }
        Charset::Unspecified => {
            check_controls(user_id, password)?;
            credentials_from_octets(user_id.as_bytes(), password.as_bytes())
        }
    }
}

fn check_controls(user_id: &str, password: &str) -> Result<(), Error> {
    if userpass::has_control(user_id) || userpass::has_control(password) {
        return Err(Error::ControlCharacter);
    }
    Ok(())
}

/// Builds `Basic` credentials from a user-id and a password already
/// encoded in octets, in an encoding compatible with US-ASCII that the
/// parties agreed on (RFC 7617 §2), such as ISO-8859-1.
///
/// Fails if the user-id holds a colon or either holds an ASCII control
/// character (`CTL`).
pub fn credentials_from_octets(user_id: &[u8], password: &[u8]) -> Result<Credentials, Error> {
    if userpass::has_ascii_control(user_id) || userpass::has_ascii_control(password) {
        return Err(Error::ControlCharacter);
    }
    encode(user_id, password)
}

fn encode(user_id: &[u8], password: &[u8]) -> Result<Credentials, Error> {
    if user_id.contains(&b':') {
        return Err(Error::ColonInUserId);
    }
    let mut user_pass = Zeroizing::new(Vec::with_capacity(user_id.len() + 1 + password.len()));
    user_pass.extend_from_slice(user_id);
    user_pass.push(b':');
    user_pass.extend_from_slice(password);
    let token = BASE64.encode(&user_pass);
    // Base64 with padding is a `token68`, and the user-pass is never
    // empty.
    Credentials::new(SCHEME, AuthData::Token68(token)).map_err(|_| Error::InvalidEncoding)
}

/// The user-id and password of received `Basic` credentials, as octets.
///
/// The octets are held in a buffer cleared when dropped; `Debug` shows
/// none of them.
pub struct UserPass {
    user_pass: Zeroizing<Vec<u8>>,
    colon: usize,
}

impl UserPass {
    /// Decodes `Basic` credentials, with a limit of
    /// [`DEFAULT_MAX_USER_PASS_LEN`] octets on the user-pass.
    pub fn decode(credentials: &Credentials) -> Result<Self, Error> {
        Self::decode_with_limit(credentials, DEFAULT_MAX_USER_PASS_LEN)
    }

    /// Decodes `Basic` credentials: the scheme must be `Basic`, the data a
    /// `token68` of strict base64 (RFC 4648 §4: padding required, no
    /// whitespace, unused bits zero) of at most `max_len` octets, and the
    /// user-pass is split at its first colon (RFC 7617 §2). A user-pass
    /// with an ASCII control character is refused (§2).
    pub fn decode_with_limit(credentials: &Credentials, max_len: usize) -> Result<Self, Error> {
        if !credentials.scheme_is(SCHEME) {
            return Err(Error::NotBasic);
        }
        let token = credentials.token68().ok_or(Error::InvalidEncoding)?;
        // Base64 holds 3 octets in 4 characters: refuse before decoding.
        if token.len() / 4 > max_len.div_ceil(3) {
            return Err(Error::TooLong);
        }
        let user_pass = Zeroizing::new(
            BASE64
                .decode(token.as_bytes())
                .map_err(|_| Error::InvalidEncoding)?,
        );
        if user_pass.len() > max_len {
            return Err(Error::TooLong);
        }
        let colon = user_pass
            .iter()
            .position(|&b| b == b':')
            .ok_or(Error::MissingColon)?;
        if userpass::has_ascii_control(&user_pass) {
            return Err(Error::ControlCharacter);
        }
        Ok(Self { user_pass, colon })
    }

    /// The user-id, as received.
    pub fn user_id(&self) -> &[u8] {
        self.user_pass.get(..self.colon).unwrap_or_default()
    }

    /// The password, as received: everything after the first colon.
    pub fn password(&self) -> &[u8] {
        self.user_pass.get(self.colon + 1..).unwrap_or_default()
    }

    /// The user-id to look up, for the `charset` the server announced: with
    /// [`Charset::Utf8`], the user-id enforced as UsernameCasePreserved
    /// (part by part, for space-separated userparts), as the client
    /// prepared it; otherwise the user-id as received. Fails if it is not
    /// UTF-8, holds a C1 control, or does not conform to the profile.
    pub fn enforced_user_id(&self, charset: Charset) -> Result<String, Error> {
        let user_id = core::str::from_utf8(self.user_id()).map_err(|_| Error::InvalidUtf8)?;
        if userpass::has_control(user_id) {
            return Err(Error::ControlCharacter);
        }
        match charset {
            Charset::Utf8 => Ok(userpass::enforce_username(user_id)?),
            Charset::Unspecified => Ok(String::from(user_id)),
        }
    }

    /// The password, for the `charset` the server announced: with
    /// [`Charset::Utf8`], enforced as OpaqueString; otherwise as received.
    /// Fails if it is not UTF-8, holds a C1 control, or does not conform
    /// to the profile. The string is cleared when dropped.
    pub fn enforced_password(&self, charset: Charset) -> Result<Zeroizing<String>, Error> {
        let password = core::str::from_utf8(self.password()).map_err(|_| Error::InvalidUtf8)?;
        if userpass::has_control(password) {
            return Err(Error::ControlCharacter);
        }
        match charset {
            Charset::Utf8 => Ok(userpass::enforce_password(password)?),
            Charset::Unspecified => Ok(Zeroizing::new(String::from(password))),
        }
    }

    /// Whether the password is `expected`, for the `charset` the server
    /// announced.
    ///
    /// With [`Charset::Utf8`], both are enforced as OpaqueString and the
    /// results compared (RFC 8265 §4.2.3); otherwise the received octets
    /// are compared with those of `expected`. Either way the comparison
    /// takes time that depends on the lengths only, not on the contents
    /// (enforcement does take time that depends on the contents). A
    /// password that cannot be enforced matches nothing.
    pub fn password_matches(&self, expected: &str, charset: Charset) -> bool {
        match charset {
            Charset::Utf8 => {
                let (Ok(received), Ok(expected)) = (
                    self.enforced_password(charset),
                    userpass::enforce_password(expected),
                ) else {
                    return false;
                };
                constant_time_eq(received.as_bytes(), expected.as_bytes())
            }
            Charset::Unspecified => constant_time_eq(self.password(), expected.as_bytes()),
        }
    }
}

impl fmt::Debug for UserPass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserPass(<redacted>)")
    }
}
