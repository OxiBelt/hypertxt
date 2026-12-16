//! The SCRAM parameters of `WWW-Authenticate`, `Authorization` and
//! `Authentication-Info` (RFC 7804 §5, §7).
//!
//! Parameters that RFC 7804 does not define are ignored (RFC 9110 §11.2);
//! the core parser refuses repeated names. Values are written as tokens
//! where they are tokens and as quoted strings otherwise, `realm` always
//! quoted: a `data` value that ends in `=` is not a token, and RFC 7804
//! erratum 6558 corrects the examples that send it bare.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::HeaderValue;
use whitetext_core::auth::{
    AuthData, AuthParam, Challenge, Credentials, params_to_header_value, parse_params,
};
use whitetext_core::encoding::BASE64;
use whitetext_core::field::is_token;

use super::{Error, Limits, Mechanism, is_printable};

/// The parameters of a SCRAM challenge (`WWW-Authenticate`).
///
/// The first challenge of a server holds a `realm` at most; the challenge
/// with the server-first-message holds `sid` and `data`. `sr`, `ttl` and
/// `stale` belong to the reauthentication of RFC 7804 §5.1, which this
/// module reads and writes but does not run.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScramChallenge {
    /// The mechanism (the scheme).
    pub mechanism: Mechanism,
    /// `realm` (RFC 9110 §11.5).
    pub realm: Option<Vec<u8>>,
    /// `sid`: the session identifier, a token.
    pub sid: Option<String>,
    /// `data`, decoded: the server-first-message.
    pub data: Option<Vec<u8>>,
    /// `sr`: the server part of the nonce for reauthentication.
    pub sr: Option<String>,
    /// `ttl`: how long `sr` is valid, in seconds.
    pub ttl: Option<u32>,
    /// `stale=true`: the previous request was refused for a stale nonce
    /// only.
    pub stale: bool,
}

impl ScramChallenge {
    /// A challenge for `mechanism` without parameters.
    pub fn new(mechanism: Mechanism) -> Self {
        Self {
            mechanism,
            realm: None,
            sid: None,
            data: None,
            sr: None,
            ttl: None,
            stale: false,
        }
    }

    /// Reads a challenge whose scheme is a SCRAM mechanism.
    ///
    /// Fails with [`Error::UnsupportedMechanism`] for another scheme, with
    /// [`Error::TooLong`] when `data` would decode to more than
    /// [`Limits::max_message_len`] octets, and with [`Error::Malformed`]
    /// for a `token68` or a parameter value that does not follow RFC 7804
    /// §7, such as a `stale` other than `true` or `false` (without regard
    /// to case, §5.1).
    pub fn parse(challenge: &Challenge, limits: &Limits) -> Result<Self, Error> {
        let mechanism =
            Mechanism::from_scheme(challenge.scheme()).ok_or(Error::UnsupportedMechanism)?;
        let mut out = Self::new(mechanism);
        for param in params(challenge.data())? {
            let value = param.value();
            match param.name() {
                "realm" => out.realm = Some(value.to_vec()),
                "sid" => out.sid = Some(sid(value)?),
                "data" => out.data = Some(data(value, limits)?),
                "sr" => out.sr = Some(nonce(value)?),
                "ttl" => out.ttl = Some(ttl(value)?),
                "stale" => out.stale = stale(value)?,
                _ => {}
            }
        }
        Ok(out)
    }

    /// The challenge as a [`Challenge`]. Fails with [`Error::Malformed`]
    /// when `sid` is not a token, `sr` not printable ASCII without `,`, or
    /// `realm` holds bytes a quoted string cannot.
    pub fn to_challenge(&self) -> Result<Challenge, Error> {
        let mut params = Vec::new();
        if let Some(realm) = &self.realm {
            params.push(AuthParam::quoted("realm", realm.clone()).map_err(|_| Error::Malformed)?);
        }
        if let Some(value) = &self.sid {
            params.push(param("sid", sid(value.as_bytes())?)?);
        }
        if let Some(value) = &self.sr {
            params.push(param("sr", nonce(value.as_bytes())?)?);
        }
        if let Some(ttl) = self.ttl {
            params.push(param("ttl", ttl.to_string())?);
        }
        if self.stale {
            params.push(param("stale", String::from("true"))?);
        }
        if let Some(data) = &self.data {
            params.push(param("data", BASE64.encode(data))?);
        }
        Challenge::new(self.mechanism.scheme(), auth_data(params)).map_err(|_| Error::Malformed)
    }
}

/// The parameters of SCRAM credentials (`Authorization`).
///
/// `Debug` does not show `data`, which holds the client's proof in the
/// client-final-message.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct ScramCredentials {
    /// The mechanism (the scheme).
    pub mechanism: Mechanism,
    /// `realm`, in the first message only.
    pub realm: Option<Vec<u8>>,
    /// `sid`, from the second message on.
    pub sid: Option<String>,
    /// `data`, decoded: the client-first- or client-final-message.
    pub data: Vec<u8>,
}

impl ScramCredentials {
    /// Credentials for `mechanism` with `data` and no other parameter.
    pub fn new(mechanism: Mechanism, data: Vec<u8>) -> Self {
        Self {
            mechanism,
            realm: None,
            sid: None,
            data,
        }
    }

    /// Reads credentials whose scheme is a SCRAM mechanism. `data` is
    /// required.
    ///
    /// Fails as [`ScramChallenge::parse`] does, and with
    /// [`Error::Malformed`] without `data`. The server reads a message
    /// without `sid` as a client-first-message and one with `sid` as the
    /// client-final-message of that session.
    pub fn parse(credentials: &Credentials, limits: &Limits) -> Result<Self, Error> {
        let mechanism =
            Mechanism::from_scheme(credentials.scheme()).ok_or(Error::UnsupportedMechanism)?;
        let (mut realm, mut sid_value, mut data_value) = (None, None, None);
        for param in params(credentials.data())? {
            let value = param.value();
            match param.name() {
                "realm" => realm = Some(value.to_vec()),
                "sid" => sid_value = Some(sid(value)?),
                "data" => data_value = Some(data(value, limits)?),
                _ => {}
            }
        }
        Ok(Self {
            mechanism,
            realm,
            sid: sid_value,
            data: data_value.ok_or(Error::Malformed)?,
        })
    }

    /// The credentials as [`Credentials`]. Fails with
    /// [`Error::Malformed`] when `sid` is not a token or `realm` holds
    /// bytes a quoted string cannot.
    pub fn to_credentials(&self) -> Result<Credentials, Error> {
        let mut params = Vec::new();
        if let Some(realm) = &self.realm {
            params.push(AuthParam::quoted("realm", realm.clone()).map_err(|_| Error::Malformed)?);
        }
        if let Some(value) = &self.sid {
            params.push(param("sid", sid(value.as_bytes())?)?);
        }
        params.push(param("data", BASE64.encode(&self.data))?);
        Credentials::new(self.mechanism.scheme(), auth_data(params)).map_err(|_| Error::Malformed)
    }
}

impl fmt::Debug for ScramCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScramCredentials")
            .field("mechanism", &self.mechanism)
            .field("realm", &self.realm.as_deref().map(<[u8]>::escape_ascii))
            .field("sid", &self.sid)
            .finish_non_exhaustive()
    }
}

/// The SCRAM parameters of `Authentication-Info` (RFC 7804 §5, RFC 9110
/// §11.6.3): `sid` and the server-final-message in `data`.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScramInfo {
    /// `sid`: the session identifier of the exchange.
    pub sid: Option<String>,
    /// `data`, decoded: the server-final-message.
    pub data: Vec<u8>,
}

impl ScramInfo {
    /// The parameters with `data` and no `sid`.
    pub fn new(data: Vec<u8>) -> Self {
        Self { sid: None, data }
    }

    /// Reads an `Authentication-Info` value; `data` is required. Fails as
    /// [`ScramChallenge::parse`] does, and with [`Error::Malformed`]
    /// without `data`.
    pub fn parse(value: &[u8], limits: &Limits) -> Result<Self, Error> {
        let (mut sid_value, mut data_value) = (None, None);
        for param in parse_params(value).map_err(|_| Error::Malformed)? {
            let value = param.value();
            match param.name() {
                "sid" => sid_value = Some(sid(value)?),
                "data" => data_value = Some(data(value, limits)?),
                _ => {}
            }
        }
        Ok(Self {
            sid: sid_value,
            data: data_value.ok_or(Error::Malformed)?,
        })
    }

    /// The `Authentication-Info` value. Fails with [`Error::Malformed`]
    /// when `sid` is not a token.
    pub fn to_header_value(&self) -> Result<HeaderValue, Error> {
        let mut params = Vec::new();
        if let Some(value) = &self.sid {
            params.push(param("sid", sid(value.as_bytes())?)?);
        }
        params.push(param("data", BASE64.encode(&self.data))?);
        params_to_header_value(&params).map_err(|_| Error::Malformed)
    }
}

/// The parameters of a challenge or credentials: none, or a list; a
/// `token68` is not SCRAM.
fn params(data: &AuthData) -> Result<&[AuthParam], Error> {
    match data {
        AuthData::None => Ok(&[]),
        AuthData::Params(params) => Ok(params),
        AuthData::Token68(_) => Err(Error::Malformed),
    }
}

fn auth_data(params: Vec<AuthParam>) -> AuthData {
    if params.is_empty() {
        AuthData::None
    } else {
        AuthData::Params(params)
    }
}

fn param(name: &str, value: String) -> Result<AuthParam, Error> {
    AuthParam::new(name, value).map_err(|_| Error::Malformed)
}

/// `sid = token`.
fn sid(value: &[u8]) -> Result<String, Error> {
    if !is_token(value) {
        return Err(Error::Malformed);
    }
    String::from_utf8(value.to_vec()).map_err(|_| Error::Malformed)
}

/// `sr = s-nonce`: printable ASCII without `,`.
fn nonce(value: &[u8]) -> Result<String, Error> {
    let value = core::str::from_utf8(value).map_err(|_| Error::Malformed)?;
    if !is_printable(value) {
        return Err(Error::Malformed);
    }
    Ok(String::from(value))
}

/// `ttl = 1*DIGIT`, without leading zeros.
fn ttl(value: &[u8]) -> Result<u32, Error> {
    if value.is_empty()
        || !value.iter().all(u8::is_ascii_digit)
        || (value.len() > 1 && value.first() == Some(&b'0'))
    {
        return Err(Error::Malformed);
    }
    core::str::from_utf8(value)
        .ok()
        .and_then(|v| v.parse().ok())
        .ok_or(Error::Malformed)
}

/// `stale = "stale=" ( "true" / "false" )` (RFC 7804 §7), without regard
/// to case as §5.1 says; any other value is malformed.
fn stale(value: &[u8]) -> Result<bool, Error> {
    if value.eq_ignore_ascii_case(b"true") {
        Ok(true)
    } else if value.eq_ignore_ascii_case(b"false") {
        Ok(false)
    } else {
        Err(Error::Malformed)
    }
}

/// `data = base64`, decoded, at most `limits.max_message_len` octets.
fn data(value: &[u8], limits: &Limits) -> Result<Vec<u8>, Error> {
    let max = BASE64
        .encoded_len(limits.max_message_len)
        .unwrap_or(usize::MAX);
    if value.len() > max {
        return Err(Error::TooLong);
    }
    let data = BASE64.decode(value).map_err(|_| Error::Malformed)?;
    if data.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(data)
}
