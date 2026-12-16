//! The client side of Digest access authentication (RFC 7616 §3.4, §3.5,
//! §3.6).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::auth::{self, AuthData, AuthParam, Credentials};
use whitetext_core::encoding::BASE64;
use whitetext_core::ext_value::ExtValue;
use whitetext_core::field;
use zeroize::Zeroizing;

use super::challenge::check_quoted;
use super::{
    Algorithm, DigestChallenge, DigestInput, EntityDigest, EntityHasher, Error, Hex, MAX_PARAM_LEN,
    MAX_PARAMS, Qop, SCHEME, digest, format_nc, h, ha1, is_printable_ascii, param, parse_nc,
    session_ha1,
};
use crate::crypto::CryptoProvider;
use crate::userpass;

/// The random octets of a generated cnonce: 24, 32 characters of base64.
const CNONCE_LEN: usize = 24;

/// A client's Digest session with one protection space (§3.6).
///
/// It keeps the user name and password, prepared for the challenge's
/// `charset`, in buffers cleared when dropped, and the nonce, its count
/// and, for a `-sess` algorithm, the session key. Each call to
/// [`authorize`](Self::authorize) counts one request on the nonce.
pub struct DigestClient {
    provider: &'static CryptoProvider,
    challenge: DigestChallenge,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    pub(super) nc: u32,
    session: Option<Session>,
    /// Whether a request of the session used `auth-int`, which a new
    /// challenge must then still offer.
    used_auth_int: bool,
}

/// The session key of a `-sess` algorithm: the cnonce of the first
/// request on the nonce (cnonce-prime) and `H(A1)` (§3.4.2).
struct Session {
    cnonce: String,
    ha1: Hex,
}

/// The `Authorization` of one request.
#[derive(Debug)]
pub struct Authorization {
    /// The credentials to send in `Authorization` (or
    /// `Proxy-Authorization`), with
    /// [`Credentials::to_header_value`].
    pub credentials: Credentials,
    /// What the response's `Authentication-Info` must prove, for
    /// [`DigestClient::verify_authentication_info`].
    pub check: ResponseCheck,
}

/// What a request's `Authentication-Info` must prove (§3.5): the request's
/// parameters and its `H(A1)`, which is password-equivalent and cleared
/// when dropped.
pub struct ResponseCheck {
    algorithm: Algorithm,
    ha1: Hex,
    uri: Vec<u8>,
    pub(super) nonce: Vec<u8>,
    pub(super) nc: u32,
    pub(super) cnonce: String,
    qop: Qop,
}

impl fmt::Debug for ResponseCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseCheck")
            .field("algorithm", &self.algorithm)
            .field("nc", &self.nc)
            .field("qop", &self.qop)
            .finish_non_exhaustive()
    }
}

/// What [`DigestClient::verify_authentication_info`] established.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MutualAuth {
    /// `rspauth` verified: the server knows the password (and, with
    /// `auth-int`, the response body is the one it digested).
    Verified,
    /// The field holds no `rspauth`: the server proved nothing.
    NotProvided,
}

impl DigestClient {
    /// A session for `challenge`, with the user's name and password.
    ///
    /// The session takes `challenge` as it is: the checks of
    /// [`update_challenge`](Self::update_challenge) against a weaker
    /// algorithm, a dropped `userhash` or a dropped `auth-int` hold
    /// within a session only. A caller that builds a new session after a
    /// challenge without `stale=true` (§3.6) keeps its own minimum, such
    /// as the algorithm and `userhash` of the previous session, and checks
    /// the new challenge against it before calling this.
    ///
    /// With `charset=UTF-8`, the user name is enforced as
    /// UsernameCasePreserved (part by part, for space-separated userparts)
    /// and the password as OpaqueString (§4). Fails if the provider lacks
    /// the challenge's hash, the user name holds a colon, either holds a
    /// control character, or a PRECIS rule does not hold.
    pub fn new(
        provider: &'static CryptoProvider,
        challenge: DigestChallenge,
        username: &str,
        password: &str,
    ) -> Result<Self, Error> {
        challenge.algorithm().hash(provider)?;
        let (username, password) = prepare(challenge.charset_utf8(), username, password)?;
        Ok(Self {
            provider,
            challenge,
            username,
            password,
            nc: 0,
            session: None,
            used_auth_int: false,
        })
    }

    /// The challenge of the session.
    pub fn challenge(&self) -> &DigestChallenge {
        &self.challenge
    }

    /// How many requests were authorized with the current nonce.
    pub fn nonce_count(&self) -> u32 {
        self.nc
    }

    /// Starts again with a new challenge of the same realm, such as one
    /// with `stale=true` (§3.3, §3.6): the nonce count restarts and the
    /// user name and password are kept. A challenge without `stale=true`
    /// says that they are wrong; the caller then asks the user again and
    /// builds a new session.
    ///
    /// Fails with [`Error::AlgorithmDowngrade`] if the new challenge's
    /// algorithm is weaker than the session's (`SHA-512-256`, then
    /// `SHA-256`, then `MD5`, as [`DigestChallenge::choose`] ranks them),
    /// so that a forged `stale=true` cannot move a session that chose
    /// `SHA-256` to `MD5`: `MD5` is taken only by a session that was
    /// already `MD5`. A `-sess` variant of the same hash, or a stronger
    /// hash, is taken.
    ///
    /// For the same reason, it fails with [`Error::UserhashDowngrade`] if
    /// the session's challenge had `userhash=true` and the new one does
    /// not, which would send the user name in the clear (§3.4.4), and
    /// with [`Error::QopDowngrade`] if a request of the session used
    /// `auth-int` and the new challenge does not offer it, which would
    /// leave request bodies without integrity protection. A challenge
    /// that adds `userhash` or `auth-int` is taken. On any error the
    /// session is unchanged.
    pub fn update_challenge(&mut self, challenge: DigestChallenge) -> Result<(), Error> {
        if challenge.realm() != self.challenge.realm() {
            return Err(Error::RealmMismatch);
        }
        if challenge.algorithm().rank() < self.challenge.algorithm().rank() {
            return Err(Error::AlgorithmDowngrade);
        }
        if self.challenge.userhash() && !challenge.userhash() {
            return Err(Error::UserhashDowngrade);
        }
        if self.used_auth_int && !challenge.supports_qop(Qop::AuthInt) {
            return Err(Error::QopDowngrade);
        }
        challenge.algorithm().hash(self.provider)?;
        let (username, password) =
            prepare(challenge.charset_utf8(), &self.username, &self.password)?;
        self.challenge = challenge;
        self.username = username;
        self.password = password;
        self.nc = 0;
        self.session = None;
        Ok(())
    }

    /// An entity hasher for the algorithm of the session, to digest a
    /// request body for `auth-int` or a response body to check `rspauth`.
    pub fn entity_hasher(&self) -> Result<EntityHasher, Error> {
        EntityHasher::new(self.provider, self.challenge.algorithm())
    }

    /// The `Authorization` of a request with `method` and request target
    /// `uri` (the request-target as sent, §3.4.6), with a cnonce from
    /// the provider's random source.
    ///
    /// The quality of protection is `auth-int` when the server takes it
    /// and `entity` (the digest of the request body) is given, and `auth`
    /// otherwise; [`Error::EntityDigestRequired`] if the server takes
    /// only `auth-int` and no `entity` is given.
    pub fn authorize(
        &mut self,
        method: &str,
        uri: &str,
        entity: Option<&EntityDigest>,
    ) -> Result<Authorization, Error> {
        let cnonce = match &self.session {
            Some(session) => session.cnonce.clone(),
            None => {
                let mut random = Zeroizing::new([0u8; CNONCE_LEN]);
                self.provider.random.fill(random.as_mut())?;
                BASE64.encode(random.as_ref())
            }
        };
        self.authorize_with_cnonce(method, uri, entity, &cnonce)
    }

    /// Like [`authorize`](Self::authorize), with a cnonce the caller
    /// chose: printable ASCII without `"` or `\`, and unpredictable, since
    /// it guards against chosen-plaintext attacks (§5.9).
    ///
    /// With a `-sess` algorithm, the cnonce of the first request on a
    /// nonce enters the session key (§3.4.2), and every later request on
    /// that nonce must use it again.
    pub fn authorize_with_cnonce(
        &mut self,
        method: &str,
        uri: &str,
        entity: Option<&EntityDigest>,
        cnonce: &str,
    ) -> Result<Authorization, Error> {
        if !field::is_token(method.as_bytes()) {
            return Err(Error::InvalidParameter("method"));
        }
        check_quoted(uri.as_bytes(), "uri")?;
        if uri.is_empty() {
            return Err(Error::InvalidParameter("uri"));
        }
        if cnonce.is_empty()
            || cnonce.len() > MAX_PARAM_LEN
            || !cnonce
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
        {
            return Err(Error::InvalidParameter("cnonce"));
        }
        let challenge = &self.challenge;
        let qop = if entity.is_some() && challenge.supports_qop(Qop::AuthInt) {
            Qop::AuthInt
        } else if challenge.supports_qop(Qop::Auth) {
            Qop::Auth
        } else {
            return Err(Error::EntityDigestRequired);
        };
        let nc = self.nc.checked_add(1).ok_or(Error::NonceCountExhausted)?;
        let algorithm = challenge.algorithm();
        let hash = algorithm.hash(self.provider)?;
        let realm = challenge.realm();
        let nonce = challenge.nonce();
        let username = self.username.as_bytes();

        let ha1 = match &self.session {
            Some(session) if session.cnonce != cnonce => {
                return Err(Error::InvalidParameter("cnonce"));
            }
            Some(session) => session.ha1.clone(),
            None => {
                let base = ha1(hash, username, realm, self.password.as_bytes());
                session_ha1(hash, algorithm, base, nonce, cnonce.as_bytes())
            }
        };
        let input = DigestInput {
            method: Some(method.as_bytes()),
            uri: uri.as_bytes(),
            nonce,
            nc,
            cnonce: cnonce.as_bytes(),
            qop,
            entity,
        };
        let response = digest(hash, algorithm, &ha1, &input)?;

        let mut params = Vec::with_capacity(11);
        let quoted = |name: &str, value: &[u8]| {
            AuthParam::quoted(name, value).map_err(|_| Error::InvalidParameter("credentials"))
        };
        let token = |name: &str, value: &[u8]| {
            AuthParam::new(name, value).map_err(|_| Error::InvalidParameter("credentials"))
        };
        if challenge.userhash() {
            // §3.4.4: H(username ":" realm).
            let hashed = h(hash, &[username, b":", realm]);
            params.push(quoted("username", hashed.as_bytes())?);
        } else if is_printable_ascii(&self.username) {
            params.push(quoted("username", username)?);
        } else {
            // §4: a user name that a quoted string does not carry as
            // text goes in `username*` (RFC 8187).
            let encoded = ExtValue::new(String::from(self.username.as_str())).encode();
            params.push(token("username*", encoded.as_bytes())?);
        }
        params.push(quoted("realm", realm)?);
        params.push(quoted("uri", uri.as_bytes())?);
        params.push(token("algorithm", algorithm.name().as_bytes())?);
        params.push(quoted("nonce", nonce)?);
        params.push(token("nc", &format_nc(nc))?);
        params.push(quoted("cnonce", cnonce.as_bytes())?);
        params.push(token("qop", qop.as_str().as_bytes())?);
        params.push(quoted("response", response.as_bytes())?);
        if let Some(opaque) = challenge.opaque() {
            params.push(quoted("opaque", opaque)?);
        }
        if challenge.userhash() {
            params.push(token("userhash", b"true")?);
        }
        let credentials = Credentials::new(SCHEME, AuthData::Params(params))
            .map_err(|_| Error::InvalidParameter("credentials"))?;

        if algorithm.is_session() && self.session.is_none() {
            self.session = Some(Session {
                cnonce: String::from(cnonce),
                ha1: ha1.clone(),
            });
        }
        self.nc = nc;
        self.used_auth_int |= qop == Qop::AuthInt;
        Ok(Authorization {
            credentials,
            check: ResponseCheck {
                algorithm,
                ha1,
                uri: uri.as_bytes().to_vec(),
                nonce: nonce.to_vec(),
                nc,
                cnonce: String::from(cnonce),
                qop,
            },
        })
    }

    /// Checks the `Authentication-Info` (or `Proxy-Authentication-Info`)
    /// value of the response to the request of `check` (§3.5).
    ///
    /// When it holds `rspauth`, its `qop`, `cnonce` and `nc` must be
    /// those of the request and `rspauth` must be the digest of the
    /// request's `H(A1)`, compared in constant time; with `auth-int`,
    /// `entity` is the digest of the response body. A field without
    /// `rspauth` proves nothing ([`MutualAuth::NotProvided`]), but must
    /// not then hold a `qop`.
    ///
    /// A `nextnonce` for the session's current nonce replaces it, and the
    /// nonce count restarts, unless the check fails. It is taken from a
    /// field without `rspauth` too, which RFC 7616 §3.5 allows: such a
    /// field is not authenticated, so an on-path attacker can change the
    /// nonce, but without TLS it can do more than that anyway (§5.8),
    /// and a wrong nonce only costs a `stale` round trip.
    pub fn verify_authentication_info(
        &mut self,
        check: &ResponseCheck,
        value: &[u8],
        entity: Option<&EntityDigest>,
    ) -> Result<MutualAuth, Error> {
        let info = check.verify_info(self.provider, value, entity)?;
        if let Some(next) = info.nextnonce
            && check.nonce == self.challenge.nonce()
            && let Ok(challenge) = self.challenge.clone().with_nonce(&next)
        {
            self.challenge = challenge;
            self.nc = 0;
            self.session = None;
        }
        Ok(info.result)
    }
}

/// What [`ResponseCheck::verify_info`] read from `Authentication-Info`.
struct CheckedInfo {
    result: MutualAuth,
    nextnonce: Option<Vec<u8>>,
}

impl ResponseCheck {
    /// Checks the `Authentication-Info` (or `Proxy-Authentication-Info`)
    /// value of the response to the request of this check, as
    /// [`DigestClient::verify_authentication_info`] does, without a
    /// session: a `nextnonce` is not taken.
    ///
    /// For a caller whose session moved on since the request (it was
    /// replaced by a new challenge, say): the proof of the response still
    /// holds, but a `nextnonce` for the old nonce must not replace the new
    /// one.
    pub fn verify(
        &self,
        provider: &CryptoProvider,
        value: &[u8],
        entity: Option<&EntityDigest>,
    ) -> Result<MutualAuth, Error> {
        self.verify_info(provider, value, entity)
            .map(|info| info.result)
    }

    fn verify_info(
        &self,
        provider: &CryptoProvider,
        value: &[u8],
        entity: Option<&EntityDigest>,
    ) -> Result<CheckedInfo, Error> {
        let check = self;
        let params = auth::parse_params(value)
            .map_err(|_| Error::InvalidParameter("Authentication-Info"))?;
        if params.len() > MAX_PARAMS || params.iter().any(|p| p.value().len() > MAX_PARAM_LEN) {
            return Err(Error::TooLarge);
        }
        let result = match param(&params, "rspauth") {
            Some(rspauth) => {
                let qop = param(&params, "qop").and_then(Qop::from_token);
                let cnonce = param(&params, "cnonce");
                let nc = param(&params, "nc").and_then(parse_nc);
                if qop != Some(check.qop)
                    || cnonce != Some(check.cnonce.as_bytes())
                    || nc != Some(check.nc)
                {
                    return Err(Error::AuthenticationInfoMismatch);
                }
                let hash = check.algorithm.hash(provider)?;
                let input = DigestInput {
                    method: None,
                    uri: &check.uri,
                    nonce: &check.nonce,
                    nc: check.nc,
                    cnonce: check.cnonce.as_bytes(),
                    qop: check.qop,
                    entity,
                };
                let expected = digest(hash, check.algorithm, &check.ha1, &input)?;
                let received = Hex::parse(rspauth, check.algorithm.hash_algorithm().output_len())
                    .ok_or(Error::RspauthMismatch)?;
                if !expected.ct_eq(&received) {
                    return Err(Error::RspauthMismatch);
                }
                MutualAuth::Verified
            }
            None if param(&params, "qop").is_some() => {
                return Err(Error::MissingParameter("rspauth"));
            }
            None => MutualAuth::NotProvided,
        };
        let nextnonce = param(&params, "nextnonce")
            .filter(|next| !next.is_empty())
            .map(<[u8]>::to_vec);
        Ok(CheckedInfo { result, nextnonce })
    }
}

impl fmt::Debug for DigestClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DigestClient")
            .field("algorithm", &self.challenge.algorithm())
            .field("nc", &self.nc)
            .finish_non_exhaustive()
    }
}

/// Prepares the user name and password for a challenge (§4).
fn prepare(
    utf8: bool,
    username: &str,
    password: &str,
) -> Result<(Zeroizing<String>, Zeroizing<String>), Error> {
    if userpass::has_control(username) || userpass::has_control(password) {
        return Err(Error::ControlCharacter);
    }
    if utf8 {
        let username = Zeroizing::new(userpass::enforce_username(username)?);
        Ok((username, userpass::enforce_password(password)?))
    } else if username.contains(':') {
        Err(Error::ColonInUsername)
    } else {
        Ok((
            Zeroizing::new(String::from(username)),
            Zeroizing::new(String::from(password)),
        ))
    }
}
