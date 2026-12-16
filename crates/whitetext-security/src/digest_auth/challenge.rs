//! The `Digest` challenge of `WWW-Authenticate` and `Proxy-Authenticate`
//! (RFC 7616 §3.3).

use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::auth::{AuthData, AuthParam, Challenge};
use whitetext_core::field;

use super::{
    Algorithm, Error, MAX_DOMAIN_URIS, MAX_PARAM_LEN, Qop, SCHEME, checked_params, is_true, param,
};
use crate::crypto::CryptoProvider;

/// A `Digest` challenge (RFC 7616 §3.3).
///
/// A client reads one with [`parse`](Self::parse) or picks one with
/// [`choose`](Self::choose); a server builds one with [`new`](Self::new)
/// and the `with_*` methods, or through
/// [`DigestServer`](super::DigestServer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestChallenge {
    realm: Vec<u8>,
    domain: Vec<String>,
    nonce: Vec<u8>,
    opaque: Option<Vec<u8>>,
    stale: bool,
    algorithm: Algorithm,
    auth: bool,
    auth_int: bool,
    charset_utf8: bool,
    userhash: bool,
}

impl DigestChallenge {
    /// A challenge for `realm` with `nonce`, `algorithm` and the
    /// qualities of protection `qops`.
    ///
    /// Fails if the realm or the nonce cannot be sent in a quoted string,
    /// the nonce is empty, either is longer than
    /// [`MAX_PARAM_LEN`](super::MAX_PARAM_LEN), or `qops` is empty.
    pub fn new(
        realm: impl Into<Vec<u8>>,
        nonce: impl Into<Vec<u8>>,
        algorithm: Algorithm,
        qops: &[Qop],
    ) -> Result<Self, Error> {
        let realm = realm.into();
        let nonce = nonce.into();
        check_quoted(&realm, "realm")?;
        check_quoted(&nonce, "nonce")?;
        if nonce.is_empty() {
            return Err(Error::InvalidParameter("nonce"));
        }
        if qops.is_empty() {
            return Err(Error::NoSupportedQop);
        }
        Ok(Self {
            realm,
            domain: Vec::new(),
            nonce,
            opaque: None,
            stale: false,
            algorithm,
            auth: qops.contains(&Qop::Auth),
            auth_int: qops.contains(&Qop::AuthInt),
            charset_utf8: false,
            userhash: false,
        })
    }

    /// The challenge with an `opaque` value, which the client returns
    /// unchanged.
    pub fn with_opaque(mut self, opaque: impl Into<Vec<u8>>) -> Result<Self, Error> {
        let opaque = opaque.into();
        check_quoted(&opaque, "opaque")?;
        self.opaque = Some(opaque);
        Ok(self)
    }

    /// The challenge with a `domain`: the URIs of the protection space
    /// (§3.3), each an absolute URI or an absolute path without spaces.
    pub fn with_domain(mut self, uris: &[&str]) -> Result<Self, Error> {
        let len = uris.iter().map(|u| u.len() + 1).sum::<usize>();
        if uris.len() > MAX_DOMAIN_URIS || len > MAX_PARAM_LEN {
            return Err(Error::TooLarge);
        }
        if uris
            .iter()
            .any(|u| u.is_empty() || !u.bytes().all(|b| b.is_ascii_graphic() && b != b'"'))
        {
            return Err(Error::InvalidParameter("domain"));
        }
        self.domain = uris.iter().map(|&u| String::from(u)).collect();
        Ok(self)
    }

    /// The challenge with `stale`: the previous request was refused for
    /// its nonce only, so the client may retry without asking the user
    /// again (§3.3).
    pub fn with_stale(mut self, stale: bool) -> Self {
        self.stale = stale;
        self
    }

    /// The challenge with `charset=UTF-8` (§4).
    pub fn with_charset_utf8(mut self, utf8: bool) -> Self {
        self.charset_utf8 = utf8;
        self
    }

    /// The challenge with `userhash=true` (§3.4.4): the client sends the
    /// user name hashed.
    pub fn with_userhash(mut self, userhash: bool) -> Self {
        self.userhash = userhash;
        self
    }

    /// The challenge with another nonce, as `nextnonce` gives.
    pub(super) fn with_nonce(mut self, nonce: &[u8]) -> Result<Self, Error> {
        check_quoted(nonce, "nextnonce")?;
        self.nonce = nonce.to_vec();
        Ok(self)
    }

    /// Reads a `Digest` challenge.
    ///
    /// `realm` and `nonce` are required, and so is a `qop` with `auth` or
    /// `auth-int` (§3.3); unknown `qop` options are ignored. A missing
    /// `algorithm` is `MD5`; an unknown one fails with
    /// [`Error::UnsupportedAlgorithm`], so that the client tries another
    /// challenge. `stale`, `charset` and `userhash` follow §3.3 and §4:
    /// `stale` and `userhash` are true only if `true` in any case, and
    /// `charset` matters only if `UTF-8` in any case. Unknown parameters
    /// are ignored.
    pub fn parse(challenge: &Challenge) -> Result<Self, Error> {
        if !challenge.scheme_is(SCHEME) {
            return Err(Error::NotDigest);
        }
        let params = checked_params(challenge.data())?;
        let realm = param(params, "realm").ok_or(Error::MissingParameter("realm"))?;
        let nonce = param(params, "nonce").ok_or(Error::MissingParameter("nonce"))?;
        if nonce.is_empty() {
            return Err(Error::InvalidParameter("nonce"));
        }
        let algorithm = match param(params, "algorithm") {
            Some(name) => Algorithm::from_name(name).ok_or(Error::UnsupportedAlgorithm)?,
            None => Algorithm::Md5,
        };
        let qop = param(params, "qop").ok_or(Error::MissingParameter("qop"))?;
        let (mut auth, mut auth_int) = (false, false);
        for option in field::list(qop) {
            match Qop::from_token(option) {
                Some(Qop::Auth) => auth = true,
                Some(Qop::AuthInt) => auth_int = true,
                None => {}
            }
        }
        if !auth && !auth_int {
            return Err(Error::NoSupportedQop);
        }
        let mut domain = Vec::new();
        if let Some(uris) = param(params, "domain") {
            for uri in uris.split(|&b| b == b' ').filter(|u| !u.is_empty()) {
                if domain.len() == MAX_DOMAIN_URIS {
                    return Err(Error::TooLarge);
                }
                let uri =
                    core::str::from_utf8(uri).map_err(|_| Error::InvalidParameter("domain"))?;
                domain.push(String::from(uri));
            }
        }
        Ok(Self {
            realm: realm.to_vec(),
            domain,
            nonce: nonce.to_vec(),
            opaque: param(params, "opaque").map(<[u8]>::to_vec),
            stale: is_true(param(params, "stale")),
            algorithm,
            auth,
            auth_int,
            charset_utf8: param(params, "charset")
                .is_some_and(|v| v.eq_ignore_ascii_case(b"UTF-8")),
            userhash: is_true(param(params, "userhash")),
        })
    }

    /// The challenge a client answers among `challenges`: the strongest
    /// algorithm that `provider` supports (`SHA-512-256`, then `SHA-256`,
    /// then `MD5`, the last only with `allow_md5`), and the first of
    /// those in the server's order (§3.7). Challenges of other schemes
    /// and those that do not parse are skipped.
    pub fn choose(
        challenges: &[Challenge],
        provider: &CryptoProvider,
        allow_md5: bool,
    ) -> Option<Self> {
        let mut best: Option<Self> = None;
        for challenge in challenges.iter().filter_map(|c| Self::parse(c).ok()) {
            let algorithm = challenge.algorithm;
            if (!allow_md5 && algorithm.rank() == Algorithm::Md5.rank())
                || provider.hash(algorithm.hash_algorithm()).is_err()
            {
                continue;
            }
            if best
                .as_ref()
                .is_none_or(|b| algorithm.rank() > b.algorithm.rank())
            {
                best = Some(challenge);
            }
        }
        best
    }

    /// The `realm`.
    pub fn realm(&self) -> &[u8] {
        &self.realm
    }

    /// The URIs of the `domain` (§3.3). Empty when absent: the protection
    /// space is then the whole origin. A proxy challenge's `domain` is
    /// meaningless and must be ignored.
    pub fn domain(&self) -> &[String] {
        &self.domain
    }

    /// The `nonce`.
    pub fn nonce(&self) -> &[u8] {
        &self.nonce
    }

    /// The `opaque` value.
    pub fn opaque(&self) -> Option<&[u8]> {
        self.opaque.as_deref()
    }

    /// Whether the challenge says `stale=true`.
    pub fn stale(&self) -> bool {
        self.stale
    }

    /// The algorithm (`MD5` when the challenge names none).
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Whether the server takes `qop`.
    pub fn supports_qop(&self, qop: Qop) -> bool {
        match qop {
            Qop::Auth => self.auth,
            Qop::AuthInt => self.auth_int,
        }
    }

    /// Whether the challenge says `charset=UTF-8`.
    pub fn charset_utf8(&self) -> bool {
        self.charset_utf8
    }

    /// Whether the challenge says `userhash=true`.
    pub fn userhash(&self) -> bool {
        self.userhash
    }

    /// The challenge as sent: `realm`, `domain`, `nonce`, `opaque` and
    /// `qop` as quoted strings, `stale` and `algorithm` as tokens
    /// (§3.3), and `charset` and `userhash` as tokens too.
    // The constructors and the parser checked every value, and the names
    // are distinct tokens: building cannot fail.
    #[allow(clippy::expect_used)]
    pub fn to_challenge(&self) -> Challenge {
        let quoted = |name: &str, value: &[u8]| {
            AuthParam::quoted(name, value).expect("checked quoted-string value")
        };
        let token =
            |name: &str, value: &str| AuthParam::new(name, value).expect("checked token value");
        let mut params = Vec::with_capacity(9);
        params.push(quoted("realm", &self.realm));
        if !self.domain.is_empty() {
            params.push(quoted("domain", self.domain.join(" ").as_bytes()));
        }
        let qop = match (self.auth, self.auth_int) {
            (true, true) => "auth, auth-int",
            (false, true) => "auth-int",
            _ => "auth",
        };
        params.push(quoted("qop", qop.as_bytes()));
        params.push(token("algorithm", self.algorithm.name()));
        params.push(quoted("nonce", &self.nonce));
        if let Some(opaque) = &self.opaque {
            params.push(quoted("opaque", opaque));
        }
        if self.stale {
            params.push(token("stale", "true"));
        }
        if self.charset_utf8 {
            params.push(token("charset", "UTF-8"));
        }
        if self.userhash {
            params.push(token("userhash", "true"));
        }
        Challenge::new(SCHEME, AuthData::Params(params)).expect("valid challenge")
    }
}

/// Checks a value that is sent as a quoted string.
pub(super) fn check_quoted(value: &[u8], name: &'static str) -> Result<(), Error> {
    if value.len() > MAX_PARAM_LEN {
        return Err(Error::TooLarge);
    }
    if !value.iter().all(|&b| field::is_quoted_pair_char(b)) {
        return Err(Error::InvalidParameter(name));
    }
    Ok(())
}
