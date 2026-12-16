//! A Digest exchange (RFC 7616) of `sec_digest_auth`: a server built from
//! fuzzed settings challenges, a client answers, and the server verifies
//! the credentials as sent and as changed.

use std::cell::RefCell;
use std::collections::HashSet;

use whitetext_core::auth::{self, AuthData, AuthParam, Credentials};
use whitetext_core::field;
use whitetext_security::crypto::{CryptoProvider, rustcrypto};
use whitetext_security::digest_auth::{
    Algorithm, DigestChallenge, DigestClient, DigestCredentials, DigestServer, EntityDigest, Error,
    MAX_PARAM_LEN, MutualAuth, NonceCheck, NonceKey, Qop, RequestInfo, ResponseCheck, StoredSecret,
    Username, Verified, VerifyError,
};

use super::digest::{Inputs, NONCE_SECRET, digest, expected_check, h, rank};
use super::{prepare, text};
use crate::input::Input;

mod seeds;

pub(super) use seeds::seeds;

const OPAQUE: &[u8] = b"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS";

/// The settings of an exchange, read from the input.
struct Settings<'a> {
    algorithms: Vec<Algorithm>,
    qops: Vec<Qop>,
    utf8: bool,
    userhash: bool,
    opaque: bool,
    stale: bool,
    allow_md5: bool,
    stored_ha1: bool,
    /// The lookup returns the secret whatever the name (for stored
    /// passwords, whose name the server checks).
    adversarial: bool,
    use_entity: bool,
    nextnonce: bool,
    other_cnonce: bool,
    /// Which parameters to change, one bit each.
    mutations: u16,
    /// Where to change a digit.
    position: usize,
    now: u64,
    checked_at: u64,
    max_age: u64,
    skew: u64,
    salt: [u8; 16],
    requests: usize,
    downgrade: [u8; 4],
    realm: &'a [u8],
    user: String,
    password: String,
    wrong: String,
    method: String,
    uri: String,
    cnonce: String,
    body: &'a [u8],
    response_body: &'a [u8],
    info: &'a [u8],
}

impl<'a> Settings<'a> {
    fn read(input: &mut Input<'a>) -> Self {
        let mask = input.byte();
        let mut algorithms: Vec<Algorithm> = Algorithm::ALL
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, &a)| a)
            .collect();
        if algorithms.is_empty() {
            algorithms.push(Algorithm::Sha256);
        }
        let rotate = input.choose(algorithms.len());
        algorithms.rotate_left(rotate);
        let flags = input.byte();
        let more = input.byte();
        let mut qops = Vec::new();
        if flags & 1 != 0 {
            qops.push(Qop::Auth);
        }
        if flags & 2 != 0 {
            qops.push(Qop::AuthInt);
        }
        if qops.is_empty() {
            qops.push(Qop::Auth);
        }
        let position = usize::from(input.byte());
        let mutations = input.u16();
        let now = u64::from_be_bytes(input.array());
        let delta = u64::from(input.u16());
        let checked_at = if more & 8 != 0 {
            now.checked_sub(delta)
        } else {
            now.checked_add(delta)
        };
        Self {
            algorithms,
            qops,
            utf8: flags & 4 != 0,
            userhash: flags & 8 != 0,
            opaque: flags & 16 != 0,
            stale: flags & 32 != 0,
            allow_md5: flags & 64 != 0,
            stored_ha1: flags & 128 != 0,
            adversarial: more & 1 != 0,
            use_entity: more & 2 != 0,
            nextnonce: more & 4 != 0,
            other_cnonce: more & 16 != 0,
            mutations,
            position,
            now,
            checked_at: checked_at.unwrap_or(now),
            max_age: u64::from(input.u16()),
            skew: u64::from(input.byte()),
            salt: input.array(),
            requests: 1 + input.choose(4),
            downgrade: input.array(),
            realm: input.short_field(),
            user: text(input.short_field()),
            password: text(input.short_field()),
            wrong: text(input.short_field()),
            method: text(input.short_field()),
            uri: text(input.short_field()),
            cnonce: text(input.short_field()),
            body: input.short_field(),
            response_body: input.short_field(),
            info: input.rest(),
        }
    }
}

/// The server side: the server, its nonce key, what it stores and the
/// nonce counts it has seen.
struct Server<'a> {
    s: &'a Settings<'a>,
    server: DigestServer,
    key: NonceKey,
    /// The user name as the client prepared it.
    name: String,
    seen: RefCell<HashSet<(Vec<u8>, u32)>>,
}

/// What a verification gave: the result, the user name given to the
/// lookup and whether the nonce hook was called.
type Outcome = (Result<Verified, VerifyError>, Option<Username>, bool);

impl Server<'_> {
    /// The user name the server's lookup should get.
    fn expected_name(&self, algorithm: Algorithm) -> Username {
        if self.s.userhash {
            Username::Hashed(h(algorithm, &[self.name.as_bytes(), b":", self.s.realm]))
        } else {
            Username::Plain(self.name.clone())
        }
    }

    fn lookup(&self, name: &Username, algorithm: Algorithm) -> Option<StoredSecret> {
        let right = *name == self.expected_name(algorithm);
        if !right && !(self.s.adversarial && !self.s.stored_ha1) {
            return None;
        }
        let (user, password) = (&self.s.user, &self.s.password);
        Some(if self.s.stored_ha1 {
            let ha1 = self.server.ha1(algorithm, user, password).unwrap();
            StoredSecret::ha1(algorithm, &ha1).unwrap()
        } else {
            StoredSecret::password(user, password)
        })
    }

    /// Verifies `credentials`; the nonce hook refuses a nonce count seen
    /// before and checks the nonce with the key at the fuzzed time.
    fn verify(&self, credentials: &DigestCredentials, request: &RequestInfo<'_>) -> Outcome {
        let mut looked_up = None;
        let mut called = false;
        let result = self.server.verify(
            credentials,
            request,
            |name, algorithm| {
                looked_up = Some(name.clone());
                self.lookup(name, algorithm)
            },
            |used| {
                called = true;
                assert_eq!(used.nonce, credentials.nonce());
                assert_eq!(used.nc, credentials.nc());
                assert_eq!(used.cnonce, credentials.cnonce());
                if !self
                    .seen
                    .borrow_mut()
                    .insert((used.nonce.to_vec(), used.nc))
                {
                    return NonceCheck::Invalid;
                }
                let s = self.s;
                self.key.check(used.nonce, s.checked_at, s.max_age, s.realm)
            },
        );
        (result, looked_up, called)
    }
}

/// The qualities of protection a challenge offers.
fn offered(challenge: &DigestChallenge) -> Vec<Qop> {
    [Qop::Auth, Qop::AuthInt]
        .into_iter()
        .filter(|&q| challenge.supports_qop(q))
        .collect()
}

/// The quality of protection a client uses (§3.4): `auth-int` when it has
/// the entity digest and the server takes it, otherwise `auth`.
fn expected_qop(qops: &[Qop], entity: bool) -> Option<Qop> {
    if entity && qops.contains(&Qop::AuthInt) {
        Some(Qop::AuthInt)
    } else if qops.contains(&Qop::Auth) {
        Some(Qop::Auth)
    } else {
        None
    }
}

/// `value` with its hexadecimal digit at `position` replaced by the next.
fn bump_hex(value: &[u8], position: usize) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = value.to_ascii_lowercase();
    if let Some(b) = out.get_mut(position % value.len().max(1)) {
        let digit = HEX.iter().position(|h| h == b).unwrap_or(0);
        *b = HEX[(digit + 1) % 16];
    }
    out
}

/// `params` with the parameter `name` replaced by `value`, or removed.
fn replace(params: &[AuthParam], name: &str, value: Option<&[u8]>) -> Option<Vec<AuthParam>> {
    let mut out: Vec<AuthParam> = params
        .iter()
        .filter(|p| p.name() != name)
        .cloned()
        .collect();
    if let Some(value) = value {
        out.push(AuthParam::new(name, value).ok()?);
    }
    Some(out)
}

fn param<'p>(params: &'p [AuthParam], name: &str) -> Option<&'p [u8]> {
    params
        .iter()
        .find(|p| p.name() == name)
        .map(AuthParam::value)
}

/// An `nc` of 8 hexadecimal digits.
fn parse_nc(value: &[u8]) -> Option<u32> {
    if value.len() != 8 || !value.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u32::from_str_radix(std::str::from_utf8(value).ok()?, 16).ok()
}

/// The request of the exchange, as both sides see it.
struct Request<'r> {
    method: &'r str,
    uri: &'r str,
    entity: Option<&'r EntityDigest>,
}

impl Request<'_> {
    fn info(&self) -> RequestInfo<'_> {
        let info = RequestInfo::new(self.method, self.uri);
        match self.entity {
            Some(entity) => info.with_entity(entity),
            None => info,
        }
    }
}

/// A Digest exchange.
pub(super) fn exchange(input: &mut Input<'_>) {
    let s = Settings::read(input);
    let provider = rustcrypto::provider();
    let Ok(server) = DigestServer::new(provider, s.realm) else {
        assert!(!s.realm.iter().all(|&b| field::is_quoted_pair_char(b)));
        return;
    };
    let mut server = server
        .with_algorithms(&s.algorithms)
        .unwrap()
        .with_qops(&s.qops)
        .unwrap()
        .with_charset_utf8(s.utf8)
        .with_userhash(s.userhash);
    if s.opaque {
        server = server.with_opaque(OPAQUE).unwrap();
    }
    let key = NonceKey::new(provider, &NONCE_SECRET)
        .unwrap()
        .with_clock_skew(s.skew);
    let nonce = key.issue_with_salt(s.now, &s.salt, s.realm);
    let fresh = expected_check(s.now, s.checked_at, s.max_age, s.skew);
    assert_eq!(
        key.check(nonce.as_bytes(), s.checked_at, s.max_age, s.realm),
        fresh
    );
    let other_context = [s.realm, b"x"].concat();
    let check = key.check(nonce.as_bytes(), s.checked_at, s.max_age, &other_context);
    assert_eq!(check, NonceCheck::Invalid);
    let changed = bump_hex(nonce.as_bytes(), s.position);
    let check = key.check(&changed, s.checked_at, s.max_age, s.realm);
    assert_eq!(check, NonceCheck::Invalid);

    // The challenges: one per algorithm, in order, with the settings.
    let challenges = server.challenges(nonce.as_bytes(), s.stale).unwrap();
    assert_eq!(challenges.len(), s.algorithms.len());
    for (challenge, &algorithm) in challenges.iter().zip(&s.algorithms) {
        let parsed = DigestChallenge::parse(challenge).unwrap();
        assert_eq!(parsed.realm(), s.realm);
        assert_eq!(parsed.nonce(), nonce.as_bytes());
        assert_eq!(parsed.algorithm(), algorithm);
        assert_eq!(parsed.stale(), s.stale);
        assert_eq!(parsed.charset_utf8(), s.utf8);
        assert_eq!(parsed.userhash(), s.userhash);
        assert_eq!(parsed.opaque(), s.opaque.then_some(OPAQUE));
        assert_eq!(offered(&parsed), s.qops);
    }
    let mut best: Option<Algorithm> = None;
    for &algorithm in &s.algorithms {
        if (s.allow_md5 || rank(algorithm) > 1) && best.is_none_or(|b| rank(algorithm) > rank(b)) {
            best = Some(algorithm);
        }
    }
    let chosen = DigestChallenge::choose(&challenges, provider, s.allow_md5);
    assert_eq!(chosen.as_ref().map(DigestChallenge::algorithm), best);
    let Some(chosen) = chosen else {
        return;
    };
    let algorithm = chosen.algorithm();

    let prepared = prepare(s.utf8, &s.user, &s.password);
    let client = DigestClient::new(provider, chosen.clone(), &s.user, &s.password);
    assert_eq!(client.is_ok(), prepared.is_some());
    let (Ok(mut client), Some((name, password))) = (client, prepared) else {
        return;
    };
    let ha1 = h(
        algorithm,
        &[name.as_bytes(), b":", s.realm, b":", password.as_bytes()],
    );
    let stored = server.ha1(algorithm, &s.user, &s.password).unwrap();
    assert_eq!(stored.as_str(), ha1);
    let userhash = server.userhash(algorithm, &s.user).unwrap();
    assert_eq!(userhash, h(algorithm, &[name.as_bytes(), b":", s.realm]));
    let mut wrong = match prepare(s.utf8, &s.user, &s.wrong) {
        Some((_, wrong)) if wrong != password => {
            Some(DigestClient::new(provider, chosen.clone(), &s.user, &s.wrong).unwrap())
        }
        _ => None,
    };

    let server = Server {
        s: &s,
        server,
        key,
        name,
        seen: RefCell::new(HashSet::new()),
    };
    let mut session = Session {
        provider,
        server: &server,
        password,
        nonce: nonce.into_bytes(),
        used_auth_int: false,
        last: None,
    };
    let entity = (s.use_entity && s.qops.contains(&Qop::AuthInt))
        .then(|| EntityDigest::compute(provider, algorithm, s.body).unwrap());
    for i in 0..s.requests {
        if !session.request(&mut client, wrong.as_mut(), entity.as_ref(), i, fresh) {
            return;
        }
    }
    session.fuzzed_info(&mut client);
    session.downgrade(&mut client);
}

/// What the last verified request's `Authentication-Info` proves.
struct Last {
    check: ResponseCheck,
    rspauth: String,
    qop: Qop,
    nc: u32,
    entity: Option<EntityDigest>,
}

/// The client side across requests.
struct Session<'a> {
    provider: &'static CryptoProvider,
    server: &'a Server<'a>,
    /// The password as the client prepared it.
    password: String,
    /// The client's current nonce.
    nonce: Vec<u8>,
    used_auth_int: bool,
    last: Option<Last>,
}

impl Session<'_> {
    /// The inputs of the digests of a request.
    fn inputs<'i>(
        &'i self,
        request: &'i Request<'i>,
        algorithm: Algorithm,
        nc: u32,
        qop: Qop,
    ) -> Inputs<'i> {
        let s = self.server.s;
        Inputs {
            algorithm,
            user: self.server.name.as_bytes(),
            realm: s.realm,
            password: self.password.as_bytes(),
            method: request.method.as_bytes(),
            uri: request.uri.as_bytes(),
            nonce: &self.nonce,
            nc,
            cnonce: s.cnonce.as_bytes(),
            qop,
            body: s.body,
        }
    }

    /// One request: authorize, verify, change and replay. Returns whether
    /// to go on.
    fn request(
        &mut self,
        client: &mut DigestClient,
        wrong: Option<&mut DigestClient>,
        entity: Option<&EntityDigest>,
        i: usize,
        fresh: NonceCheck,
    ) -> bool {
        let s = self.server.s;
        let challenge = client.challenge().clone();
        let algorithm = challenge.algorithm();
        let valid = field::is_token(s.method.as_bytes())
            && !s.uri.is_empty()
            && s.uri.len() <= MAX_PARAM_LEN
            && s.uri.bytes().all(field::is_quoted_pair_char)
            && !s.cnonce.is_empty()
            && s.cnonce
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\');
        let qop = expected_qop(&offered(&challenge), entity.is_some());
        let before = client.nonce_count();
        if s.other_cnonce && algorithm.is_session() && before > 0 && valid {
            // §3.4.2: a session key holds the first cnonce of the nonce.
            let other = format!("{}x", s.cnonce);
            let result = client.authorize_with_cnonce(&s.method, &s.uri, entity, &other);
            assert_eq!(result.unwrap_err(), Error::InvalidParameter("cnonce"));
            assert_eq!(client.nonce_count(), before);
        }
        let result = client.authorize_with_cnonce(&s.method, &s.uri, entity, &s.cnonce);
        let (authorization, qop) = match (valid, qop, result) {
            (true, Some(qop), Ok(authorization)) => (authorization, qop),
            (false, _, Err(Error::InvalidParameter(_)))
            | (true, None, Err(Error::EntityDigestRequired)) => {
                assert_eq!(client.nonce_count(), before);
                return false;
            }
            (valid, qop, result) => panic!("valid {valid}, qop {qop:?}, got {result:?}"),
        };
        let nc = before + 1;
        assert_eq!(client.nonce_count(), nc);
        self.used_auth_int |= qop == Qop::AuthInt;

        let sent = authorization.credentials.to_header_value();
        assert!(sent.is_sensitive());
        let parsed = Credentials::parse(sent.as_bytes()).unwrap();
        assert_eq!(parsed, authorization.credentials);
        let credentials = DigestCredentials::parse(&parsed).unwrap();
        assert_eq!(credentials.realm(), s.realm);
        assert_eq!(credentials.uri(), s.uri.as_bytes());
        assert_eq!(credentials.nonce(), self.nonce.as_slice());
        assert_eq!(credentials.nc(), nc);
        assert_eq!(credentials.cnonce(), s.cnonce.as_bytes());
        assert_eq!(credentials.qop(), qop);
        assert_eq!(credentials.algorithm(), algorithm);
        assert_eq!(credentials.userhash(), s.userhash);
        assert_eq!(credentials.opaque(), s.opaque.then_some(OPAQUE));
        assert_eq!(
            *credentials.username(),
            self.server.expected_name(algorithm)
        );
        let request = Request {
            method: &s.method,
            uri: &s.uri,
            entity,
        };
        let expected = digest(&self.inputs(&request, algorithm, nc, qop));
        assert_eq!(parsed.param("response"), Some(expected.as_bytes()));

        // Changed parameters and a wrong password fail before the nonce
        // hook.
        for which in 0..13 {
            if s.mutations & (1 << which) != 0 {
                self.changed(&parsed, &credentials, &request, which);
            }
        }
        if let Some(wrong) = wrong {
            let authorization = wrong
                .authorize_with_cnonce(&s.method, &s.uri, entity, &s.cnonce)
                .unwrap();
            let value = authorization.credentials.to_header_value();
            let parsed = Credentials::parse(value.as_bytes()).unwrap();
            let credentials = DigestCredentials::parse(&parsed).unwrap();
            let (result, _, called) = self.server.verify(&credentials, &request.info());
            assert_eq!(result.unwrap_err(), VerifyError::BadResponse);
            assert!(!called);
        }

        let (result, looked_up, called) = self.server.verify(&credentials, &request.info());
        assert_eq!(looked_up, Some(self.server.expected_name(algorithm)));
        assert!(called);
        let verified = match (fresh, result) {
            (NonceCheck::Valid, Ok(verified)) => verified,
            (NonceCheck::Stale, Err(VerifyError::StaleNonce))
            | (NonceCheck::Invalid, Err(VerifyError::InvalidNonce)) => return true,
            (fresh, result) => panic!("nonce {fresh:?}, got {:?}", result.map(|_| ())),
        };
        assert_eq!(*verified.username(), self.server.expected_name(algorithm));
        assert_eq!(verified.algorithm(), algorithm);
        assert_eq!(verified.qop(), qop);
        assert_eq!(verified.nonce(), self.nonce.as_slice());
        assert_eq!(verified.nc(), nc);
        // The same nonce count again is a replay.
        let (again, _, called) = self.server.verify(&credentials, &request.info());
        assert_eq!(again.unwrap_err(), VerifyError::InvalidNonce);
        assert!(called);

        self.authentication_info(client, authorization.check, &verified, &request, i);
        true
    }

    /// Verifies credentials with the parameter `which` changed: a change
    /// that parses is refused before the nonce hook is called.
    fn changed(
        &self,
        parsed: &Credentials,
        credentials: &DigestCredentials,
        request: &Request<'_>,
        which: u8,
    ) {
        let s = self.server.s;
        let AuthData::Params(params) = parsed.data() else {
            unreachable!("Digest credentials have parameters");
        };
        let value = |name| param(params, name).unwrap_or_default();
        let mut method = String::from(request.method);
        let mut uri = String::from(request.uri);
        let mut expected = None;
        let changed = match which {
            0 => replace(
                params,
                "response",
                Some(&bump_hex(value("response"), s.position)),
            ),
            1 => {
                expected = Some(VerifyError::UriMismatch);
                replace(params, "uri", Some(&[value("uri"), b"x"].concat()))
            }
            2 => {
                uri.push('x');
                replace(params, "uri", Some(uri.as_bytes()))
            }
            3 => {
                method = String::from(if method == "POST" { "PUT" } else { "POST" });
                Some(params.clone())
            }
            4 => {
                let nc = format!("{:08x}", credentials.nc().wrapping_add(1).max(1));
                replace(params, "nc", Some(nc.as_bytes()))
            }
            5 => replace(params, "cnonce", Some(&[value("cnonce"), b"x"].concat())),
            6 => {
                let other = match credentials.qop() {
                    Qop::Auth => Qop::AuthInt,
                    Qop::AuthInt => Qop::Auth,
                };
                replace(params, "qop", Some(other.as_str().as_bytes()))
            }
            7 => match param(params, "username") {
                Some(name) if credentials.userhash() => {
                    replace(params, "username", Some(&bump_hex(name, s.position)))
                }
                Some(name) => replace(params, "username", Some(&[name, b"x"].concat())),
                None => replace(
                    params,
                    "username*",
                    Some(&[value("username*"), b"x"].concat()),
                ),
            },
            8 => {
                expected = Some(VerifyError::RealmMismatch);
                replace(params, "realm", Some(&[s.realm, b"x"].concat()))
            }
            9 => {
                let all = Algorithm::ALL;
                let index = all
                    .iter()
                    .position(|&a| a == credentials.algorithm())
                    .unwrap();
                let other = all[(index + 1 + s.position % 5) % all.len()];
                replace(params, "algorithm", Some(other.name().as_bytes()))
            }
            10 if credentials.userhash() => replace(params, "userhash", None),
            10 => replace(params, "userhash", Some(b"true")),
            11 if s.opaque => {
                expected = Some(VerifyError::OpaqueMismatch);
                replace(params, "opaque", Some(&[OPAQUE, b"x"].concat()))
            }
            12 => replace(params, "nonce", Some(&[value("nonce"), b"x"].concat())),
            _ => None,
        };
        let Some(changed) = changed else {
            return;
        };
        let changed = Credentials::new(parsed.scheme(), AuthData::Params(changed)).unwrap();
        let value = changed.to_header_value();
        let Ok(credentials) =
            DigestCredentials::parse(&Credentials::parse(value.as_bytes()).unwrap())
        else {
            return;
        };
        let request = Request {
            method: &method,
            uri: &uri,
            entity: request.entity,
        };
        let (result, _, called) = self.server.verify(&credentials, &request.info());
        assert!(!called, "change {which} reached the nonce hook");
        let e = result.map(|_| ()).unwrap_err();
        if let Some(expected) = expected {
            assert_eq!(e, expected);
        }
    }

    /// The server's `Authentication-Info` verifies on the client, and
    /// fails with any of its parameters changed, leaving the session as
    /// it was.
    fn authentication_info(
        &mut self,
        client: &mut DigestClient,
        check: ResponseCheck,
        verified: &Verified,
        request: &Request<'_>,
        i: usize,
    ) {
        let s = self.server.s;
        let algorithm = verified.algorithm();
        let qop = verified.qop();
        let entity = (qop == Qop::AuthInt)
            .then(|| EntityDigest::compute(self.provider, algorithm, s.response_body).unwrap());
        let next = s.nextnonce.then(|| {
            let mut salt = s.salt;
            salt[0] ^= u8::try_from(i + 1).unwrap();
            self.server.key.issue_with_salt(s.now, &salt, s.realm)
        });
        let info = verified
            .authentication_info(entity.as_ref(), next.as_deref().map(str::as_bytes))
            .unwrap();
        let rspauth = digest(&Inputs {
            method: b"",
            body: s.response_body,
            ..self.inputs(request, algorithm, verified.nc(), qop)
        });
        let params = auth::parse_params(info.as_bytes()).unwrap();
        let nc = format!("{:08x}", verified.nc());
        assert_eq!(param(&params, "rspauth"), Some(rspauth.as_bytes()));
        assert_eq!(param(&params, "qop"), Some(qop.as_str().as_bytes()));
        assert_eq!(param(&params, "cnonce"), Some(s.cnonce.as_bytes()));
        assert_eq!(param(&params, "nc"), Some(nc.as_bytes()));
        assert_eq!(
            param(&params, "nextnonce"),
            next.as_deref().map(str::as_bytes)
        );

        let other_qop = match qop {
            Qop::Auth => Qop::AuthInt,
            Qop::AuthInt => Qop::Auth,
        };
        let next_nc = format!("{:08x}", verified.nc() + 1);
        let tampered = [
            (
                "rspauth",
                Some(bump_hex(rspauth.as_bytes(), s.position)),
                Error::RspauthMismatch,
            ),
            (
                "nc",
                Some(next_nc.into_bytes()),
                Error::AuthenticationInfoMismatch,
            ),
            (
                "cnonce",
                Some(format!("{}x", s.cnonce).into_bytes()),
                Error::AuthenticationInfoMismatch,
            ),
            (
                "qop",
                Some(other_qop.as_str().as_bytes().to_vec()),
                Error::AuthenticationInfoMismatch,
            ),
            ("rspauth", None, Error::MissingParameter("rspauth")),
        ];
        for (name, value, error) in tampered {
            let changed = replace(&params, name, value.as_deref()).unwrap();
            let value = auth::params_to_header_value(&changed).unwrap();
            self.refused(client, &check, value.as_bytes(), entity.as_ref(), error);
        }
        if qop == Qop::AuthInt {
            let body = [s.response_body, b"x"].concat();
            let other = EntityDigest::compute(self.provider, algorithm, &body).unwrap();
            self.refused(
                client,
                &check,
                info.as_bytes(),
                Some(&other),
                Error::RspauthMismatch,
            );
            let error = Error::EntityDigestRequired;
            self.refused(client, &check, info.as_bytes(), None, error);
        }

        let result = client.verify_authentication_info(&check, info.as_bytes(), entity.as_ref());
        assert_eq!(result, Ok(MutualAuth::Verified));
        if let Some(next) = next {
            assert_eq!(client.challenge().nonce(), next.as_bytes());
            assert_eq!(client.nonce_count(), 0);
            self.nonce = next.into_bytes();
        } else {
            assert_eq!(client.challenge().nonce(), self.nonce.as_slice());
            assert_eq!(client.nonce_count(), verified.nc());
        }
        self.last = Some(Last {
            check,
            rspauth,
            qop,
            nc: verified.nc(),
            entity,
        });
    }

    /// `value` fails to verify with `error`, leaving the session as it was.
    fn refused(
        &self,
        client: &mut DigestClient,
        check: &ResponseCheck,
        value: &[u8],
        entity: Option<&EntityDigest>,
        error: Error,
    ) {
        let (nonce, nc) = (client.challenge().nonce().to_vec(), client.nonce_count());
        let result = client.verify_authentication_info(check, value, entity);
        assert_eq!(result, Err(error));
        assert_eq!(client.challenge().nonce(), nonce.as_slice());
        assert_eq!(client.nonce_count(), nc);
    }

    /// A fuzzed `Authentication-Info` value, with `@R`, `@C` and `@N`
    /// standing for the right `rspauth`, `cnonce` and `nc`, verifies only
    /// with that `rspauth` and the request's `qop`, `cnonce` and `nc`.
    fn fuzzed_info(&self, client: &mut DigestClient) {
        let Some(last) = &self.last else {
            return;
        };
        let s = self.server.s;
        let nc = format!("{:08x}", last.nc);
        let mut value = Vec::new();
        let mut rest = s.info;
        while let Some((&b, tail)) = rest.split_first() {
            match (b, tail.first()) {
                (b'@', Some(b'R')) => value.extend_from_slice(last.rspauth.as_bytes()),
                (b'@', Some(b'C')) => value.extend_from_slice(s.cnonce.as_bytes()),
                (b'@', Some(b'N')) => value.extend_from_slice(nc.as_bytes()),
                _ => {
                    value.push(b);
                    rest = tail;
                    continue;
                }
            }
            rest = &tail[1..];
        }
        let entity = last.entity.as_ref();
        let result = client.verify_authentication_info(&last.check, &value, entity);
        match result {
            Ok(MutualAuth::Verified) => {
                let params = auth::parse_params(&value).unwrap();
                let rspauth = param(&params, "rspauth").unwrap();
                assert!(rspauth.eq_ignore_ascii_case(last.rspauth.as_bytes()));
                let qop = param(&params, "qop").and_then(Qop::from_token);
                assert_eq!(qop, Some(last.qop));
                assert_eq!(param(&params, "cnonce"), Some(s.cnonce.as_bytes()));
                assert_eq!(param(&params, "nc").and_then(parse_nc), Some(last.nc));
            }
            Ok(MutualAuth::NotProvided) => {
                let params = auth::parse_params(&value).unwrap();
                assert!(param(&params, "rspauth").is_none());
                assert!(param(&params, "qop").is_none());
            }
            Err(_) => {}
        }
        if let Ok(params) = auth::parse_params(&value) {
            let written = auth::params_to_header_value(&params).unwrap();
            let again = client.verify_authentication_info(&last.check, written.as_bytes(), entity);
            assert_eq!(again, result);
        }
    }

    /// A new challenge (`stale=true`) is taken unless it is for another
    /// realm or downgrades the algorithm, `userhash` or `auth-int`; the
    /// session is unchanged when it is refused, and answers the new
    /// challenge when it is taken.
    fn downgrade(&self, client: &mut DigestClient) {
        let s = self.server.s;
        let [algorithm, qops, flags, salt] = s.downgrade;
        let algorithm = Algorithm::ALL[usize::from(algorithm) % Algorithm::ALL.len()];
        let qops: Vec<Qop> = match qops % 3 {
            0 => vec![Qop::Auth],
            1 => vec![Qop::AuthInt],
            _ => vec![Qop::Auth, Qop::AuthInt],
        };
        let (userhash, utf8, same_realm) = (flags & 1 != 0, flags & 2 != 0, flags & 4 == 0);
        let realm = if same_realm {
            s.realm.to_vec()
        } else {
            [s.realm, b"x"].concat()
        };
        let nonce = self.server.key.issue_with_salt(s.now, &[salt; 16], s.realm);
        let challenge = DigestChallenge::new(realm, nonce.as_bytes(), algorithm, &qops)
            .unwrap()
            .with_userhash(userhash)
            .with_charset_utf8(utf8)
            .with_stale(true);
        let before = client.challenge().clone();
        let nc = client.nonce_count();
        let mut errors = Vec::new();
        if !same_realm {
            errors.push(Error::RealmMismatch);
        }
        if rank(algorithm) < rank(before.algorithm()) {
            errors.push(Error::AlgorithmDowngrade);
        }
        if before.userhash() && !userhash {
            errors.push(Error::UserhashDowngrade);
        }
        if self.used_auth_int && !qops.contains(&Qop::AuthInt) {
            errors.push(Error::QopDowngrade);
        }
        let prepared = prepare(utf8, &self.server.name, &self.password);
        match client.update_challenge(challenge.clone()) {
            Ok(()) => {
                assert!(errors.is_empty());
                assert_eq!(client.challenge(), &challenge);
                assert_eq!(client.nonce_count(), 0);
                let (name, password) = prepared.unwrap();
                self.after_update(client, &challenge, &name, &password);
            }
            Err(e) => {
                assert_eq!(client.challenge(), &before);
                assert_eq!(client.nonce_count(), nc);
                if errors.is_empty() {
                    // Only the preparation for a new charset can fail.
                    assert!(
                        utf8 && !before.charset_utf8() && prepared.is_none(),
                        "{e:?}"
                    );
                    assert!(matches!(e, Error::Precis(_) | Error::ColonInUsername));
                } else {
                    assert!(errors.contains(&e), "{e:?}");
                }
            }
        }
    }

    /// The first request after a new challenge has its digest.
    fn after_update(
        &self,
        client: &mut DigestClient,
        challenge: &DigestChallenge,
        name: &str,
        password: &str,
    ) {
        let s = self.server.s;
        let algorithm = challenge.algorithm();
        let entity = (s.use_entity && challenge.supports_qop(Qop::AuthInt))
            .then(|| EntityDigest::compute(self.provider, algorithm, s.body).unwrap());
        let Some(qop) = expected_qop(&offered(challenge), entity.is_some()) else {
            return;
        };
        let authorization = client
            .authorize_with_cnonce(&s.method, &s.uri, entity.as_ref(), &s.cnonce)
            .unwrap();
        let value = authorization.credentials.to_header_value();
        let parsed = Credentials::parse(value.as_bytes()).unwrap();
        let expected = digest(&Inputs {
            algorithm,
            user: name.as_bytes(),
            realm: s.realm,
            password: password.as_bytes(),
            method: s.method.as_bytes(),
            uri: s.uri.as_bytes(),
            nonce: challenge.nonce(),
            nc: 1,
            cnonce: s.cnonce.as_bytes(),
            qop,
            body: s.body,
        });
        assert_eq!(parsed.param("response"), Some(expected.as_bytes()));
    }
}
