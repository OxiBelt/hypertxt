//! `sec_hoba`: HTTP Origin-Bound Authentication of
//! `whitetext_security::hoba` (RFC 7486).
//!
//! The first byte chooses the mode.
//!
//! - Fields: bytes read as a `WWW-Authenticate` challenge list,
//!   `Authorization` credentials, a client result, the body of a
//!   `getchal` response and a `Hobareg` value. Challenges and results that
//!   parse write values that parse equal, within the length limits; a
//!   result string is written back without the signature's padding;
//!   a `getchal` body is its challenge without whitespace.
//! - Origins: text, also split at the first line feed, as the origin of
//!   the to-be-signed blob. A normalized origin is lowercase
//!   `scheme://host:port` with a port without leading zeros, normalizes to
//!   itself, does not depend on the case of the input, holds no `%`, and
//!   writes an IPv6 literal in the form of RFC 5952 (checked against an
//!   independent formatter); `[:]` and zones are refused.
//! - Round trip: the claimed algorithm, a signature length, `max-age`,
//!   times, a tamper selector, then a `kid`, a nonce, a challenge, a
//!   realm and two origins. A client result signed with a fast keyed-MAC
//!   test key behind the provider's `SigningKey` and `VerifyingKey`
//!   interface (RSA signing is too slow for the hot path) travels through
//!   the header fields and verifies while the challenge is fresh, giving
//!   the challenge back only with a `max-age`; a changed signature,
//!   `kid`, nonce, challenge, realm, algorithm or origin (other than in
//!   case) fails, and so does an expired challenge.
//! - Appendix B: the RSA-SHA256 example of RFC 7486 verifies with the real
//!   RSA key while fresh, and a change to one octet of the result, or
//!   another origin, makes it fail.

use std::net::Ipv6Addr;
use std::sync::OnceLock;

use crate::input::{Input, put_short_field};
use whitetext_core::auth::{Challenge, Credentials};
use whitetext_core::encoding::BASE64URL_NOPAD;
use whitetext_security::crypto::rustcrypto::provider;
use whitetext_security::crypto::{
    CryptoError, HashAlgorithm, HmacKey, PublicKeyFormat, SignatureAlgorithm, SigningKey,
    VerifyingKey, constant_time_eq,
};
use whitetext_security::hoba::{
    Algorithm, ClientResult, Error, HobaChallenge, Hobareg, IssuedChallenge, MAX_FIELD_LEN,
    MAX_RESULT_LEN, MAX_SIGNATURE_LEN, parse_getchal_body, to_be_signed,
};

/// The `sec_hoba` fuzz target.
pub fn sec_hoba(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 4 {
        0 => fields(input.rest()),
        1 => origins(input.rest()),
        2 => round_trip(&mut input),
        _ => appendix_b(&mut input),
    }
}

fn fields(data: &[u8]) {
    for challenge in Challenge::parse_list(data).unwrap_or_default() {
        match HobaChallenge::parse(&challenge) {
            Ok(parsed) => {
                assert!(challenge.scheme().eq_ignore_ascii_case("HOBA"));
                check_challenge(parsed.challenge());
                assert!(parsed.realm().is_none_or(|r| r.len() <= MAX_FIELD_LEN));
                let written = parsed.to_challenge().unwrap();
                assert_eq!(wire_challenge(&written), parsed);
                let issued = parsed.issue(7);
                assert_eq!(issued.to_challenge().unwrap(), written);
            }
            Err(e) if !challenge.scheme().eq_ignore_ascii_case("HOBA") => {
                assert_eq!(e, Error::NotHoba);
            }
            Err(_) => {}
        }
    }
    if let Ok(credentials) = Credentials::parse(data)
        && let Ok(result) = ClientResult::from_credentials(&credentials)
    {
        assert!(credentials.scheme().eq_ignore_ascii_case("HOBA"));
        assert_eq!(wire_result(&result), result);
    }
    match ClientResult::parse(data) {
        Ok(result) => {
            check_result(&result);
            let encoded = result.encode();
            // The signature is written without its padding.
            let unpadded = data.strip_suffix(b"==").or(data.strip_suffix(b"="));
            assert_eq!(encoded.as_bytes(), unpadded.unwrap_or(data));
            assert_eq!(ClientResult::parse(encoded.as_bytes()), Ok(result));
        }
        Err(e) => {
            if data.len() > MAX_RESULT_LEN {
                assert_eq!(e, Error::TooLong);
            }
        }
    }
    let squeezed: Vec<u8> = data
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    match parse_getchal_body(data) {
        Ok(challenge) => {
            assert_eq!(challenge.as_bytes(), squeezed);
            assert_eq!(
                parse_getchal_body(challenge.as_bytes()),
                Ok(challenge.clone())
            );
            check_challenge(&challenge);
        }
        Err(Error::TooLong) => assert!(squeezed.len() > MAX_FIELD_LEN),
        Err(e) => assert_eq!(e, Error::Malformed),
    }
    // `regok` in any case, with optional whitespace around it; anything
    // else is `reginwork` (RFC 7486 §6.1.1).
    let reg = Hobareg::parse(data);
    let ows = |b: &u8| *b == b' ' || *b == b'\t';
    let start = data.iter().position(|b| !ows(b)).unwrap_or(data.len());
    let end = data.iter().rposition(|b| !ows(b)).map_or(start, |i| i + 1);
    let regok = data[start..end.max(start)].eq_ignore_ascii_case(b"regok");
    assert_eq!(reg == Hobareg::RegOk, regok);
    assert_eq!(Hobareg::parse(reg.as_str().as_bytes()), reg);
}

/// A challenge: base64url characters or base64's `+` and `/`, within the
/// field limit.
fn check_challenge(challenge: &str) {
    assert!(!challenge.is_empty() && challenge.len() <= MAX_FIELD_LEN);
    assert!(
        challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_=+/".contains(&b))
    );
}

fn is_base64url(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_=".contains(&b))
}

fn check_result(result: &ClientResult) {
    for field in [result.kid(), result.nonce()] {
        assert!(is_base64url(field) && field.len() <= MAX_FIELD_LEN);
    }
    check_challenge(result.challenge());
    assert!(result.signature().len() <= MAX_SIGNATURE_LEN);
}

fn wire_challenge(challenge: &Challenge) -> HobaChallenge {
    let value = challenge.to_header_value();
    let list = Challenge::parse_list(value.as_bytes()).unwrap();
    assert_eq!(list.len(), 1);
    HobaChallenge::parse(&list[0]).unwrap()
}

fn wire_result(result: &ClientResult) -> ClientResult {
    let value = result.to_credentials().unwrap().to_header_value();
    let credentials = Credentials::parse(value.as_bytes()).unwrap();
    ClientResult::from_credentials(&credentials).unwrap()
}

/// The to-be-signed blob with fixed fields and `origin`.
fn blob(origin: &str) -> Result<Vec<u8>, Error> {
    to_be_signed(
        "bm9uY2U",
        Algorithm::RsaSha256,
        origin,
        None,
        "kid",
        "challenge",
    )
}

/// The origin field of a blob made by [`blob`].
fn blob_origin(blob: &[u8]) -> String {
    let rest = blob.strip_prefix(b"7:bm9uY2U1:0").unwrap();
    let colon = rest.iter().position(|&b| b == b':').unwrap();
    let len: usize = std::str::from_utf8(&rest[..colon])
        .unwrap()
        .parse()
        .unwrap();
    let origin = &rest[colon + 1..colon + 1 + len];
    assert_eq!(&rest[colon + 1 + len..], b"0:3:kid9:challenge");
    String::from_utf8(origin.to_vec()).unwrap()
}

fn origins(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let (a, b) = text.split_once('\n').unwrap_or((&text, ""));
    for origin in [&*text, a, b] {
        check_origin(origin);
    }
    // Hosts that differ normalize differently: the same scheme and port
    // with another host.
    if let (Ok(x), Ok(y)) = (blob(a), blob(b)) {
        let (x, y) = (blob_origin(&x), blob_origin(&y));
        assert_eq!(x == y, a.eq_ignore_ascii_case(b) || same_ipv6(a, b));
    }
}

/// Whether `a` and `b` are the same IPv6 literal origin up to the form of
/// the address and case.
fn same_ipv6(a: &str, b: &str) -> bool {
    let parts = |o: &str| {
        let (scheme, rest) = o.split_once("://")?;
        let (address, port) = rest.strip_prefix('[')?.split_once("]:")?;
        let address: Ipv6Addr = address.parse().ok()?;
        Some((scheme.to_ascii_lowercase(), address, String::from(port)))
    };
    parts(a).is_some() && parts(a) == parts(b)
}

fn check_origin(origin: &str) {
    let result = blob(origin);
    assert_eq!(
        blob(&origin.to_ascii_uppercase()).map(|b| blob_origin(&b)),
        result.as_ref().map(|b| blob_origin(b)).map_err(|e| *e),
    );
    let normalized = match result {
        Ok(b) => blob_origin(&b),
        Err(e) => {
            assert_eq!(e == Error::TooLong, origin.len() > MAX_FIELD_LEN);
            if e != Error::TooLong {
                assert_eq!(e, Error::InvalidOrigin);
            }
            return;
        }
    };
    assert!(!origin.contains('%') && !normalized.contains('%'));
    assert!(!normalized.bytes().any(|b| b.is_ascii_uppercase()));
    assert_eq!(
        blob(&normalized).map(|b| blob_origin(&b)),
        Ok(normalized.clone())
    );
    let (scheme, rest) = normalized.split_once("://").unwrap();
    assert_eq!(
        scheme,
        origin.split_once("://").unwrap().0.to_ascii_lowercase()
    );
    let (host, port) = rest.rsplit_once(':').unwrap();
    assert!(port.bytes().all(|b| b.is_ascii_digit()));
    assert!(port.len() == 1 || !port.starts_with('0'));
    assert!(port.parse::<u16>().is_ok());
    match host.strip_prefix('[') {
        Some(literal) => {
            let address: Ipv6Addr = literal.strip_suffix(']').unwrap().parse().unwrap();
            assert_eq!(host, format!("[{}]", rfc5952(address)));
            let given = origin.split_once("://").unwrap().1;
            let given = given.strip_prefix('[').unwrap().split_once(']').unwrap().0;
            assert_eq!(given.parse::<Ipv6Addr>(), Ok(address));
        }
        None => {
            let given = origin
                .split_once("://")
                .unwrap()
                .1
                .rsplit_once(':')
                .unwrap()
                .0;
            assert_eq!(host, given.to_ascii_lowercase());
            assert!(!host.is_empty() && !host.contains(['/', '?', '#', '@', '[', ']', ':']));
        }
    }
}

/// The text of RFC 5952 §4 (and the mixed notation of §5 for an
/// IPv4-mapped address).
fn rfc5952(address: Ipv6Addr) -> String {
    if let Some(v4) = address.to_ipv4_mapped() {
        return format!("::ffff:{v4}");
    }
    let s = address.segments();
    let (mut best, mut best_len, mut i) = (0, 0, 0);
    while i < 8 {
        if s[i] == 0 {
            let start = i;
            while i < 8 && s[i] == 0 {
                i += 1;
            }
            if i - start > best_len {
                (best, best_len) = (start, i - start);
            }
        } else {
            i += 1;
        }
    }
    let join = |s: &[u16]| {
        s.iter()
            .map(|g| format!("{g:x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    if best_len < 2 {
        join(&s)
    } else {
        format!("{}::{}", join(&s[..best]), join(&s[best + best_len..]))
    }
}

/// A test key standing in for an RSA key: its "signature" is an
/// HMAC-SHA256 of the message under a fixed key, repeated to `len`
/// octets, and it claims the algorithm `algorithm`.
#[derive(Debug)]
struct MacKey {
    algorithm: SignatureAlgorithm,
    len: usize,
}

impl MacKey {
    fn mac(&self, message: &[u8]) -> Vec<u8> {
        let hash = provider().hash(HashAlgorithm::Sha256).unwrap();
        let tag = HmacKey::new(hash, b"sec_hoba test key").sign(&[message]);
        tag.as_bytes()
            .iter()
            .copied()
            .cycle()
            .take(self.len)
            .collect()
    }
}

impl SigningKey for MacKey {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Ok(self.mac(message))
    }

    fn verifying_key(&self) -> Box<dyn VerifyingKey> {
        Box::new(Self { ..*self })
    }
}

impl VerifyingKey for MacKey {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        if constant_time_eq(&self.mac(message), signature) {
            Ok(())
        } else {
            Err(CryptoError::BadSignature)
        }
    }
}

/// A copy of `challenge`, as a server with a store rebuilds it.
fn copy(challenge: &HobaChallenge) -> HobaChallenge {
    let out = HobaChallenge::with_challenge(challenge.challenge(), challenge.max_age()).unwrap();
    match challenge.realm() {
        Some(realm) => out.with_realm(realm).unwrap(),
        None => out,
    }
}

/// The fields of a round trip.
struct Fields {
    kid: String,
    nonce: String,
    challenge: String,
    realm: Option<Vec<u8>>,
    origin: String,
    other_origin: String,
}

fn text(input: &mut Input<'_>) -> String {
    String::from_utf8_lossy(input.short_field()).into_owned()
}

fn round_trip(input: &mut Input<'_>) {
    let algorithm = *input.pick(&[Algorithm::RsaSha256, Algorithm::RsaSha1]);
    let len = 16 + usize::from(input.u16() % 1040);
    let max_age = u32::from(input.byte() % 64);
    let issued_at = u64::from(input.u32());
    let elapsed = u64::from(input.byte());
    let lifetime = u64::from(input.byte() % 64);
    let tamper = input.u16();
    let f = Fields {
        kid: text(input),
        nonce: text(input),
        challenge: text(input),
        realm: input.bool().then(|| input.short_field().to_vec()),
        origin: text(input),
        other_origin: text(input),
    };
    let challenge = match HobaChallenge::with_challenge(&f.challenge, max_age) {
        Ok(challenge) => challenge,
        Err(e) => {
            assert_eq!(e, Error::Malformed);
            assert!(
                f.challenge.is_empty()
                    || !f
                        .challenge
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_=+/".contains(&b))
            );
            return;
        }
    };
    let challenge = match &f.realm {
        Some(realm) => match challenge.with_realm(realm) {
            Ok(challenge) => challenge,
            Err(e) => {
                assert_eq!(e, Error::Malformed);
                return;
            }
        },
        None => challenge,
    };
    assert_eq!(challenge.realm(), f.realm.as_deref());
    assert_eq!(
        wire_challenge(&challenge.to_challenge().unwrap()),
        challenge
    );

    let key = MacKey {
        algorithm: algorithm.signature_algorithm(),
        len,
    };
    let tbs = to_be_signed(
        &f.nonce,
        algorithm,
        &f.origin,
        challenge.realm(),
        &f.kid,
        &f.challenge,
    );
    let result = ClientResult::sign_with_nonce(&key, &f.kid, &f.origin, &challenge, &f.nonce);
    let result = match (result, tbs) {
        (Ok(result), Ok(tbs)) => {
            assert!(len <= MAX_SIGNATURE_LEN);
            assert_eq!(result.signature(), key.mac(&tbs));
            result
        }
        (Err(e), Ok(_)) => {
            assert!(len > MAX_SIGNATURE_LEN);
            assert_eq!(e, Error::TooLong);
            return;
        }
        (result, tbs) => {
            assert_eq!(result.err(), tbs.err());
            return;
        }
    };
    assert_eq!(
        (result.kid(), result.challenge(), result.nonce()),
        (f.kid.as_str(), f.challenge.as_str(), f.nonce.as_str())
    );
    assert_eq!(wire_result(&result), result);
    assert_eq!(
        ClientResult::parse(result.encode().as_bytes()),
        Ok(result.clone())
    );
    let unsupported = MacKey {
        algorithm: SignatureAlgorithm::Ed25519,
        len,
    };
    let refused =
        ClientResult::sign_with_nonce(&unsupported, &f.kid, &f.origin, &challenge, &f.nonce);
    assert_eq!(refused.err(), Some(Error::UnsupportedAlgorithm));

    // Verification at `issued_at + elapsed`: within the lifetime only.
    let issued = challenge.issue(issued_at);
    let restore = || IssuedChallenge::restore(copy(issued.challenge()), issued_at);
    let now = issued_at + elapsed;
    let lifetime_of = if max_age == 0 {
        lifetime
    } else {
        u64::from(max_age)
    };
    match restore().verify(&result, &key, &f.origin, now, lifetime) {
        Ok(back) => {
            assert!(elapsed <= lifetime_of);
            // RFC 7486 §3: a challenge with `max-age` accepts the result
            // (and replays of it) until it expires; one without accepts
            // one signature and is spent.
            assert_eq!(back.is_some(), max_age > 0);
            if let Some(back) = back {
                assert_eq!(back, restore());
                let again = back.verify(&result, &key, &f.origin, now, lifetime);
                assert_eq!(again.map(|b| b.is_some()), Ok(true));
            }
        }
        Err(e) => {
            assert!(elapsed > lifetime_of);
            assert_eq!(e, Error::Expired);
        }
    }
    // A time before the issue counts as no time elapsed.
    let before = restore().verify(
        &result,
        &key,
        &f.origin,
        issued_at.saturating_sub(elapsed),
        lifetime,
    );
    assert!(before.is_ok());
    tamper_result(&f, &result, &key, &restore, tamper, lifetime);
}

/// Changed results, keys and origins fail at a time the challenge is
/// fresh.
fn tamper_result(
    f: &Fields,
    result: &ClientResult,
    key: &MacKey,
    restore: &dyn Fn() -> IssuedChallenge,
    tamper: u16,
    lifetime: u64,
) {
    let issued_at = restore().issued_at();
    let verify = |result: &ClientResult, key: &dyn VerifyingKey, origin: &str| {
        restore()
            .verify(result, key, origin, issued_at, lifetime)
            .map(|_| ())
    };
    let parse = |kid: &str, challenge: &str, nonce: &str, signature: &[u8]| {
        let encoded = format!(
            "{kid}.{challenge}.{nonce}.{}",
            BASE64URL_NOPAD.encode(signature)
        );
        ClientResult::parse(encoded.as_bytes()).unwrap()
    };
    let (kid, challenge, nonce) = (&f.kid, &f.challenge, &f.nonce);
    let signature = result.signature();
    let mut changed = signature.to_vec();
    let i = usize::from(tamper) % changed.len();
    changed[i] ^= 1 << (tamper >> 13);
    let bad = Err(Error::InvalidSignature);
    assert_eq!(
        verify(&parse(kid, challenge, nonce, &changed), key, &f.origin),
        bad
    );
    assert_eq!(
        verify(
            &parse(kid, challenge, nonce, &signature[1..]),
            key,
            &f.origin
        ),
        bad
    );
    let other = |s: &str| {
        let last = s.as_bytes()[s.len() - 1];
        let c = if last == b'A' { 'B' } else { 'A' };
        format!("{}{c}", &s[..s.len() - 1])
    };
    assert_eq!(
        verify(
            &parse(&other(kid), challenge, nonce, signature),
            key,
            &f.origin
        ),
        bad
    );
    assert_eq!(
        verify(
            &parse(kid, challenge, &other(nonce), signature),
            key,
            &f.origin
        ),
        bad
    );
    let mismatch = Err(Error::ChallengeMismatch);
    let changed = parse(kid, &other(challenge), nonce, signature);
    assert_eq!(verify(&changed, key, &f.origin), mismatch);
    // The issued challenge changed instead.
    let server = HobaChallenge::with_challenge(&other(challenge), 0).unwrap();
    let spent = server
        .issue(issued_at)
        .verify(result, key, &f.origin, issued_at, lifetime);
    assert_eq!(spent.err(), Some(Error::ChallengeMismatch));
    // Another realm.
    let realm = restore().challenge().realm().map(<[u8]>::to_vec);
    let other_realm = match &realm {
        Some(r) if r.as_slice() == b"x" => None,
        _ => Some(&b"x"[..]),
    };
    let mut server = HobaChallenge::with_challenge(challenge, 0).unwrap();
    if let Some(r) = other_realm {
        server = server.with_realm(r).unwrap();
    }
    let spent = server
        .issue(issued_at)
        .verify(result, key, &f.origin, issued_at, lifetime);
    assert_eq!(spent.err(), Some(Error::InvalidSignature));
    // A key of the other algorithm, or of an algorithm HOBA does not have.
    for (algorithm, expected) in [
        (
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            Error::InvalidSignature,
        ),
        (SignatureAlgorithm::RsaPkcs1v15Sha1, Error::InvalidSignature),
        (
            SignatureAlgorithm::EcdsaP256Sha256,
            Error::UnsupportedAlgorithm,
        ),
    ] {
        if algorithm != key.algorithm {
            let other_key = MacKey { algorithm, ..*key };
            assert_eq!(verify(result, &other_key, &f.origin), Err(expected));
        }
    }
    // An expired challenge.
    let issued = restore();
    let max_age = u64::from(issued.challenge().max_age());
    let expiry = if max_age == 0 { lifetime } else { max_age };
    let late = issued.verify(result, key, &f.origin, issued_at + expiry + 1, lifetime);
    assert_eq!(late.err(), Some(Error::Expired));
    // Another origin verifies only if it normalizes to the same one.
    let same = blob(&f.other_origin).ok().map(|b| blob_origin(&b))
        == blob(&f.origin).ok().map(|b| blob_origin(&b));
    match verify(result, key, &f.other_origin) {
        Ok(()) => assert!(same),
        Err(e) => {
            assert!(!same);
            match blob(&f.other_origin) {
                Ok(_) => assert_eq!(e, Error::InvalidSignature),
                Err(origin_error) => assert_eq!(e, origin_error),
            }
        }
    }
    let upper = f.origin.to_ascii_uppercase();
    assert_eq!(verify(result, key, &upper), Ok(()));
}

/// The public key of RFC 7486 Appendix B, an SPKI written in base64url.
const APPENDIX_B_KEY: &str = concat!(
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAviE8fMrGIPZN9up94M28",
    "6o38B99fsz5cUqYHXXJlnHIi6gGKjqLgn3P7n4snUSQswLExrkhSr0TPhRDuPH_t",
    "fXLKLBbh17ofB7t7shnPKxmyZ69hCLbe7pB1HvaBzTxPC2KOqskDiDBOQ6-JLHQ8",
    "egXB14W-641RQt0CsC5nXzo92kPCdV4NZ45MW0ws3twCIUDCH0nibIG9SorrBbCl",
    "DPHQZS5Dk5pgS7P5hrAr634Zn4bzXhUnm7cON2x4rv83oqB3lRqjF4T9exEMyZBS",
    "L26m5KbK860uSOKywI0xp4ymnHMc6Led5qfEMnJC9PEI90tIMcgdHrmdHC_vpldG",
    "DQIDAQAB",
);

/// The `Authorization` value of RFC 7486 Appendix B, unfolded.
const APPENDIX_B_AUTHORIZATION: &str = concat!(
    r#"HOBA result="vesscamS2Kze4FFOg3e2UyCJPhuQ6_3_gzN-k_L6t3w."#,
    "pUE77w0LylHypHKhBqAiQHuGC751GiOVv4/7pSlo9jc=.Pm3yUW-sW5Q.",
    "VD-0LGVBVEVjfq4xEd35FjnOrIqzJ2OQMx5w8E52dgVvxFD6R0ryEsHcD31ykh0i",
    "4YIzIHXirx7bE4x9yP-9fMBCEwnHJsYwYQhfRpmScwAz-Ih1Hn4yORTb-U66miUz",
    "q04ZgTHm4jAj45afU20wYpGXY2r3W-FRKc6J6Glv_zI_ROghERalxgXG-QVGZrKP",
    "tG0V593Yf9IPnFSpLyW6fnxscCMWUA9T-4NjMdypI-Ze4HsC9J06tRTOunQdofr9",
    "6ZJ2i9LE6uKSUDLCD2oeEeSEvUR--4OGtrgjzYysHZkdVSxAi7OoQBK34EUWg9kI",
    r#"S13qQA43m4IMExkbApqrSg""#,
);

const APPENDIX_B_CHALLENGE: &str = "pUE77w0LylHypHKhBqAiQHuGC751GiOVv4/7pSlo9jc=";
const APPENDIX_B_ORIGIN: &str = "https://example.com:443";

fn appendix_b_key() -> &'static dyn VerifyingKey {
    static KEY: OnceLock<Box<dyn VerifyingKey>> = OnceLock::new();
    &**KEY.get_or_init(|| {
        let spki = BASE64URL_NOPAD.decode(APPENDIX_B_KEY.as_bytes()).unwrap();
        provider()
            .signature(SignatureAlgorithm::RsaPkcs1v15Sha256)
            .unwrap()
            .verifying_key(PublicKeyFormat::SpkiDer, &spki)
            .unwrap()
    })
}

fn appendix_b(input: &mut Input<'_>) {
    let elapsed = u64::from(input.byte() % 16);
    let tamper = input.u16();
    let origin = String::from_utf8_lossy(input.rest()).into_owned();
    let credentials = Credentials::parse(APPENDIX_B_AUTHORIZATION.as_bytes()).unwrap();
    let result = ClientResult::from_credentials(&credentials).unwrap();
    let key = appendix_b_key();
    let verify = |result: &ClientResult, origin: &str| {
        HobaChallenge::with_challenge(APPENDIX_B_CHALLENGE, 10)
            .unwrap()
            .issue(1000)
            .verify(result, key, origin, 1000 + elapsed, 60)
            .map(|back| back.is_some())
    };
    let fresh = elapsed <= 10;
    let expected = if fresh { Ok(true) } else { Err(Error::Expired) };
    assert_eq!(verify(&result, APPENDIX_B_ORIGIN), expected);
    // One octet of the result changed.
    let mut encoded = result.encode().into_bytes();
    let i = usize::from(tamper) % encoded.len();
    encoded[i] ^= (tamper >> 8) as u8 | 1;
    if let Ok(changed) = ClientResult::parse(&encoded) {
        assert_ne!(changed, result);
        assert!(verify(&changed, APPENDIX_B_ORIGIN).is_err());
    }
    // Another origin.
    if fresh {
        let same =
            blob(&origin).ok().map(|b| blob_origin(&b)) == Some(String::from(APPENDIX_B_ORIGIN));
        assert_eq!(verify(&result, &origin).is_ok(), same);
    }
}

/// Seeds: the fields of RFC 7486 §3 and Appendix B, origins with IPv6
/// literals, zones, percent-encoding and case, round trips with each
/// algorithm, realms and `max-age`, and Appendix B with changes.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for text in [
        APPENDIX_B_AUTHORIZATION,
        r#"HOBA challenge="pUE77w0LylHypHKhBqAiQHuGC751GiOVv4/7pSlo9jc=", max-age=10, realm="x""#,
        "HOBA challenge=abc, max-age=0, Basic realm=\"y\"",
        "kid.challenge.nonce.c2lnbmF0dXJl",
        "kid.challenge.nonce.c2lnbmF0dXJlIQ==",
        "  pUE77w0LylHypHKhBqAiQHuGC751GiOVv4/7pSlo9jc=\r\n",
        "\tRegOK ",
        "reginwork",
    ] {
        let mut seed = vec![0];
        seed.extend_from_slice(text.as_bytes());
        seeds.push(seed);
    }
    for text in [
        "https://example.com:443\nHTTPS://EXAMPLE.COM:443",
        "http://[2001:DB8:0:0::1]:80\nhttp://[2001:db8::1]:80",
        "http://[::ffff:192.0.2.1]:8080\nhttp://[::FFFF:C000:0201]:8080",
        "http://[fe80::1%25eth0]:80\nhttp://[:]:80",
        "http://ex%41mple.com:80\nhttp://example.com.:80",
        "http://example.com:080\nhttp://example.com:65536",
        "a+b-c.d://[1:0:0:2:0:0:0:3]:0\na+b-c.d://[1::2:0:0:0:3]:0",
    ] {
        let mut seed = vec![1];
        seed.extend_from_slice(text.as_bytes());
        seeds.push(seed);
    }
    for (algorithm, len, max_age, elapsed, realm, origins) in [
        (
            0u8,
            0u16,
            10u8,
            5u8,
            None,
            ["https://example.com:443", "https://example.com:443"],
        ),
        (
            1,
            240,
            0,
            3,
            Some(&b"realm"[..]),
            ["http://[2001:DB8::1]:80", "http://[2001:db8:0::1]:80"],
        ),
        (
            0,
            1020,
            1,
            9,
            Some(b""),
            ["https://a.example:8443", "https://a.example.:8443"],
        ),
        (
            0,
            16,
            0,
            200,
            None,
            ["https://example.com:443", "https://example.org:443"],
        ),
    ] {
        let mut seed = vec![2, algorithm];
        seed.extend_from_slice(&len.to_be_bytes());
        seed.push(max_age);
        seed.extend_from_slice(&1_000_000u32.to_be_bytes());
        seed.extend_from_slice(&[elapsed, 4]);
        seed.extend_from_slice(&0x2345u16.to_be_bytes());
        for field in [
            "vesscamS2Kze4FFOg3e2UyCJPhuQ6_3_gzN-k_L6t3w",
            "Pm3yUW-sW5Q",
            APPENDIX_B_CHALLENGE,
        ] {
            put_short_field(&mut seed, field.as_bytes());
        }
        seed.push(u8::from(realm.is_some()));
        if let Some(realm) = realm {
            put_short_field(&mut seed, realm);
        }
        for origin in origins {
            put_short_field(&mut seed, origin.as_bytes());
        }
        seeds.push(seed);
    }
    for (elapsed, tamper, origin) in [
        (0u8, 0u16, "https://example.com:443"),
        (10, 0x0101, "HTTPS://Example.COM:443"),
        (11, 0x4020, "https://example.com:8443"),
        (3, 0x0250, "http://example.com:443"),
    ] {
        let mut seed = vec![3, elapsed];
        seed.extend_from_slice(&tamper.to_be_bytes());
        seed.extend_from_slice(origin.as_bytes());
        seeds.push(seed);
    }
    seeds
}
