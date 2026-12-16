//! Digest access authentication (RFC 7616) of `sec_digest_auth`: field
//! values from arbitrary bytes, and the digests of §3.4 computed
//! independently of the library.

use whitetext_core::auth::{AuthData, Challenge, Credentials};
use whitetext_core::encoding::BASE64;
use whitetext_core::ext_value::ExtValue;
use whitetext_core::field;
use whitetext_security::crypto::{HashAlgorithm, rustcrypto};
use whitetext_security::digest_auth::{
    Algorithm, DigestChallenge, DigestCredentials, DigestServer, EntityDigest, Error,
    MAX_DOMAIN_URIS, MAX_PARAM_LEN, MAX_PARAMS, NonceCheck, NonceKey, Qop, RequestInfo,
    StoredSecret, Username,
};

use super::put_u64;
use crate::input::Input;

/// The secret of the `NonceKey`s of both modes.
pub(super) const NONCE_SECRET: [u8; 32] = *b"sec_digest_auth nonce key secret";

/// The user and password that the parse mode's server knows (RFC 7616
/// §3.9.1).
const USER: &str = "Mufasa";
const PASSWORD: &str = "Circle of Life";

/// The client's preference (RFC 7616 §3.7, as `choose` documents it).
pub(super) fn rank(algorithm: Algorithm) -> u8 {
    match algorithm.hash_algorithm() {
        HashAlgorithm::Sha512_256 => 3,
        HashAlgorithm::Sha256 => 2,
        _ => 1,
    }
}

/// `H(parts)` in lowercase hexadecimal (§3.3).
pub(super) fn h(algorithm: Algorithm, parts: &[&[u8]]) -> String {
    let hash = rustcrypto::provider()
        .hash(algorithm.hash_algorithm())
        .unwrap();
    let mut ctx = hash.start();
    for part in parts {
        ctx.update(part);
    }
    ctx.finish()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The inputs of a `response` or `rspauth` digest.
pub(super) struct Inputs<'a> {
    pub(super) algorithm: Algorithm,
    pub(super) user: &'a [u8],
    pub(super) realm: &'a [u8],
    pub(super) password: &'a [u8],
    /// The method, or empty for `rspauth` (§3.5).
    pub(super) method: &'a [u8],
    pub(super) uri: &'a [u8],
    pub(super) nonce: &'a [u8],
    pub(super) nc: u32,
    pub(super) cnonce: &'a [u8],
    pub(super) qop: Qop,
    /// The body, for `auth-int`.
    pub(super) body: &'a [u8],
}

/// `KD(H(A1), nonce ":" nc ":" cnonce ":" qop ":" H(A2))` (§3.4.1, §3.4.2,
/// §3.4.3, §3.5), with `nc` as 8 lowercase hexadecimal digits (`8LHEX`).
pub(super) fn digest(i: &Inputs<'_>) -> String {
    let a = i.algorithm;
    let mut ha1 = h(a, &[i.user, b":", i.realm, b":", i.password]);
    if a.is_session() {
        ha1 = h(a, &[ha1.as_bytes(), b":", i.nonce, b":", i.cnonce]);
    }
    let ha2 = match i.qop {
        Qop::Auth => h(a, &[i.method, b":", i.uri]),
        Qop::AuthInt => {
            let body = h(a, &[i.body]);
            h(a, &[i.method, b":", i.uri, b":", body.as_bytes()])
        }
    };
    let nc = format!("{:08x}", i.nc);
    let qop = i.qop.as_str().as_bytes();
    h(
        a,
        &[
            ha1.as_bytes(),
            b":",
            i.nonce,
            b":",
            nc.as_bytes(),
            b":",
            i.cnonce,
            b":",
            qop,
            b":",
            ha2.as_bytes(),
        ],
    )
}

/// What `NonceKey::check` says of a nonce issued at `issued`, at `now`.
pub(super) fn expected_check(issued: u64, now: u64, max_age: u64, skew: u64) -> NonceCheck {
    match now.checked_sub(issued) {
        Some(age) if age > max_age => NonceCheck::Stale,
        Some(_) => NonceCheck::Valid,
        None if issued - now <= skew => NonceCheck::Valid,
        None => NonceCheck::Invalid,
    }
}

/// Field values: flags (whether to allow MD5, whether to grow a parameter
/// past `MAX_PARAM_LEN`), a time, a maximum age and a clock skew for
/// nonces, then bytes read as a `WWW-Authenticate` value, an
/// `Authorization` value and a nonce.
pub(super) fn parse(input: &mut Input<'_>) {
    let flags = input.byte();
    let allow_md5 = flags & 1 != 0;
    let now = u64::from(input.u32()) << 32 | u64::from(input.u32());
    let max_age = u64::from(input.u32());
    let skew = u64::from(input.byte());
    let data = input.rest();
    let padded;
    let fields = if flags & 2 != 0 {
        padded = pad(data);
        padded.as_slice()
    } else {
        data
    };
    challenges(fields, allow_md5);
    credentials(fields);
    nonce(data, now, max_age, skew);
}

/// `data` with a parameter value longer than `MAX_PARAM_LEN`: the first
/// quoted value grown by that many octets, or a new parameter appended.
fn pad(data: &[u8]) -> Vec<u8> {
    let filler = [b'a'; MAX_PARAM_LEN + 1];
    match data.windows(2).position(|w| w == b"=\"") {
        Some(i) => [&data[..i + 2], &filler, &data[i + 2..]].concat(),
        None => [data, b", x-pad=\"", &filler, b"\""].concat(),
    }
}

/// Whether `data` holds more than `MAX_PARAMS` parameters or a value
/// longer than `MAX_PARAM_LEN`, which the module refuses with `TooLarge`.
fn too_large(data: &AuthData) -> bool {
    matches!(data, AuthData::Params(params)
        if params.len() > MAX_PARAMS || params.iter().any(|p| p.value().len() > MAX_PARAM_LEN))
}

/// Whether `value` is the flag `true`, in any case.
fn is_true(value: Option<&[u8]>) -> bool {
    value.is_some_and(|v| v.eq_ignore_ascii_case(b"true"))
}

fn challenges(data: &[u8], allow_md5: bool) {
    let Ok(list) = Challenge::parse_list(data) else {
        return;
    };
    let mut parsed = Vec::new();
    for challenge in &list {
        let result = DigestChallenge::parse(challenge);
        assert_eq!(result.is_ok(), challenge_is_valid(challenge));
        if challenge.scheme_is("Digest") && too_large(challenge.data()) {
            assert_eq!(result.as_ref().err(), Some(&Error::TooLarge));
        }
        match result {
            Ok(digest) => {
                parsed_challenge(challenge, &digest);
                parsed.push(digest);
            }
            Err(Error::NotDigest) => {
                let params = matches!(challenge.data(), AuthData::Params(_));
                assert!(!challenge.scheme_is("Digest") || !params);
            }
            Err(_) => {}
        }
    }
    // The first challenge of the strongest algorithm, MD5 only if allowed.
    let mut best: Option<&DigestChallenge> = None;
    for challenge in &parsed {
        let algorithm = challenge.algorithm();
        if !allow_md5 && rank(algorithm) == 1 {
            continue;
        }
        if best.is_none_or(|b| rank(algorithm) > rank(b.algorithm())) {
            best = Some(challenge);
        }
    }
    let chosen = DigestChallenge::choose(&list, rustcrypto::provider(), allow_md5);
    assert_eq!(chosen.as_ref(), best);
}

/// Whether RFC 7616 §3.3 and the limits of the module allow `challenge`.
fn challenge_is_valid(challenge: &Challenge) -> bool {
    let AuthData::Params(params) = challenge.data() else {
        return false;
    };
    let param = |name| challenge.param(name);
    let domain_ok = param("domain").is_none_or(|d| {
        let uris: Vec<&[u8]> = d.split(|&b| b == b' ').filter(|u| !u.is_empty()).collect();
        uris.len() <= MAX_DOMAIN_URIS && uris.iter().all(|u| std::str::from_utf8(u).is_ok())
    });
    challenge.scheme_is("Digest")
        && params.len() <= MAX_PARAMS
        && params.iter().all(|p| p.value().len() <= MAX_PARAM_LEN)
        && param("realm").is_some()
        && param("nonce").is_some_and(|n| !n.is_empty())
        && param("algorithm").is_none_or(|a| Algorithm::from_name(a).is_some())
        && param("qop").is_some_and(|q| field::list(q).any(|o| Qop::from_token(o).is_some()))
        && domain_ok
}

/// A challenge that parsed holds the values of its parameters and writes
/// a challenge that parses equal.
fn parsed_challenge(challenge: &Challenge, digest: &DigestChallenge) {
    let param = |name| challenge.param(name);
    assert_eq!(Some(digest.realm()), param("realm"));
    assert_eq!(Some(digest.nonce()), param("nonce"));
    assert_eq!(digest.opaque(), param("opaque"));
    let algorithm = param("algorithm").map_or(Some(Algorithm::Md5), Algorithm::from_name);
    assert_eq!(Some(digest.algorithm()), algorithm);
    assert_eq!(digest.stale(), is_true(param("stale")));
    assert_eq!(digest.userhash(), is_true(param("userhash")));
    let utf8 = param("charset").is_some_and(|v| v.eq_ignore_ascii_case(b"UTF-8"));
    assert_eq!(digest.charset_utf8(), utf8);
    for qop in [Qop::Auth, Qop::AuthInt] {
        let offered = field::list(param("qop").unwrap()).any(|o| Qop::from_token(o) == Some(qop));
        assert_eq!(digest.supports_qop(qop), offered);
    }
    let domain: Vec<&[u8]> = param("domain")
        .unwrap_or_default()
        .split(|&b| b == b' ')
        .filter(|u| !u.is_empty())
        .collect();
    let parsed: Vec<&[u8]> = digest.domain().iter().map(String::as_bytes).collect();
    assert_eq!(parsed, domain);

    let built = digest.to_challenge();
    let value = built.to_header_value();
    let list = Challenge::parse_list(value.as_bytes()).unwrap();
    assert_eq!(list.as_slice(), std::slice::from_ref(&built));
    assert_eq!(DigestChallenge::parse(&list[0]).as_ref(), Ok(digest));
}

/// Credentials that parse hold the values of their parameters, and a
/// server that knows `Mufasa` accepts them exactly when their `response`
/// is the digest of §3.4.1 for his password.
fn credentials(data: &[u8]) {
    let Ok(credentials) = Credentials::parse(data) else {
        return;
    };
    let result = DigestCredentials::parse(&credentials);
    if credentials.scheme_is("Digest") && too_large(credentials.data()) {
        assert_eq!(result.as_ref().err(), Some(&Error::TooLarge));
    }
    let Ok(digest) = result else {
        return;
    };
    let param = |name| credentials.param(name);
    let required = |name| param(name).filter(|v: &&[u8]| !v.is_empty()).unwrap();
    assert!(credentials.scheme_is("Digest"));
    assert_eq!(Some(digest.realm()), param("realm"));
    assert_eq!(digest.uri(), required("uri"));
    assert_eq!(digest.nonce(), required("nonce"));
    assert_eq!(digest.cnonce(), required("cnonce"));
    assert_eq!(digest.opaque(), param("opaque"));
    let algorithm = param("algorithm").map_or(Some(Algorithm::Md5), Algorithm::from_name);
    assert_eq!(Some(digest.algorithm()), algorithm);
    assert_eq!(Some(digest.qop()), Qop::from_token(required("qop")));
    let nc = required("nc");
    assert_eq!(nc.len(), 8);
    assert!(nc.iter().all(u8::is_ascii_hexdigit));
    let nc = u32::from_str_radix(std::str::from_utf8(nc).unwrap(), 16).unwrap();
    assert_eq!(digest.nc(), nc);
    assert_ne!(nc, 0);
    assert_eq!(digest.userhash(), is_true(param("userhash")));
    let hash_len = 2 * digest.algorithm().hash_algorithm().output_len();
    let response = required("response");
    assert_eq!(response.len(), hash_len);
    assert!(response.iter().all(u8::is_ascii_hexdigit));
    match (digest.username(), param("username"), param("username*")) {
        (Username::Hashed(hex), Some(name), None) => {
            assert!(digest.userhash());
            assert_eq!(hex.len(), hash_len);
            assert!(hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
            assert!(hex.as_bytes().eq_ignore_ascii_case(name));
        }
        (Username::Plain(plain), Some(name), None) => {
            assert!(!digest.userhash());
            assert_eq!(plain.as_bytes(), name);
        }
        (Username::Plain(plain), None, Some(ext)) => {
            assert!(!digest.userhash());
            assert_eq!(ExtValue::parse(ext).unwrap().value(), plain);
        }
        (username, ..) => panic!("{username:?} from username and username*"),
    }
    verify(&digest, response);
}

/// Verifies `credentials` with a server for their realm that offers every
/// algorithm and quality of protection and knows `Mufasa` only.
fn verify(credentials: &DigestCredentials, response: &[u8]) {
    let Ok(uri) = std::str::from_utf8(credentials.uri()) else {
        return;
    };
    let provider = rustcrypto::provider();
    let server = DigestServer::new(provider, credentials.realm())
        .unwrap()
        .with_algorithms(Algorithm::ALL)
        .unwrap()
        .with_qops(&[Qop::Auth, Qop::AuthInt])
        .unwrap()
        .with_charset_utf8(false);
    let algorithm = credentials.algorithm();
    let body = b"";
    let entity = EntityDigest::compute(provider, algorithm, body).unwrap();
    let request = RequestInfo::new("GET", uri).with_entity(&entity);
    let mut nonce_called = false;
    let result = server.verify(
        credentials,
        &request,
        |_, _| Some(StoredSecret::password(USER, PASSWORD)),
        |_| {
            nonce_called = true;
            NonceCheck::Valid
        },
    );
    let name_matches = match credentials.username() {
        Username::Plain(name) => name == USER,
        Username::Hashed(hex) => {
            *hex == h(algorithm, &[USER.as_bytes(), b":", credentials.realm()])
        }
    };
    let expected = digest(&Inputs {
        algorithm,
        user: USER.as_bytes(),
        realm: credentials.realm(),
        password: PASSWORD.as_bytes(),
        method: b"GET",
        uri: credentials.uri(),
        nonce: credentials.nonce(),
        nc: credentials.nc(),
        cnonce: credentials.cnonce(),
        qop: credentials.qop(),
        body,
    });
    let matches = response.eq_ignore_ascii_case(expected.as_bytes());
    assert_eq!(result.is_ok(), name_matches && matches);
    assert_eq!(nonce_called, name_matches && matches);
    if let Ok(verified) = result {
        assert_eq!(verified.nc(), credentials.nc());
        assert_eq!(verified.qop(), credentials.qop());
        assert_eq!(verified.algorithm(), algorithm);
        assert_eq!(verified.nonce(), credentials.nonce());
    }
}

/// A nonce that a `NonceKey` gives an issue time for is the one it issues
/// for the time and salt it holds, and is checked against its time; a
/// nonce without one is invalid.
fn nonce(data: &[u8], now: u64, max_age: u64, skew: u64) {
    let provider = rustcrypto::provider();
    let key = NonceKey::new(provider, &NONCE_SECRET)
        .unwrap()
        .with_clock_skew(skew);
    let (check, issued_at) = key.check_issued(data, now, max_age, b"api@example.org");
    assert_eq!(check, key.check(data, now, max_age, b"api@example.org"));
    let Some(issued_at) = issued_at else {
        assert_eq!(check, NonceCheck::Invalid);
        return;
    };
    let decoded = BASE64.decode(data).unwrap();
    assert_eq!(decoded.len(), 56);
    let issued = u64::from_be_bytes(decoded[..8].try_into().unwrap());
    assert_eq!(issued_at, issued);
    let salt: [u8; 16] = decoded[8..24].try_into().unwrap();
    let again = key.issue_with_salt(issued, &salt, b"api@example.org");
    assert_eq!(again.as_bytes(), data);
    assert_eq!(check, expected_check(issued, now, max_age, skew));
    assert_eq!(
        key.check(data, now, max_age, b"api@example.org "),
        NonceCheck::Invalid
    );
}

/// Seeds: the challenges and credentials of RFC 7616 §3.9, and nonces.
pub(super) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let values: [&[u8]; 9] = [
        concat!(
            r#"Digest realm="http-auth@example.org", qop="auth, auth-int", "#,
            r#"algorithm=SHA-256, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", "#,
            r#"opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS", "#,
            r#"Digest realm="http-auth@example.org", qop="auth, auth-int", "#,
            r#"algorithm=MD5, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", "#,
            r#"opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#
        )
        .as_bytes(),
        concat!(
            r#"Digest realm="api@example.org", qop="auth", algorithm=SHA-512-256, "#,
            r#"nonce="5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK", "#,
            r#"opaque="HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS", "#,
            r#"charset=UTF-8, userhash=true, domain="/a  http://x/b", stale=TRUE"#
        )
        .as_bytes(),
        br#"Basic realm="x", Digest realm="", nonce=n, qop=AUTH-INT, algorithm=md5-sess"#,
        br#"Digest realm=r, nonce=n, qop="x, y", Digest realm=r, nonce=n, qop=auth, algorithm=X"#,
        concat!(
            r#"Digest username="Mufasa", realm="http-auth@example.org", "#,
            r#"uri="/dir/index.html", algorithm=MD5, "#,
            r#"nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", nc=00000001, "#,
            r#"cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", qop=auth, "#,
            r#"response="8ca523f5e9506fed4657c9700eebdbec", "#,
            r#"opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#
        )
        .as_bytes(),
        concat!(
            r#"Digest username="Mufasa", realm="http-auth@example.org", "#,
            r#"uri="/dir/index.html", algorithm=SHA-256, "#,
            r#"nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", nc=00000001, "#,
            r#"cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", qop=auth, "#,
            r#"response="753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1", "#,
            r#"opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#
        )
        .as_bytes(),
        concat!(
            r#"Digest "#,
            r#"username="793263caabb707a56211940d90411ea4a575adeccb7e360aeb624ed06ece9b0b", "#,
            r#"realm="api@example.org", uri="/doe.json", algorithm=SHA-512-256, "#,
            r#"nonce="5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK", nc=00000001, "#,
            r#"cnonce="NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v", qop=auth, "#,
            r#"response="3798d4131c277846293534c3edc11bd8a5e4cdcbff78b05db9d95eeb1cec68a5", "#,
            r#"opaque="HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS", userhash=true"#
        )
        .as_bytes(),
        concat!(
            r#"Digest username*=UTF-8''J%C3%A4s%C3%B8n%20Doe, "#,
            r#"realm="api@example.org", uri="/doe.json", algorithm=SHA-512-256, "#,
            r#"nonce="5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK", nc=0000000A, "#,
            r#"cnonce="NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v", qop=auth-int, "#,
            r#"response="3798d4131c277846293534c3edc11bd8a5e4cdcbff78b05db9d95eeb1cec68a5", "#,
            r#"opaque="HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS", userhash=false"#
        )
        .as_bytes(),
        concat!(
            r#"Digest username="Mufasa", realm="", uri="*", nonce="n", nc=00000002, "#,
            r#"cnonce="c", qop=auth-int, response="00000000000000000000000000000000""#
        )
        .as_bytes(),
    ];
    for (i, value) in values.iter().enumerate() {
        // Every third value also with a parameter grown past the limit.
        let pads: &[u8] = if i % 3 == 0 { &[0, 2] } else { &[0] };
        for pad in pads {
            let mut seed = vec![0, u8::try_from(i % 2).unwrap() | pad];
            put_u64(&mut seed, 0);
            seed.extend_from_slice(&[0; 5]);
            seed.extend_from_slice(value);
            seeds.push(seed);
        }
    }
    // Nonces issued by the key, checked at various times.
    let key = NonceKey::new(rustcrypto::provider(), &NONCE_SECRET).unwrap();
    for (issued, now, max_age, skew) in [
        (1_000u64, 1_000u64, 60u32, 5u8),
        (1_000, 1_061, 60, 5),
        (1_005, 1_000, 60, 5),
        (1_006, 1_000, 60, 5),
        (u64::MAX, 0, u32::MAX, 255),
    ] {
        let nonce = key.issue_with_salt(issued, &[7; 16], b"api@example.org");
        let mut seed = vec![0, 0];
        put_u64(&mut seed, now);
        seed.extend_from_slice(&max_age.to_be_bytes());
        seed.push(skew);
        seed.extend_from_slice(nonce.as_bytes());
        seeds.push(seed);
    }
    seeds
}
