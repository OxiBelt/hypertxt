//! `sec_mutual` and `sec_mutual_exchange`: Mutual authentication of
//! `whitetext_security::mutual` (RFC 8120) with the KAM3 algorithms of RFC
//! 8121.
//!
//! `sec_mutual` runs the modes that need no group operation in the hot
//! path; its first byte chooses the mode.
//!
//! - Challenges, credentials and `Authentication-Info`: a limits selector,
//!   then a `WWW-Authenticate` list, `Authorization` credentials or an
//!   `Authentication-Info` value. Every 401-INIT, 401-STALE, 401-KEX-S1,
//!   req-KEX-C1, req-VFY-C and 200-VFY-S that parses writes a value that
//!   parses equal; key shares have the length of their group and
//!   verifiers of their hash; `sid`s stay within the limit; a challenge
//!   holds none of the request-only parameters (`kc#`, `vkc`) and
//!   credentials none of the response-only ones (`ks#`, `vks`), RFC 8120
//!   §4; `Optional-WWW-Authenticate` takes exactly the 401-INIT with
//!   `initial` or an unknown reason.
//! - Scopes: a target and an `auth-scope`. A scope covers a target as RFC
//!   8120 §5 defines; the single-server, single-host and wildcard scopes
//!   of a target cover it; a client refuses a scope that does not cover
//!   its target, and a server is not built with one.
//! - Elements: a group, then octets received as a key share or a stored
//!   credential. P-256 octets are an element exactly when another decoder
//!   reads them as the point `P(p) = 2x + (y mod 2)` (RFC 8121 §3.3); a
//!   top octet that `2x + 1` cannot have is refused on P-521; 2048-bit
//!   MODP octets outside `1 < x < q - 1` or of another length are refused
//!   (RFC 8121 §3.2), and so are always 0, 1, `q - 1`, `q` and a short
//!   value, while the generator 2 is read; a stored credential is read
//!   exactly when it is an element; a server answers a `K_c1` that is not
//!   one, and a client a `K_s1` that is not one, with `InvalidElement`
//!   (RFC 8121 §3).
//!
//! `sec_mutual_exchange` runs the modes whose group operations make each
//! input slow; its first byte chooses the mode.
//!
//! - Session: requests on an authenticated server session, see
//!   [`session`].
//! - Exchange: a whole exchange, see [`exchange`].

mod exchange;
mod oracle;
mod session;

use crate::input::{Input, put_short_field};
use whitetext_core::auth::{AuthParam, Challenge, Credentials};
use whitetext_security::mutual::{
    Algorithm, AuthRealm, AuthScope, Client, Error, Init, Limits, MutualChallenge,
    MutualCredentials, Reason, Server, ServerConfig, StoredCredentials, Target, Validation, VfyS,
};

/// The `sec_mutual` fuzz target.
pub fn sec_mutual(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 5 {
        0 => challenges(&mut input),
        1 => credentials(&mut input),
        2 => info(&mut input),
        3 => scopes(&mut input),
        _ => elements(&mut input),
    }
}

/// The `sec_mutual_exchange` fuzz target.
pub fn sec_mutual_exchange(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 3 {
        0 | 1 => session::session(&mut input),
        _ => exchange::exchange(&mut input),
    }
}

/// The default limits, or small ones when the selector's high bit is set.
fn limits(selector: u8) -> Limits {
    let mut limits = Limits::DEFAULT;
    if selector & 0x80 != 0 {
        limits.max_string_len = usize::from(selector & 0x7f) * 2;
        limits.max_sid_len = usize::from(selector & 0x3f);
    }
    limits
}

/// Limits under which the written form of a message within `limits`
/// reads back: a non-ASCII string read in the plain syntax is written in
/// the RFC 8187 syntax, three times longer at most, after `UTF-8''`.
fn wide(limits: &Limits) -> Limits {
    let mut wide = *limits;
    wide.max_string_len = limits.max_string_len * 3 + 8;
    wide
}

fn wire_challenge(challenge: &Challenge, limits: &Limits) -> Result<MutualChallenge, Error> {
    let value = challenge.to_header_value();
    let list = Challenge::parse_list(value.as_bytes()).unwrap();
    assert_eq!(list.len(), 1);
    MutualChallenge::parse(&list[0], limits)
}

fn wire_credentials(
    credentials: &Credentials,
    limits: &Limits,
) -> Result<MutualCredentials, Error> {
    let value = credentials.to_header_value();
    let credentials = Credentials::parse(value.as_bytes()).unwrap();
    MutualCredentials::parse(&credentials, limits)
}

/// Whether `name` is `prefix` and a number. The caller strips one
/// trailing `*` (the RFC 8187 syntax), and only one: `kc1**` is no
/// reserved name.
fn numbered(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `params` hold a parameter only the other side sends (RFC 8120
/// §4): `kc#` and `vkc` in a response, `ks#` and `vks` in a request.
fn has_foreign(params: &[AuthParam], response: bool) -> bool {
    params.iter().any(|p| {
        let name = p.name().strip_suffix('*').unwrap_or(p.name());
        if response {
            numbered(name, "kc") || name == "vkc"
        } else {
            numbered(name, "ks") || name == "vks"
        }
    })
}

fn params(data: &whitetext_core::auth::AuthData) -> &[AuthParam] {
    match data {
        whitetext_core::auth::AuthData::Params(params) => params,
        _ => &[],
    }
}

/// What every realm that parses holds.
fn check_space(space: &AuthRealm) {
    assert_eq!(space.scope().is_some(), space.auth_scope.is_some());
    assert!(!space.realm.starts_with("\u{feff}".as_bytes()));
    assert_eq!(
        Algorithm::from_token(space.algorithm.token()),
        Some(space.algorithm)
    );
    assert_eq!(
        Validation::from_token(space.validation.token()),
        Some(space.validation)
    );
}

fn check_reason(reason: &Reason) {
    const KNOWN: [&str; 9] = [
        "initial",
        "stale-session",
        "auth-failed",
        "reauth-needed",
        "invalid-parameters",
        "internal-error",
        "user-unknown",
        "invalid-credential",
        "authz-failed",
    ];
    let token = reason.token();
    assert!(!token.bytes().any(|b| b.is_ascii_uppercase()));
    assert_eq!(matches!(reason, Reason::Other(_)), !KNOWN.contains(&token));
}

fn challenges(input: &mut Input<'_>) {
    let limits = limits(input.byte());
    let wide = wide(&limits);
    for challenge in Challenge::parse_list(input.rest()).unwrap_or_default() {
        let parsed = MutualChallenge::parse(&challenge, &limits);
        let optional = MutualChallenge::parse_optional(&challenge, &limits);
        let message = match parsed {
            Ok(message) => message,
            Err(e) => {
                if !challenge.scheme().eq_ignore_ascii_case("Mutual") {
                    assert_eq!(e, Error::NotMutual);
                }
                assert_eq!(optional, Err(e));
                continue;
            }
        };
        assert!(!has_foreign(params(challenge.data()), true));
        let written = match &message {
            MutualChallenge::Init(init) => {
                check_space(&init.space);
                check_reason(&init.reason);
                assert_eq!(init.is_stale(), init.reason == Reason::StaleSession);
                let optional_ok = matches!(init.reason, Reason::Initial | Reason::Other(_));
                assert_eq!(optional.ok(), optional_ok.then(|| init.clone()));
                init.to_challenge().unwrap()
            }
            MutualChallenge::KexS1(kex) => {
                check_space(&kex.space);
                assert_eq!(kex.ks1.len(), kex.space.algorithm.group().element_len());
                let sid = kex.sid.as_bytes();
                assert!(!sid.is_empty() && sid.len() <= limits.max_sid_len);
                assert_eq!(optional, Err(Error::Malformed));
                kex.to_challenge().unwrap()
            }
        };
        assert_eq!(wire_challenge(&written, &wide), Ok(message));
    }
}

fn credentials(input: &mut Input<'_>) {
    let limits = limits(input.byte());
    let Ok(credentials) = Credentials::parse(input.rest()) else {
        return;
    };
    let message = match MutualCredentials::parse(&credentials, &limits) {
        Ok(message) => message,
        Err(e) => {
            if !credentials.scheme().eq_ignore_ascii_case("Mutual") {
                assert_eq!(e, Error::NotMutual);
            }
            return;
        }
    };
    assert!(!has_foreign(params(credentials.data()), false));
    let written = match &message {
        MutualCredentials::KexC1(kex) => {
            check_space(&kex.space);
            assert_eq!(kex.kc1.len(), kex.space.algorithm.group().element_len());
            assert!(!kex.user.starts_with('\u{feff}'));
            kex.to_credentials().unwrap()
        }
        MutualCredentials::VfyC(vfy) => {
            check_space(&vfy.space);
            assert_eq!(vfy.vkc.len(), vfy.space.algorithm.hash().output_len());
            let sid = vfy.sid.as_bytes();
            assert!(!sid.is_empty() && sid.len() <= limits.max_sid_len);
            vfy.to_credentials().unwrap()
        }
    };
    assert_eq!(wire_credentials(&written, &wide(&limits)), Ok(message));
}

fn info(input: &mut Input<'_>) {
    let limits = limits(input.byte());
    let data = input.rest();
    let Ok(info) = VfyS::parse(data, &limits) else {
        return;
    };
    assert!(matches!(info.vks.len(), 32 | 64));
    let sid = info.sid.as_bytes();
    assert!(!sid.is_empty() && sid.len() <= limits.max_sid_len);
    let params = whitetext_core::auth::parse_params(data).unwrap();
    assert!(!has_foreign(&params, true));
    let value = info.to_header_value().unwrap();
    assert_eq!(VfyS::parse(value.as_bytes(), &limits), Ok(info));
}

/// The default port of HTTP and HTTPS (RFC 8120 §5).
fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

/// Whether `scope` covers `target`, as RFC 8120 §5 defines the three
/// types.
fn covers(scope: &AuthScope<'_>, target: &Target) -> bool {
    match *scope {
        AuthScope::SingleServer { scheme, host, port } => {
            scheme == target.scheme()
                && host == target.host()
                && port.or(default_port(scheme)) == Some(target.port())
        }
        AuthScope::SingleHost(host) => host == target.host(),
        AuthScope::WildcardDomain(domain) => {
            let host = target.host();
            host == domain
                || (host.len() > domain.len()
                    && host.ends_with(domain)
                    && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
        }
    }
}

fn scopes(input: &mut Input<'_>) {
    let scheme = String::from_utf8_lossy(input.short_field()).into_owned();
    let host = String::from_utf8_lossy(input.short_field()).into_owned();
    let port = input.u16();
    let text = String::from_utf8_lossy(input.rest()).into_owned();
    let parsed = AuthScope::parse(&text);
    if parsed.is_ok() {
        assert!(!text.bytes().any(|b| b.is_ascii_uppercase()));
    }
    let Ok(target) = Target::new(&scheme, &host, port) else {
        return;
    };
    assert_eq!(target.scheme(), scheme.to_ascii_lowercase());
    assert_eq!(target.host(), host.to_ascii_lowercase());
    assert_eq!(target.port(), port);
    // The scopes of the target cover it.
    let single_server = target.single_server_scope();
    assert_eq!(single_server, target.default_scope());
    let wildcard = format!("*.{}", target.host());
    for own in [single_server.as_str(), target.host(), &wildcard] {
        let scope = AuthScope::parse(own).unwrap();
        assert!(scope.covers(&target) && covers(&scope, &target));
    }
    let Ok(scope) = parsed else { return };
    let expected = covers(&scope, &target);
    assert_eq!(scope.covers(&target), expected);
    if expected {
        return;
    }
    // A client refuses the scope before deriving anything from the
    // password, and a server is not built with it.
    let provider = oracle::provider(0);
    let space = AuthRealm::new(Algorithm::IsoKam3EcP256Sha256, Validation::Host, b"realm")
        .with_auth_scope(&text)
        .unwrap();
    let client = Client::new(provider, target.clone(), "alice", "pencil").unwrap();
    assert_eq!(
        client.key_exchange(&space).err(),
        Some(Error::ScopeMismatch)
    );
    let server = Server::new(provider, target, ServerConfig::new(space));
    assert_eq!(server.err(), Some(Error::ScopeMismatch));
}

fn elements(input: &mut Input<'_>) {
    let algorithm = *input.pick(&[
        Algorithm::IsoKam3EcP256Sha256,
        Algorithm::IsoKam3EcP521Sha512,
        Algorithm::IsoKam3Dl2048Sha256,
    ]);
    let element = input.rest();
    let len = algorithm.group().element_len();
    let fixed = oracle::fixed(algorithm);
    let provider = oracle::provider(0);
    let group = provider.kam_group(algorithm.group()).unwrap();
    let valid = group.check_element(element).is_ok();
    match algorithm {
        Algorithm::IsoKam3EcP256Sha256 => assert_eq!(valid, oracle::p256_valid(element)),
        Algorithm::IsoKam3EcP521Sha512 => {
            if element.len() != len || element[0] > 3 {
                assert!(!valid);
            }
        }
        _ => {
            if !oracle::dl2048_in_range(element) {
                assert!(!valid);
            }
            dl2048_bounds(group);
        }
    }
    let stored = StoredCredentials::from_bytes(provider, algorithm, element);
    assert_eq!(stored.is_ok(), valid);
    if valid {
        return;
    }
    // Refused by the server before anything is computed with it.
    let server = oracle::cached(algorithm.token(), |provider| {
        let target = Target::new("http", "example.com", 80).unwrap();
        let space = AuthRealm::new(algorithm, Validation::Host, b"realm");
        Server::new(provider, target, ServerConfig::new(space)).unwrap()
    });
    let stored = StoredCredentials::from_bytes(provider, algorithm, &fixed.js[0]).unwrap();
    if element.len() == len {
        let message = exchange::kex_c1(server.space(), "alice", element);
        let result = server.key_exchange(&message, Some(&stored));
        assert_eq!(result.err(), Some(Error::InvalidElement));
    }
    // And by the client.
    let (s_c1, kc1) = &fixed.shares[0];
    let hash = provider.hash(algorithm.hash()).unwrap();
    let (t1, t2) = oracle::t1_t2(hash, kc1, element);
    let z = group.client_secret(s_c1, &fixed.pis[0], &t1, &t2, element);
    assert_eq!(
        z.err(),
        Some(whitetext_security::crypto::CryptoError::InvalidElement)
    );
}

/// The bounds of the 2048-bit MODP group (RFC 8121 §3.2): 0, 1, `q - 1`,
/// `q` and a value one octet short are not elements, the generator 2 is.
fn dl2048_bounds(group: &dyn whitetext_security::crypto::pake::KamGroup) {
    use whitetext_security::crypto::CryptoError;
    let q = oracle::dl2048_q().to_vec();
    let mut q_minus_one = q.clone();
    q_minus_one[255] -= 1;
    let mut one = vec![0; 256];
    one[255] = 1;
    let mut two = vec![0; 256];
    two[255] = 2;
    for bad in [vec![0; 256], one, q_minus_one, q, two[1..].to_vec()] {
        assert!(!oracle::dl2048_in_range(&bad));
        assert_eq!(group.check_element(&bad), Err(CryptoError::InvalidElement));
    }
    assert!(oracle::dl2048_in_range(&two));
    assert_eq!(group.check_element(&two), Ok(()));
}

/// Seeds: messages of RFC 8120 §4 written by the library and by hand, in
/// the plain and RFC 8187 syntaxes, with small limits; scopes; and
/// elements.
pub(crate) fn sec_mutual_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let p256 = "algorithm=iso-kam3-ec-p256-sha256, validation=host";
    let dl = "algorithm=iso-kam3-dl-2048-sha256, validation=tls-unique";
    let kc1 = format!("00{}", "1".repeat(64));
    let vk = "ab".repeat(32);
    let dl_kc1 = format!("\"{}A==\"", "A".repeat(340));
    let space = AuthRealm::new(Algorithm::IsoKam3EcP256Sha256, Validation::Host, b"r")
        .with_auth_scope("example.com")
        .unwrap();
    let init = Init::new(space, Reason::Other(String::from("-x.y")))
        .to_challenge()
        .unwrap()
        .to_header_value();
    for (mode, selector, text) in [
        (
            0u8,
            0u8,
            String::from_utf8(init.as_bytes().to_vec()).unwrap(),
        ),
        (
            0,
            0,
            format!(
                "Mutual version=1, {p256}, auth-scope=\"*.example.com\", realm=\"r\", reason=initial"
            ),
        ),
        (
            0,
            0,
            format!("Mutual version=1, {dl}, realm=\"r\", reason=stale-session, Basic realm=\"x\""),
        ),
        (
            0,
            0,
            format!(
                "Mutual version=1, {p256}, auth-scope*=UTF-8''http%3A%2F%2Fexample.com%3A8080, \
                 realm=\"r\", sid=0123456789abcdef, ks1={kc1}, nc-max=4294967295, \
                 nc-window=128, time=300, path*=UTF-8''%2F%C3%A9"
            ),
        ),
        (
            0,
            0x86,
            format!(
                "Mutual version=1, {p256}, realm=\"realm\", sid=00, ks1={kc1}, nc-max=1, nc-window=1, time=0"
            ),
        ),
        (
            0,
            0,
            format!("Mutual version=1, {p256}, realm=\"r\", reason=initial, kc1={kc1}"),
        ),
        // `kc1**` is no reserved name: an unknown parameter.
        (
            0,
            0,
            format!("Mutual version=1, {p256}, realm=\"r\", reason=initial, kc1**=x"),
        ),
        (
            1,
            0,
            format!(
                "Mutual version=1, {p256}, realm=\"r\", user*=UTF-8''J%C3%A4s%C3%B8n, kc1={kc1}"
            ),
        ),
        (
            1,
            0,
            format!("Mutual version=1, {dl}, realm=\"r\", user=\"u\", kc1={dl_kc1}"),
        ),
        (
            1,
            0,
            format!(
                "Mutual version=1, {p256}, realm=\"r\", sid=0a, nc=18446744073709551616, vkc={vk}"
            ),
        ),
        (
            1,
            0,
            format!("Mutual version=1, {p256}, realm=\"r\", sid=0a, nc=1, vkc={vk}, ks1={kc1}"),
        ),
        (2, 0, format!("version=1, sid=0A, vks={vk}")),
        (
            2,
            0,
            format!("version=1, sid=0a, vks=\"{}\"", "q".repeat(43) + "="),
        ),
        (2, 0x82, format!("version=1, sid=0a0b0c, vks={vk}")),
    ] {
        let mut seed = vec![mode, selector];
        seed.extend_from_slice(text.as_bytes());
        seeds.push(seed);
    }
    for (scheme, host, port, scope) in [
        ("http", "www.example.com", 80u16, "http://www.example.com"),
        ("HTTPS", "Example.com", 8443, "https://example.com:8443"),
        ("https", "a.example.com", 443, "*.example.com"),
        ("http", "example.com", 80, "*.ample.com"),
        ("http", "[2001:db8::1]", 8080, "[2001:db8::1]"),
        ("http", "192.0.2.1", 80, "http://192.0.2.1:80"),
    ] {
        let mut seed = vec![3];
        put_short_field(&mut seed, scheme.as_bytes());
        put_short_field(&mut seed, host.as_bytes());
        seed.extend_from_slice(&port.to_be_bytes());
        seed.extend_from_slice(scope.as_bytes());
        seeds.push(seed);
    }
    // Elements: valid points, the identity's would-be encoding, an `x`
    // with no point, the field prime, and the wrong length; on the MODP
    // group a share, `q`, a value above it and the wrong length.
    let fixed = oracle::fixed(Algorithm::IsoKam3EcP256Sha256);
    let mut p = vec![0xffu8; 33];
    p[0] = 1;
    for (curve, element) in [
        (0u8, fixed.shares[0].1.clone()),
        (0, fixed.js[1].clone()),
        (0, vec![0; 33]),
        (0, p),
        (0, vec![1; 32]),
        (
            1,
            oracle::fixed(Algorithm::IsoKam3EcP521Sha512).shares[0]
                .1
                .clone(),
        ),
        (1, vec![4; 66]),
        (
            2,
            oracle::fixed(Algorithm::IsoKam3Dl2048Sha256).shares[0]
                .1
                .clone(),
        ),
        (2, oracle::dl2048_q().to_vec()),
        (2, vec![0xff; 256]),
        (2, vec![2; 255]),
    ] {
        let mut seed = vec![4, curve];
        seed.extend_from_slice(&element);
        seeds.push(seed);
    }
    seeds
}

/// Seeds: session programs and exchanges.
pub(crate) fn sec_mutual_exchange_seeds() -> Vec<Vec<u8>> {
    let mut seeds = session::seeds();
    seeds.extend(exchange::seeds());
    seeds
}
