//! Reading and writing the messages and values of RFC 8120 §3 and §4.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use whitetext_core::auth::{Challenge, Credentials};

use super::value::{extensive_token, hex_number, integer};
use super::*;
use crate::crypto::CryptoError;

const P256: &str = "algorithm=iso-kam3-ec-p256-sha256, validation=host";
const DL: &str = "algorithm=iso-kam3-dl-2048-sha256, validation=host";

fn challenge(value: &str) -> Result<MutualChallenge, Error> {
    let list = Challenge::parse_list(value.as_bytes()).unwrap();
    assert_eq!(list.len(), 1, "{value}");
    MutualChallenge::parse(&list[0], &Limits::default())
}

fn credentials(value: &str) -> Result<MutualCredentials, Error> {
    MutualCredentials::parse(
        &Credentials::parse(value.as_bytes()).unwrap(),
        &Limits::default(),
    )
}

fn init(value: &str) -> Init {
    match challenge(value).unwrap() {
        MutualChallenge::Init(init) => init,
        other => panic!("{other:?}"),
    }
}

fn ec_hex(byte: char, len: usize) -> String {
    core::iter::repeat_n(byte, len * 2).collect()
}

/// A valid `kc1`/`ks1` of P-256 as far as the syntax goes.
fn kc1() -> String {
    format!("00{}", ec_hex('1', 32))
}

#[test]
fn init_messages() {
    let m = init(&format!(
        "Mutual version=1, {P256}, auth-scope=\"example.com\", realm=\"r\", reason=initial"
    ));
    assert_eq!(m.space.algorithm, Algorithm::IsoKam3EcP256Sha256);
    assert_eq!(m.space.validation, Validation::Host);
    assert_eq!(m.space.auth_scope.as_deref(), Some("example.com"));
    assert_eq!(m.space.realm, b"r");
    assert_eq!(m.reason, Reason::Initial);
    assert!(!m.is_stale());
    // Tokens are case-insensitive and may be quoted; names too.
    let m = init(
        "MUTUAL Version=\"1\", ALGORITHM=ISO-KAM3-DL-4096-SHA512, validation=\"Host\", \
         realm=\"r\", reason=Stale-Session",
    );
    assert_eq!(m.space.algorithm, Algorithm::IsoKam3Dl4096Sha512);
    assert!(m.is_stale());
    assert_eq!(m.space.auth_scope, None);
    // Unknown and extension reasons; unknown parameters are ignored.
    let m = init(&format!(
        "Mutual version=1, {P256}, realm=\"r\", reason=-x.example.com, extra=1"
    ));
    assert_eq!(m.reason, Reason::Other("-x.example.com".into()));
    assert_eq!(m.reason.token(), "-x.example.com");
    for (token, reason) in [
        ("auth-failed", Reason::AuthFailed),
        ("reauth-needed", Reason::ReauthNeeded),
        ("invalid-parameters", Reason::InvalidParameters),
        ("internal-error", Reason::InternalError),
        ("user-unknown", Reason::UserUnknown),
        ("invalid-credential", Reason::InvalidCredential),
        ("authz-failed", Reason::AuthzFailed),
        ("other", Reason::Other("other".into())),
    ] {
        let m = init(&format!(
            "Mutual version=1, {P256}, realm=\"r\", reason={token}"
        ));
        assert_eq!(m.reason, reason);
        assert_eq!(reason.token(), token);
    }
}

#[test]
fn init_round_trip_and_optional() {
    let space = AuthRealm::new(
        Algorithm::IsoKam3EcP521Sha512,
        Validation::TlsUnique,
        b"a \"q\"",
    )
    .with_auth_scope("*.example.com")
    .unwrap();
    let message = Init::new(space.clone(), Reason::Initial);
    let value = message.to_challenge().unwrap().to_header_value();
    assert_eq!(
        value.to_str().unwrap(),
        "Mutual version=1, algorithm=iso-kam3-ec-p521-sha512, validation=tls-unique, \
         auth-scope=\"*.example.com\", realm=\"a \\\"q\\\"\", reason=initial"
    );
    assert_eq!(init(value.to_str().unwrap()), message);
    let list = Challenge::parse_list(value.as_bytes()).unwrap();
    let limits = Limits::default();
    assert_eq!(
        MutualChallenge::parse_optional(&list[0], &limits).unwrap(),
        message
    );
    // Optional-WWW-Authenticate holds no 401-STALE (RFC 8120 §8).
    let stale = Init::new(space, Reason::StaleSession)
        .to_challenge()
        .unwrap();
    assert_eq!(
        MutualChallenge::parse_optional(&stale, &limits),
        Err(Error::Malformed)
    );
}

#[test]
fn kex_messages_round_trip() {
    let space = AuthRealm::new(Algorithm::IsoKam3Dl2048Sha256, Validation::Host, b"r")
        .with_auth_scope("https://example.com:8443")
        .unwrap();
    let kex_c1 = KexC1 {
        space: space.clone(),
        user: "Ren\u{e9}e of France".into(),
        kc1: vec![0x42; 256],
    };
    let value = kex_c1.to_credentials().unwrap().to_header_value();
    let text = value.to_str().unwrap();
    // Non-ASCII strings travel in the RFC 8187 syntax (RFC 8120 §3.1);
    // base64 numbers are quoted.
    assert!(
        text.contains("user*=UTF-8''Ren%C3%A9e%20of%20France"),
        "{text}"
    );
    assert!(text.contains("kc1=\"QkJC"), "{text}");
    assert_eq!(credentials(text).unwrap(), MutualCredentials::KexC1(kex_c1));

    let kex_s1 = KexS1 {
        space: space.clone(),
        sid: Sid::from_bytes(vec![0xab, 0xcd]).unwrap(),
        ks1: vec![0x24; 256],
        nc_max: 400,
        nc_window: 128,
        time: 60,
        path: Some("/a /b".into()),
    };
    let value = kex_s1.to_challenge().unwrap().to_header_value();
    let text = value.to_str().unwrap();
    assert!(text.contains("sid=abcd, ks1=\""), "{text}");
    assert!(
        text.ends_with("nc-max=400, nc-window=128, time=60, path=\"/a /b\""),
        "{text}"
    );
    assert_eq!(challenge(text).unwrap(), MutualChallenge::KexS1(kex_s1));

    let vfy_c = VfyC {
        space,
        sid: Sid::from_bytes(vec![0xab, 0xcd]).unwrap(),
        nc: 7,
        vkc: vec![9; 32],
    };
    let value = vfy_c.to_credentials().unwrap().to_header_value();
    assert_eq!(
        credentials(value.to_str().unwrap()).unwrap(),
        MutualCredentials::VfyC(vfy_c.clone())
    );
    // The verifier stays out of Debug.
    let debug = format!("{vfy_c:?}");
    assert!(!debug.contains("vkc"), "{debug}");
}

#[test]
fn hex_numbers_of_the_curves() {
    let base = format!("Mutual version=1, {P256}, realm=\"r\", user=\"u\"");
    let ok = credentials(&format!("{base}, kc1={}", kc1())).unwrap();
    let MutualCredentials::KexC1(m) = ok else {
        panic!()
    };
    assert_eq!(m.kc1.len(), 33);
    // Upper case and quotes are fine.
    credentials(&format!("{base}, kc1=\"00{}\"", ec_hex('A', 32))).unwrap();
    for bad in [
        format!("00{}", ec_hex('1', 31)),      // too short
        format!("00{}00", ec_hex('1', 32)),    // too long
        format!("0{}", ec_hex('1', 32)),       // odd digits
        format!("0g{}", ec_hex('1', 32)),      // not hex
        format!("\"00{} \"", ec_hex('1', 32)), // space
    ] {
        assert_eq!(
            credentials(&format!("{base}, kc1={bad}")),
            Err(Error::Malformed),
            "{bad}"
        );
    }
}

#[test]
fn base64_numbers_of_the_modp_groups() {
    let base = format!("Mutual version=1, {DL}, realm=\"r\", user=\"u\"");
    let good = whitetext_core::encoding::BASE64.encode(&[7u8; 256]);
    credentials(&format!("{base}, kc1=\"{good}\"")).unwrap();
    let short = whitetext_core::encoding::BASE64.encode(&[7u8; 255]);
    let unpadded = good.trim_end_matches('=').to_string();
    // Non-zero pad bits: the last character before the padding.
    let mut pad_bits = good.clone();
    pad_bits.replace_range(341..342, "x");
    for bad in [
        short,
        unpadded,
        pad_bits,
        format!("{good}="),
        good.replacen('B', "-", 1),
    ] {
        assert_eq!(
            credentials(&format!("{base}, kc1=\"{bad}\"")),
            Err(Error::Malformed),
            "{bad}"
        );
    }
}

#[test]
fn vfy_s_round_trip() {
    let limits = Limits::default();
    let sid = Sid::from_bytes(vec![1, 2, 3]).unwrap();
    for (algorithm, vks) in [
        (Algorithm::IsoKam3Dl2048Sha256, vec![5; 32]),
        (Algorithm::IsoKam3Dl4096Sha512, vec![5; 64]),
        (Algorithm::IsoKam3EcP256Sha256, vec![5; 32]),
        (Algorithm::IsoKam3EcP521Sha512, vec![5; 64]),
    ] {
        let m = VfyS::new(algorithm, sid.clone(), vks);
        let value = m.to_header_value().unwrap();
        let back = VfyS::parse(value.as_bytes(), &limits).unwrap();
        assert_eq!(back, m, "{algorithm}");
        assert!(back.matches(algorithm));
    }
    assert_eq!(
        VfyS::parse(b"version=1, sid=010203, vks=0505", &limits),
        Err(Error::Malformed)
    );
    assert_eq!(
        VfyS::parse(
            b"sid=010203, vks=\"BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=\"",
            &limits
        ),
        Err(Error::Malformed)
    );
    // vks excludes reason and ks# (RFC 8120 §4).
    assert_eq!(
        VfyS::parse(
            format!("version=1, sid=01, vks={}, reason=initial", ec_hex('5', 32)).as_bytes(),
            &limits
        ),
        Err(Error::Malformed)
    );
}

#[test]
fn mandatory_parameters_and_versions() {
    let full = format!("Mutual version=1, {P256}, realm=\"r\", reason=initial");
    init(&full);
    for name in ["version", "algorithm", "validation", "realm"] {
        let parts: Vec<&str> = full
            .trim_start_matches("Mutual ")
            .split(", ")
            .filter(|p| !p.starts_with(name))
            .collect();
        let value = format!("Mutual {}", parts.join(", "));
        assert!(challenge(&value).is_err(), "{value}");
    }
    assert_eq!(
        challenge(&format!(
            "Mutual version=2, {P256}, realm=\"r\", reason=initial"
        )),
        Err(Error::UnsupportedVersion)
    );
    assert_eq!(
        challenge("Mutual version=1, algorithm=x, validation=host, realm=\"r\", reason=initial"),
        Err(Error::UnsupportedAlgorithm)
    );
    assert_eq!(
        challenge(
            "Mutual version=1, algorithm=iso-kam3-ec-p256-sha256, validation=-v.example.org, \
             realm=\"r\", reason=initial"
        ),
        Err(Error::UnsupportedValidation)
    );
    // realm in RFC 8187 syntax (§3.1, §4.1), and a BOM.
    assert_eq!(
        challenge(&format!(
            "Mutual version=1, {P256}, realm*=UTF-8''r, reason=initial"
        )),
        Err(Error::Malformed)
    );
    assert_eq!(
        challenge(&format!(
            "Mutual version=1, {P256}, realm=\"\u{feff}r\", reason=initial"
        )),
        Err(Error::Malformed)
    );
    // Neither reason nor ks1; a 401-KEX-S1 without its integers.
    assert_eq!(
        challenge(&format!("Mutual version=1, {P256}, realm=\"r\"")),
        Err(Error::Malformed)
    );
    assert_eq!(
        challenge(&format!(
            "Mutual version=1, {P256}, realm=\"r\", sid=01, ks1={}, nc-max=1, time=1",
            kc1()
        )),
        Err(Error::Malformed)
    );
    // Another scheme, and a token68.
    let digest = Challenge::parse_list(b"Digest realm=\"r\"").unwrap();
    assert_eq!(
        MutualChallenge::parse(&digest[0], &Limits::default()),
        Err(Error::NotMutual)
    );
    let token = Credentials::parse(b"Mutual abc=").unwrap();
    assert_eq!(
        MutualCredentials::parse(&token, &Limits::default()),
        Err(Error::Malformed)
    );
}

#[test]
fn exclusive_parameters() {
    let base = format!("Mutual version=1, {P256}, realm=\"r\"");
    let k = kc1();
    let bad_challenges = [
        format!("{base}, reason=initial, ks1={k}"),
        format!("{base}, reason=initial, vks={k}"),
        format!("{base}, reason=initial, ks2=00"),
        format!("{base}, reason=initial, kc1={k}"),
        format!("{base}, reason=initial, vkc=00"),
    ];
    for value in bad_challenges {
        assert_eq!(challenge(&value), Err(Error::Malformed), "{value}");
    }
    let bad_credentials = [
        format!("{base}, user=\"u\", kc1={k}, vkc=00"),
        format!("{base}, user=\"u\", kc1={k}, kc2=00"),
        format!("{base}, user=\"u\", kc1={k}, ks1=00"),
        format!("{base}, sid=01, nc=1, vkc={}, vks=00", ec_hex('1', 32)),
        // Neither kc1 nor vkc.
        format!("{base}, user=\"u\""),
        // A repeated name, and one sent in both syntaxes (§3.1).
        format!("{base}, user=\"u\", user=\"v\", kc1={k}"),
        format!("{base}, user=\"u\", user*=UTF-8''v, kc1={k}"),
    ];
    for value in bad_credentials {
        let parsed = Credentials::parse(value.as_bytes())
            .ok()
            .map(|c| MutualCredentials::parse(&c, &Limits::default()));
        assert!(!matches!(parsed, Some(Ok(_))), "{value}");
    }
}

#[test]
fn extended_strings() {
    let base = format!("Mutual version=1, {P256}, realm=\"r\", kc1={}", kc1());
    let user = |param: &str| match credentials(&format!("{base}, {param}")) {
        Ok(MutualCredentials::KexC1(m)) => Ok(m.user),
        Ok(other) => panic!("{other:?}"),
        Err(e) => Err(e),
    };
    assert_eq!(user("user*=utf-8''%E2%82%AC").unwrap(), "\u{20ac}");
    assert_eq!(user("user=\"plain\"").unwrap(), "plain");
    // UTF-8 only, no language, valid encoding, no BOM (§3.1, §3.2.2).
    for bad in [
        "user*=ISO-8859-1''%E9",
        "user*=UTF-8'en'x",
        "user*=UTF-8''%ZZ",
        "user*=UTF-8''%EF%BB%BFx",
        "user=\"\u{feff}x\"",
    ] {
        assert!(user(bad).is_err(), "{bad}");
    }
    assert_eq!(user("x=1"), Err(Error::Malformed));
}

#[test]
fn control_characters_are_written_in_the_extended_syntax() {
    // The RFC 8187 syntax carries characters that a quoted string cannot,
    // so every string read can be written, and reads back equal.
    let kex_c1 = format!(
        "Mutual version=1, {P256}, realm=\"r\", kc1={}, user*=UTF-8''%0Fu",
        kc1()
    );
    let Ok(MutualCredentials::KexC1(message)) = credentials(&kex_c1) else {
        panic!("{kex_c1}");
    };
    assert_eq!(message.user, "\u{f}u");
    let written = message.to_credentials().unwrap().to_header_value();
    let written = core::str::from_utf8(written.as_bytes()).unwrap();
    assert!(written.contains("user*=UTF-8''%0Fu"), "{written}");
    assert_eq!(credentials(written), Ok(MutualCredentials::KexC1(message)));
    let kex_s1 = format!(
        "Mutual version=1, {P256}, realm=\"r\", sid=0123456789abcdef, ks1={}, \
         nc-max=1, nc-window=1, time=1, path*=UTF-8''%0F%56",
        kc1()
    );
    let message = challenge(&kex_s1).unwrap();
    let MutualChallenge::KexS1(kex) = &message else {
        panic!("{message:?}");
    };
    assert_eq!(kex.path.as_deref(), Some("\u{f}V"));
    let written = kex.to_challenge().unwrap().to_header_value();
    let written = core::str::from_utf8(written.as_bytes()).unwrap();
    assert_eq!(challenge(written), Ok(message));
    // HTAB fits a quoted string.
    let tab = value::string_param("path", "/a\tb").unwrap();
    assert!(tab.name() == "path" && tab.is_quoted());
}

#[test]
fn integers() {
    assert_eq!(integer(b"0"), Ok(0));
    assert_eq!(integer(b"400"), Ok(400));
    assert_eq!(integer(b"18446744073709551615"), Ok(u64::MAX));
    // Past u64: the maximum, not a truncated value (§6).
    assert_eq!(integer(b"18446744073709551616"), Ok(u64::MAX));
    assert_eq!(integer(b"100000000000000000000000000000"), Ok(u64::MAX));
    for bad in [
        &b""[..],
        b"01",
        b"-1",
        b"+1",
        b"1.5",
        b"1e3",
        b" 1",
        b"0x10",
    ] {
        assert_eq!(integer(bad), Err(Error::Malformed), "{bad:?}");
    }
}

#[test]
fn extensive_tokens() {
    assert_eq!(extensive_token(b"Host").unwrap(), "host");
    assert_eq!(extensive_token(b"a_b-c").unwrap(), "a_b-c");
    assert_eq!(
        extensive_token(b"-ext.example.com").unwrap(),
        "-ext.example.com"
    );
    for bad in [
        &b""[..],
        b"-ext",
        b"_a",
        b"-a..b",
        b"-.a",
        b"a.b",
        b"a b",
        b"\xc3\xa9",
    ] {
        assert_eq!(extensive_token(bad), Err(Error::Malformed), "{bad:?}");
    }
}

#[test]
fn hex_numbers_and_sids() {
    assert_eq!(hex_number(b"0aFf", None, 8).unwrap(), [0x0a, 0xff]);
    assert_eq!(hex_number(b"0aFf", Some(2), 2).unwrap(), [0x0a, 0xff]);
    assert_eq!(hex_number(b"0aFf", Some(3), 3), Err(Error::Malformed));
    assert_eq!(hex_number(b"0aFf0a", None, 2), Err(Error::TooLong));
    assert_eq!(hex_number(b"", None, 2), Err(Error::Malformed));
    let limits = Limits::default();
    assert_eq!(Sid::parse(b"00ff", &limits).unwrap().to_string(), "00ff");
    assert_eq!(
        Sid::parse(ec_hex('a', 65).as_bytes(), &limits),
        Err(Error::TooLong)
    );
    assert_eq!(Sid::parse(b"abc", &limits), Err(Error::Malformed));
    assert_eq!(Sid::from_bytes(Vec::new()), Err(Error::Malformed));
    assert_eq!(
        format!("{:?}", Sid::parse(b"0A", &limits).unwrap()),
        "Sid(0a)"
    );
}

#[test]
fn string_limits() {
    // Long enough for the algorithm token (23 octets).
    let limits = Limits {
        max_string_len: 24,
        ..Limits::default()
    };
    let parse = |value: &str| {
        MutualCredentials::parse(&Credentials::parse(value.as_bytes()).unwrap(), &limits)
    };
    let base = format!("Mutual version=1, {P256}, kc1={}", kc1());
    let long = "x".repeat(24);
    parse(&format!("{base}, realm=\"r\", user=\"{long}\"")).unwrap();
    assert_eq!(
        parse(&format!("{base}, realm=\"r\", user=\"{long}x\"")),
        Err(Error::TooLong)
    );
    assert_eq!(
        parse(&format!("{base}, realm=\"{long}x\", user=\"u\"")),
        Err(Error::TooLong)
    );
    assert_eq!(
        parse(&format!("{base}, realm=\"r\", user*=UTF-8''{long}x")),
        Err(Error::TooLong)
    );
}

#[test]
fn auth_scopes() {
    let target = Target::new("HTTPS", "WWW.Example.com", 443).unwrap();
    assert_eq!(target.host(), "www.example.com");
    assert_eq!(target.single_server_scope(), "https://www.example.com");
    let other_port = Target::new("https", "www.example.com", 8443).unwrap();
    assert_eq!(
        other_port.single_server_scope(),
        "https://www.example.com:8443"
    );
    let covers = |scope: &str, t: &Target| AuthScope::parse(scope).unwrap().covers(t);
    assert!(covers("https://www.example.com", &target));
    assert!(!covers("https://www.example.com", &other_port));
    assert!(covers("https://www.example.com:8443", &other_port));
    assert!(!covers("http://www.example.com", &target));
    assert!(covers("www.example.com", &target));
    assert!(!covers("example.com", &target));
    assert!(covers("*.example.com", &target));
    assert!(covers("*.www.example.com", &target));
    assert!(!covers("*.ample.com", &target));
    assert!(!covers("*.sub.www.example.com", &target));
    assert_eq!(
        AuthScope::parse("https://h:8443").unwrap(),
        AuthScope::SingleServer {
            scheme: "https",
            host: "h",
            port: Some(8443)
        }
    );
    assert_eq!(
        AuthScope::parse("http://[::1]:8080").unwrap(),
        AuthScope::SingleServer {
            scheme: "http",
            host: "[::1]",
            port: Some(8080)
        }
    );
    for bad in [
        "",
        "Example.com",
        "HTTP://example.com",
        "http://example.com:80",
        "https://example.com:443",
        "http://example.com:080",
        "http://example.com:",
        "http://example.com:99999",
        "http://",
        "*.",
        "*",
        "a b",
        "exa_mple.com",
        "[zz]",
    ] {
        assert_eq!(AuthScope::parse(bad), Err(Error::Malformed), "{bad}");
    }
    assert_eq!(
        AuthRealm::new(Algorithm::IsoKam3EcP256Sha256, Validation::Host, b"r")
            .with_auth_scope("Bad"),
        Err(Error::Malformed)
    );
}

#[test]
fn targets_and_validation_values() {
    let target = Target::new("http", "example.com", 8080).unwrap();
    assert_eq!(
        target.vh(Validation::Host).unwrap(),
        b"http://example.com:8080"
    );
    // The default port is part of vh (RFC 8120 §7).
    let target = Target::new("https", "example.com", 443).unwrap();
    assert_eq!(
        target.vh(Validation::Host).unwrap(),
        b"https://example.com:443"
    );
    assert_eq!(
        target.vh(Validation::TlsServerEndPoint),
        Err(Error::ValidationUnavailable)
    );
    let bound = target.with_channel_binding(Validation::TlsUnique, vec![1, 2]);
    assert_eq!(bound.vh(Validation::TlsUnique).unwrap(), [1, 2]);
    assert_eq!(
        bound.vh(Validation::TlsServerEndPoint),
        Err(Error::ValidationUnavailable)
    );
    assert!(!format!("{bound:?}").contains("[1, 2]"));
    for (scheme, host) in [
        ("", "h"),
        ("1x", "h"),
        ("http", ""),
        ("http", "a b"),
        ("http", ".h"),
    ] {
        assert_eq!(
            Target::new(scheme, host, 80),
            Err(Error::Malformed),
            "{scheme} {host}"
        );
    }
}

#[test]
fn tokens_and_errors() {
    for a in Algorithm::ALL {
        assert_eq!(Algorithm::from_token(&a.token().to_uppercase()), Some(*a));
        assert_eq!(a.to_string(), a.token());
    }
    for v in [
        Validation::Host,
        Validation::TlsServerEndPoint,
        Validation::TlsUnique,
    ] {
        assert_eq!(Validation::from_token(v.token()), Some(v));
        assert_eq!(v.to_string(), v.token());
    }
    assert_eq!(Validation::from_token("tls"), None);
    assert_eq!(Error::StaleSession.reason(), Reason::StaleSession);
    assert_eq!(Error::AuthFailed.reason(), Reason::AuthFailed);
    assert_eq!(Error::InvalidElement.reason(), Reason::InvalidParameters);
    assert_eq!(
        Error::Crypto(CryptoError::Random).reason(),
        Reason::InternalError
    );
    assert_eq!(
        Error::from(CryptoError::InvalidElement),
        Error::InvalidElement
    );
    assert!(!Error::Malformed.to_string().is_empty());
}
