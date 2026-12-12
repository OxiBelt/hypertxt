use super::*;
use alloc::format;
use alloc::vec;

fn param(name: &str, value: &str) -> AuthParam {
    AuthParam::new(name, value).unwrap()
}

#[test]
fn rfc9110_example() {
    // RFC 9110 §11.6.1.
    let value = br#"Newauth realm="apps", type=1,
        title="Login to \"apps\"", Basic realm="simple""#;
    let value: Vec<u8> = value.iter().copied().filter(|&b| b != b'\n').collect();
    let challenges = Challenge::parse_list(&value).unwrap();
    assert_eq!(challenges.len(), 2);
    assert_eq!(challenges[0].scheme(), "Newauth");
    assert_eq!(challenges[0].param("TYPE"), Some(&b"1"[..]));
    assert_eq!(challenges[0].realm(), Some(&b"apps"[..]));
    assert_eq!(
        challenges[0].param("title"),
        Some(&br#"Login to "apps""#[..])
    );
    assert!(challenges[1].scheme_is("BASIC"));
    assert_eq!(
        challenges[0].to_header_value().as_bytes(),
        br#"Newauth realm="apps", type=1, title="Login to \"apps\"""#
    );
}

#[test]
fn challenges_with_token68_and_bare_schemes() {
    let list = Challenge::parse_list(b"Negotiate, Basic abc+/==, Bearer , Other x=\"\"").unwrap();
    assert_eq!(list.len(), 4);
    assert_eq!(list[0].data(), &AuthData::None);
    assert_eq!(list[1].token68(), Some("abc+/=="));
    assert_eq!(list[2].data(), &AuthData::None);
    assert_eq!(list[3].param("x"), Some(&b""[..]));
    // Empty elements and whitespace around `=` (BWS).
    let list = Challenge::parse_list(b" , ,Digest realm = \"r\" , nonce= abc ,, Basic").unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].param("nonce"), Some(&b"abc"[..]));
    assert_eq!(Challenge::parse_list(b""), Ok(vec![]));
    assert_eq!(Challenge::parse_list(b" , "), Ok(vec![]));
    // `a=` is a token68 ending in `=`, not a parameter without a value.
    assert_eq!(
        Challenge::parse_list(b"X a=").unwrap()[0].token68(),
        Some("a=")
    );
}

#[test]
fn refuses_malformed_challenges() {
    for bad in [
        &b"Basic realm=\"x"[..],
        b"Basic realm=\"a\" b",
        b"Basic a=b c=d",
        b"Basic ab cd",
        b"Basic a=b, c",
        b"Basic a==b",
        b"Basic\trealm=x",
        b"Basic realm=x, realm=y",
        b"Basic realm=x, REALM=y",
        b"=x",
        b"Basic @",
    ] {
        // `Basic a=b, c` is two challenges: `Basic a=b` and `c`.
        if bad == b"Basic a=b, c" {
            assert_eq!(Challenge::parse_list(bad).unwrap().len(), 2);
            continue;
        }
        assert_eq!(Challenge::parse_list(bad), Err(InvalidField), "{bad:?}");
    }
}

#[test]
fn credentials() {
    let basic = Credentials::parse(b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==").unwrap();
    assert!(basic.scheme_is("basic"));
    assert_eq!(basic.token68(), Some("QWxhZGRpbjpvcGVuIHNlc2FtZQ=="));
    let digest = Credentials::parse(
        br#"Digest username="Mufasa", realm="http-auth@example.org", nc=00000001"#,
    )
    .unwrap();
    assert_eq!(digest.param("username"), Some(&b"Mufasa"[..]));
    assert_eq!(digest.param("nc"), Some(&b"00000001"[..]));
    assert_eq!(
        digest.to_header_value().as_bytes(),
        br#"Digest username="Mufasa", realm="http-auth@example.org", nc=00000001"#
    );
    assert!(digest.to_header_value().is_sensitive());
    assert_eq!(
        Credentials::parse(b"Custom").unwrap().data(),
        &AuthData::None
    );
    for bad in [
        &b""[..],
        b"Basic a b",
        b"Basic a, Bearer b",
        b"Digest a=b, c",
        b"Basic a=b,, ",
    ] {
        if bad == b"Basic a=b,, " {
            // Empty list elements are allowed after parameters.
            assert!(Credentials::parse(bad).is_ok());
            continue;
        }
        assert_eq!(Credentials::parse(bad), Err(InvalidField), "{bad:?}");
    }
    // Secrets stay out of `Debug`.
    assert_eq!(format!("{basic:?}"), "Credentials(Basic <redacted>)");
    assert_eq!(format!("{:?}", basic.data()), "Token68(<redacted>)");
    assert_eq!(
        format!("{:?}", param("password", "x")),
        "AuthParam(password=<redacted>)"
    );
}

#[test]
fn builds_and_writes() {
    let challenge = Challenge::new(
        "Basic",
        AuthData::Params(vec![
            AuthParam::quoted("realm", "simple").unwrap(),
            param("charset", "UTF-8"),
        ]),
    )
    .unwrap();
    assert_eq!(
        challenge.to_header_value().as_bytes(),
        br#"Basic realm="simple", charset=UTF-8"#
    );
    assert_eq!(
        Challenge::parse_list(challenge.to_header_value().as_bytes()),
        Ok(vec![challenge])
    );
    let token = Credentials::new("Bearer", AuthData::Token68("mF_9.B5f-4.1JqM".into())).unwrap();
    assert_eq!(
        token.to_header_value().as_bytes(),
        b"Bearer mF_9.B5f-4.1JqM"
    );
    assert_eq!(Credentials::parse(b"Bearer mF_9.B5f-4.1JqM"), Ok(token));
    assert!(Credentials::new("Bad scheme", AuthData::None).is_err());
    assert!(Credentials::new("Bearer", AuthData::Token68("a b".into())).is_err());
    assert!(
        Credentials::new(
            "X",
            AuthData::Params(vec![param("a", "1"), param("A", "2")])
        )
        .is_err()
    );
    assert!(AuthParam::new("a b", "x").is_err());
    assert!(AuthParam::new("a", "\r").is_err());
    assert!(is_token68(b"a=") && is_token68(b"A-._~+/9") && !is_token68(b"=") && !is_token68(b""));
}

#[test]
fn authentication_info() {
    let params = parse_params(br#"nextnonce="abc", qop=auth, , rspauth="x""#).unwrap();
    assert_eq!(params.len(), 3);
    assert_eq!(params[1].name(), "qop");
    assert!(params[0].is_quoted() && !params[1].is_quoted());
    assert_eq!(
        params_to_header_value(&params).unwrap().as_bytes(),
        br#"nextnonce="abc", qop=auth, rspauth="x""#
    );
    assert_eq!(parse_params(b""), Ok(vec![]));
    for bad in [&b"a"[..], b"a=b c", b"a=1, a=2", b"a=\"x"] {
        assert_eq!(parse_params(bad), Err(InvalidField), "{bad:?}");
    }
}

#[test]
fn normalises_and_scales() {
    // No parameters round-trips as no data.
    let empty = Challenge::new("Basic", AuthData::Params(vec![])).unwrap();
    assert_eq!(empty.data(), &AuthData::None);
    // A value that is not a token is written, and reported, as quoted.
    assert!(param("realm", "a b").is_quoted() && !param("realm", "ab").is_quoted());
    // Thousands of distinct parameters parse; one repeat is refused.
    let mut value = String::from("X ");
    for i in 0..5000 {
        value.push_str(&format!("p{i}=1, "));
    }
    let challenges = Challenge::parse_list(value.as_bytes()).unwrap();
    assert_eq!(challenges.len(), 1);
    value.push_str("p42=2");
    assert_eq!(Challenge::parse_list(value.as_bytes()), Err(InvalidField));
}
