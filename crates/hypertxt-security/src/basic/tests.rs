//! Tests of the `Basic` scheme, with the examples of RFC 7617.

use alloc::format;
use alloc::vec;

use hypertxt_core::auth::{AuthData, AuthParam, Challenge, Credentials};

use super::*;

fn challenge(value: &[u8]) -> Challenge {
    let mut list = Challenge::parse_list(value).unwrap();
    assert_eq!(list.len(), 1);
    list.remove(0)
}

fn decode(value: &[u8]) -> Result<UserPass, Error> {
    UserPass::decode(&Credentials::parse(value).unwrap())
}

#[test]
fn rfc7617_section_2_challenge_and_credentials() {
    // RFC 7617 §2: `WWW-Authenticate: Basic realm="WallyWorld"`.
    let parsed = BasicChallenge::parse(&challenge(br#"Basic realm="WallyWorld""#)).unwrap();
    assert_eq!(parsed.realm(), b"WallyWorld");
    assert_eq!(parsed.charset(), Charset::Unspecified);
    let built = BasicChallenge::new("WallyWorld").unwrap().to_challenge();
    assert_eq!(built.to_header_value(), r#"Basic realm="WallyWorld""#);

    // RFC 7617 §2: user-id "Aladdin", password "open sesame".
    let credentials = parsed.credentials("Aladdin", "open sesame").unwrap();
    assert_eq!(
        credentials.to_header_value(),
        "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
    );
    assert!(credentials.to_sensitive_header_value().is_sensitive());
    let user_pass = decode(b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==").unwrap();
    assert_eq!(user_pass.user_id(), b"Aladdin");
    assert_eq!(user_pass.password(), b"open sesame");
    assert!(user_pass.password_matches("open sesame", Charset::Unspecified));
    assert!(!user_pass.password_matches("open sesame ", Charset::Unspecified));
    assert!(!user_pass.password_matches("open Sesame", Charset::Unspecified));
}

#[test]
fn rfc7617_section_2_1_charset_example() {
    // RFC 7617 §2.1: `Basic realm="foo", charset="UTF-8"`, user "test",
    // password "123" followed by U+00A3 POUND SIGN.
    let value = br#"Basic realm="foo", charset="UTF-8""#;
    let parsed = BasicChallenge::parse(&challenge(value)).unwrap();
    assert_eq!(parsed.realm(), b"foo");
    assert_eq!(parsed.charset(), Charset::Utf8);
    let built = BasicChallenge::new("foo")
        .unwrap()
        .with_charset(Charset::Utf8)
        .to_challenge();
    assert_eq!(built.to_header_value().as_bytes(), value);
    let credentials = parsed.credentials("test", "123\u{a3}").unwrap();
    assert_eq!(credentials.to_header_value(), "Basic dGVzdDoxMjPCow==");
    assert_eq!(credentials.token68(), Some("dGVzdDoxMjPCow=="));

    let user_pass = decode(b"Basic dGVzdDoxMjPCow==").unwrap();
    assert_eq!(user_pass.user_pass.as_slice(), b"test:123\xc2\xa3");
    assert_eq!(user_pass.enforced_user_id(Charset::Utf8).unwrap(), "test");
    assert_eq!(
        user_pass.enforced_password(Charset::Utf8).unwrap().as_str(),
        "123\u{a3}"
    );
    assert!(user_pass.password_matches("123\u{a3}", Charset::Utf8));
    assert!(!user_pass.password_matches("123", Charset::Utf8));
}

#[test]
fn charset_is_case_insensitive_and_other_values_are_ignored() {
    let c = BasicChallenge::parse(&challenge(b"basic realm=x, CHARSET=utf-8")).unwrap();
    assert_eq!(c.charset(), Charset::Utf8);
    let c = BasicChallenge::parse(&challenge(b"Basic realm=x, charset=ISO-8859-1")).unwrap();
    assert_eq!(c.charset(), Charset::Unspecified);
    // Unknown parameters are ignored (§2).
    let c = BasicChallenge::parse(&challenge(b"Basic realm=x, foo=bar")).unwrap();
    assert_eq!(c.realm(), b"x");
}

#[test]
fn challenge_needs_basic_and_realm() {
    assert_eq!(
        BasicChallenge::parse(&challenge(b"Basic charset=UTF-8")),
        Err(Error::InvalidChallenge)
    );
    assert_eq!(
        BasicChallenge::parse(&challenge(b"Basic")),
        Err(Error::InvalidChallenge)
    );
    assert_eq!(
        BasicChallenge::parse(&challenge(b"Basic abc==")),
        Err(Error::InvalidChallenge)
    );
    assert_eq!(
        BasicChallenge::parse(&challenge(br#"Digest realm="x""#)),
        Err(Error::NotBasic)
    );
    assert_eq!(BasicChallenge::new("a\nb"), Err(Error::InvalidRealm));
    assert_eq!(BasicChallenge::new("a\x7fb"), Err(Error::InvalidRealm));
}

#[test]
fn find_takes_the_first_basic_challenge() {
    let list = Challenge::parse_list(
        br#"Newauth realm="apps", type=1, Basic charset=UTF-8, Basic realm="simple""#,
    )
    .unwrap();
    let found = BasicChallenge::find(&list).unwrap();
    assert_eq!(found.realm(), b"simple");
    assert!(BasicChallenge::find(&list[..1]).is_none());
}

#[test]
fn realm_is_quoted_and_escaped() {
    let c = BasicChallenge::new(r#"a "b" \c"#).unwrap().to_challenge();
    assert_eq!(c.to_header_value(), r#"Basic realm="a \"b\" \\c""#);
    let back = BasicChallenge::parse(&challenge(c.to_header_value().as_bytes())).unwrap();
    assert_eq!(back.realm(), br#"a "b" \c"#);
}

#[test]
fn client_refuses_colons_and_controls() {
    for charset in [Charset::Unspecified, Charset::Utf8] {
        assert_eq!(
            credentials("a:b", "pw", charset).unwrap_err(),
            Error::ColonInUserId
        );
        assert_eq!(
            credentials("ab\u{7}", "pw", charset).unwrap_err(),
            Error::ControlCharacter
        );
        assert_eq!(
            credentials("ab", "p\nw", charset).unwrap_err(),
            Error::ControlCharacter
        );
        assert_eq!(
            credentials("ab", "p\u{85}w", charset).unwrap_err(),
            Error::ControlCharacter
        );
        assert_eq!(
            credentials("ab", "p\u{7f}", charset).unwrap_err(),
            Error::ControlCharacter
        );
        // A colon in the password is fine: the first one separates.
        let c = credentials("ab", "c:d", charset).unwrap();
        let user_pass = UserPass::decode(&c).unwrap();
        assert_eq!(user_pass.user_id(), b"ab");
        assert_eq!(user_pass.password(), b"c:d");
    }
    // U+FF1A FULLWIDTH COLON is width-mapped to a colon by the profile.
    assert_eq!(
        credentials("a\u{ff1a}b", "pw", Charset::Utf8).unwrap_err(),
        Error::ColonInUserId
    );
    assert_eq!(
        credentials_from_octets(b"a:b", b"pw").unwrap_err(),
        Error::ColonInUserId
    );
    assert_eq!(
        credentials_from_octets(b"ab", b"p\0w").unwrap_err(),
        Error::ControlCharacter
    );
}

#[test]
fn utf8_charset_applies_the_precis_profiles() {
    // NFC: e + U+0301 COMBINING ACUTE ACCENT becomes U+00E9.
    let c = credentials("Ame\u{301}lie", "pa\u{a0}ss", Charset::Utf8).unwrap();
    let user_pass = UserPass::decode(&c).unwrap();
    assert_eq!(user_pass.user_id(), "Am\u{e9}lie".as_bytes());
    // OpaqueString maps U+00A0 NO-BREAK SPACE to U+0020.
    assert_eq!(user_pass.password(), b"pa ss");
    // Width mapping: fullwidth letters become ASCII.
    let c = credentials("\u{ff21}b", "pw", Charset::Utf8).unwrap();
    assert_eq!(UserPass::decode(&c).unwrap().user_id(), b"Ab");
    // Case is preserved.
    let c = credentials("ALICE", "pw", Charset::Utf8).unwrap();
    assert_eq!(UserPass::decode(&c).unwrap().user_id(), b"ALICE");
    // Unspecified: no normalization.
    let c = credentials("Ame\u{301}lie", "pa\u{a0}ss", Charset::Unspecified).unwrap();
    let user_pass = UserPass::decode(&c).unwrap();
    assert_eq!(user_pass.user_id(), "Ame\u{301}lie".as_bytes());
    // The server side enforces the same way.
    assert_eq!(
        user_pass.enforced_user_id(Charset::Utf8).unwrap(),
        "Am\u{e9}lie"
    );
    assert!(user_pass.password_matches("pa\u{a0}ss", Charset::Utf8));
    assert!(user_pass.password_matches("pa ss", Charset::Utf8));
    assert!(!user_pass.password_matches("pa ss", Charset::Unspecified));
}

#[test]
fn space_separated_userparts() {
    // RFC 8265 §3.1, §3.5: each userpart is enforced on its own.
    let c = credentials("J\u{e4}s\u{f8}n Doe", "pw", Charset::Utf8).unwrap();
    assert_eq!(
        UserPass::decode(&c).unwrap().user_id(),
        "J\u{e4}s\u{f8}n Doe".as_bytes()
    );
    // Userparts may be separated by more than one space (RFC 8265 §3.1),
    // which are kept; none may lead or trail.
    let c = credentials("a  b", "pw", Charset::Utf8).unwrap();
    assert_eq!(UserPass::decode(&c).unwrap().user_id(), b"a  b");
    for bad in [" a", "a ", " ", "a  "] {
        assert_eq!(
            credentials(bad, "pw", Charset::Utf8).unwrap_err(),
            Error::Precis(precis::Error::Empty),
            "{bad:?}"
        );
    }
    // Other spaces are disallowed in a userpart.
    assert!(matches!(
        credentials("a\u{2003}b", "pw", Charset::Utf8),
        Err(Error::Precis(_))
    ));
    // The empty password is not a valid OpaqueString.
    assert_eq!(
        credentials("a", "", Charset::Utf8).unwrap_err(),
        Error::Precis(precis::Error::Empty)
    );
    assert!(credentials("a", "", Charset::Unspecified).is_ok());
}

#[test]
fn octets_of_another_encoding() {
    // ISO-8859-1 "café".
    let c = credentials_from_octets(b"caf\xe9", b"x").unwrap();
    assert_eq!(c.token68(), Some("Y2Fm6Tp4"));
    let user_pass = UserPass::decode(&c).unwrap();
    assert_eq!(user_pass.user_id(), b"caf\xe9");
    assert_eq!(
        user_pass.enforced_user_id(Charset::Unspecified),
        Err(Error::InvalidUtf8)
    );
}

#[test]
fn server_refuses_malformed_credentials() {
    // Not Basic.
    assert_eq!(decode(b"Bearer abc").unwrap_err(), Error::NotBasic);
    // Parameters instead of a token68.
    assert_eq!(decode(b"Basic a=b").unwrap_err(), Error::InvalidEncoding);
    assert_eq!(decode(b"Basic").unwrap_err(), Error::InvalidEncoding);
    // Strict base64: padding required, unused bits zero, no other
    // alphabet.
    assert_eq!(
        decode(b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ").unwrap_err(),
        Error::InvalidEncoding
    );
    assert_eq!(decode(b"Basic YTpi").unwrap().password(), b"b");
    assert_eq!(decode(b"Basic YTpj").unwrap().password(), b"c");
    assert_eq!(decode(b"Basic YTo=").unwrap().password(), b"");
    assert_eq!(decode(b"Basic YTp=").unwrap_err(), Error::InvalidEncoding);
    assert_eq!(decode(b"Basic YT-i").unwrap_err(), Error::InvalidEncoding);
    // No colon.
    assert_eq!(decode(b"Basic YWJj").unwrap_err(), Error::MissingColon);
    // Controls: "a\x01:b" and "a:\x7f".
    assert_eq!(
        decode(b"Basic YQE6Yg==").unwrap_err(),
        Error::ControlCharacter
    );
    assert_eq!(decode(b"Basic YTp/").unwrap_err(), Error::ControlCharacter);
    // An empty user-id is syntactically fine.
    let user_pass = decode(b"Basic OmI=").unwrap();
    assert_eq!(user_pass.user_id(), b"");
    assert_eq!(
        user_pass.enforced_user_id(Charset::Utf8),
        Err(Error::Precis(precis::Error::Empty))
    );
}

#[test]
fn decoded_length_is_bounded() {
    let long = vec![b'a'; DEFAULT_MAX_USER_PASS_LEN - 2];
    let c = credentials_from_octets(&long, b"").unwrap();
    assert_eq!(UserPass::decode(&c).unwrap().user_id().len(), long.len());
    let c = credentials_from_octets(&long, b"bc").unwrap();
    assert_eq!(UserPass::decode(&c).unwrap_err(), Error::TooLong);
    let c = credentials_from_octets(b"a", b"bc").unwrap();
    assert_eq!(
        UserPass::decode_with_limit(&c, 4).unwrap().password(),
        b"bc"
    );
    assert_eq!(
        UserPass::decode_with_limit(&c, 3).unwrap_err(),
        Error::TooLong
    );
    assert_eq!(
        UserPass::decode_with_limit(&c, 0).unwrap_err(),
        Error::TooLong
    );
    // A huge token is refused before it is decoded.
    let token = "A".repeat(1 << 16);
    let c = Credentials::new("Basic", AuthData::Token68(token)).unwrap();
    assert_eq!(UserPass::decode(&c).unwrap_err(), Error::TooLong);
}

#[test]
fn proxy_credentials_and_scheme_case() {
    let c = Credentials::parse(b"BASIC QWxhZGRpbjpvcGVuIHNlc2FtZQ==").unwrap();
    assert_eq!(UserPass::decode(&c).unwrap().user_id(), b"Aladdin");
}

#[test]
fn secrets_stay_out_of_debug() {
    let c = credentials("Aladdin", "open sesame", Charset::Utf8).unwrap();
    let user_pass = UserPass::decode(&c).unwrap();
    let shown = format!("{user_pass:?} {c:?}");
    assert!(!shown.contains("Aladdin"), "{shown}");
    assert!(!shown.contains("sesame"), "{shown}");
    assert!(!shown.contains("QWxh"), "{shown}");
    let e = credentials("a", "\u{378}", Charset::Utf8).unwrap_err();
    assert!(!format!("{e:?} {e}").contains('\u{378}'));
}

#[test]
fn challenge_from_params_round_trip() {
    let c = Challenge::new(
        "Basic",
        AuthData::Params(vec![AuthParam::new("realm", "r").unwrap()]),
    )
    .unwrap();
    let parsed = BasicChallenge::parse(&c).unwrap();
    assert_eq!(
        parsed.to_challenge().to_header_value(),
        r#"Basic realm="r""#
    );
}
