//! The `Basic` scheme (RFC 7617) of `sec_basic_bearer`.

use whitetext_core::auth::{AuthData, Challenge, Credentials};
use whitetext_core::encoding::BASE64;
use whitetext_core::field;
use whitetext_security::basic::{
    self, BasicChallenge, Charset, DEFAULT_MAX_USER_PASS_LEN, Error, UserPass,
};
use whitetext_security::precis::OpaqueString;

use super::{enforce_username, has_control, prepare, text};
use crate::input::Input;

/// Received credentials: a limit, a password to compare, then an
/// `Authorization` value, or (with `encode`) octets to send as the
/// user-pass.
pub(super) fn received(input: &mut Input<'_>, encode: bool) {
    let limit = usize::from(input.u16());
    let other = text(input.short_field());
    let rest = input.rest();
    let credentials = if encode {
        if rest.is_empty() {
            return;
        }
        let credentials =
            Credentials::new(basic::SCHEME, AuthData::Token68(BASE64.encode(rest))).unwrap();
        let value = credentials.to_header_value();
        assert_eq!(
            Credentials::parse(value.as_bytes()).as_ref(),
            Ok(&credentials)
        );
        credentials
    } else {
        match Credentials::parse(rest) {
            Ok(credentials) => credentials,
            Err(_) => return,
        }
    };
    for limit in [limit, DEFAULT_MAX_USER_PASS_LEN] {
        let result = if limit == DEFAULT_MAX_USER_PASS_LEN {
            UserPass::decode(&credentials)
        } else {
            UserPass::decode_with_limit(&credentials, limit)
        };
        match (expected_decode(&credentials, limit), result) {
            (Ok(user_pass), Ok(decoded)) => {
                let mut joined = decoded.user_id().to_vec();
                joined.push(b':');
                joined.extend_from_slice(decoded.password());
                assert_eq!(joined, user_pass);
                assert!(!decoded.user_id().contains(&b':'));
                check_decoded(&credentials, &decoded, &other);
            }
            (Err(allowed), Err(e)) => assert!(allowed.contains(&e), "{e:?}"),
            (expected, result) => panic!("expected {expected:?}, got {result:?}"),
        }
    }
}

/// What decoding `credentials` with `limit` gives (RFC 7617 §2): the
/// user-pass, or the errors it may fail with.
fn expected_decode(credentials: &Credentials, limit: usize) -> Result<Vec<u8>, &'static [Error]> {
    if !credentials.scheme_is("Basic") {
        return Err(&[Error::NotBasic]);
    }
    let Some(token) = credentials.token68() else {
        return Err(&[Error::InvalidEncoding]);
    };
    let Ok(user_pass) = BASE64.decode(token.as_bytes()) else {
        // A token too long for the limit may be refused before decoding.
        return Err(&[Error::InvalidEncoding, Error::TooLong]);
    };
    if user_pass.len() > limit {
        return Err(&[Error::TooLong]);
    }
    let colon = user_pass.contains(&b':');
    let control = user_pass.iter().any(|&b| b < 0x20 || b == 0x7f);
    match (colon, control) {
        (true, false) => Ok(user_pass),
        (true, true) => Err(&[Error::ControlCharacter]),
        (false, false) => Err(&[Error::MissingColon]),
        (false, true) => Err(&[Error::MissingColon, Error::ControlCharacter]),
    }
}

/// The user-id to look up under `charset`, if it can be used.
fn expected_user_id(bytes: &[u8], charset: Charset) -> Option<String> {
    let user = std::str::from_utf8(bytes).ok()?;
    if has_control(user) {
        return None;
    }
    match charset {
        Charset::Utf8 => enforce_username(user),
        Charset::Unspecified => Some(String::from(user)),
    }
}

/// The password under `charset`, if it can be used.
fn expected_password(bytes: &[u8], charset: Charset) -> Option<String> {
    let password = std::str::from_utf8(bytes).ok()?;
    if has_control(password) {
        return None;
    }
    match charset {
        Charset::Utf8 => OpaqueString.enforce(password).ok(),
        Charset::Unspecified => Some(String::from(password)),
    }
}

/// Checks decoded credentials: they are built again from their octets,
/// and from their enforced strings in each charset, and match exactly
/// the passwords they should.
fn check_decoded(received: &Credentials, decoded: &UserPass, other: &str) {
    let again = basic::credentials_from_octets(decoded.user_id(), decoded.password()).unwrap();
    // Strict base64 is canonical: the same octets give the same token.
    assert_eq!(again.token68(), received.token68());
    assert!(again.scheme_is(basic::SCHEME));
    for charset in [Charset::Unspecified, Charset::Utf8] {
        let user = expected_user_id(decoded.user_id(), charset);
        let password = expected_password(decoded.password(), charset);
        assert_eq!(decoded.enforced_user_id(charset).ok(), user);
        assert_eq!(
            decoded.enforced_password(charset).ok().as_deref().cloned(),
            password
        );
        if let (Some(user), Some(password)) = (&user, &password) {
            let sent = basic::credentials(user, password, charset).unwrap();
            let challenge = BasicChallenge::new("r").unwrap().with_charset(charset);
            assert_eq!(challenge.credentials(user, password).as_ref(), Ok(&sent));
            if charset == Charset::Unspecified {
                assert_eq!(sent.token68(), received.token68());
            }
            let back = UserPass::decode_with_limit(&sent, usize::MAX).unwrap();
            assert_eq!(back.user_id(), user.as_bytes());
            assert_eq!(back.password(), password.as_bytes());
            assert_eq!(back.enforced_user_id(charset).as_ref(), Ok(user));
            assert!(back.password_matches(password, charset));
        }
        let lossy = text(decoded.password());
        for candidate in [other, &lossy, &format!("{lossy}x"), ""] {
            let expected = match charset {
                Charset::Unspecified => candidate.as_bytes() == decoded.password(),
                Charset::Utf8 => password.as_ref().is_some_and(|p| {
                    OpaqueString
                        .enforce(candidate)
                        .is_ok_and(|c| c == p.as_str())
                }),
            };
            assert_eq!(decoded.password_matches(candidate, charset), expected);
        }
    }
}

/// A client: a charset, a realm, a user-id, a password, then another
/// password.
pub(super) fn client(input: &mut Input<'_>) {
    let charset = if input.bool() {
        Charset::Utf8
    } else {
        Charset::Unspecified
    };
    let realm = input.short_field();
    let user = text(input.short_field());
    let password = text(input.short_field());
    let other = text(input.rest());

    let challenge = BasicChallenge::new(realm);
    assert_eq!(
        challenge.is_ok(),
        realm.iter().all(|&b| field::is_quoted_pair_char(b))
    );
    if let Ok(challenge) = challenge {
        let challenge = challenge.with_charset(charset);
        assert_eq!(challenge.realm(), realm);
        round_trip(&challenge);
    }

    let result = basic::credentials(&user, &password, charset);
    let expected = prepare(charset == Charset::Utf8, &user, &password);
    match (result, expected) {
        (Ok(sent), Some((user_id, enforced))) => {
            let challenge = BasicChallenge::new("r").unwrap().with_charset(charset);
            assert_eq!(challenge.credentials(&user, &password).as_ref(), Ok(&sent));
            let decoded = UserPass::decode_with_limit(&sent, usize::MAX).unwrap();
            assert_eq!(decoded.user_id(), user_id.as_bytes());
            assert_eq!(decoded.password(), enforced.as_bytes());
            assert_eq!(decoded.enforced_user_id(charset), Ok(user_id));
            assert!(decoded.password_matches(&password, charset));
            check_decoded(&sent, &decoded, &other);
        }
        (Err(e), None) => {
            if charset == Charset::Unspecified && !has_control(&user) && !has_control(&password) {
                assert_eq!(e, Error::ColonInUserId);
            }
        }
        (result, expected) => panic!(
            "credentials {:?}, expected {}",
            result.map(|_| ()),
            expected.is_some()
        ),
    }
}

/// A challenge written as a field value parses back equal.
fn round_trip(challenge: &BasicChallenge) {
    let value = challenge.to_challenge().to_header_value();
    let list = Challenge::parse_list(value.as_bytes()).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(BasicChallenge::parse(&list[0]).as_ref(), Ok(challenge));
    assert_eq!(BasicChallenge::find(&list).as_ref(), Some(challenge));
}

/// A received challenge: a `Basic` one with a realm reads its realm and
/// charset and round trips; others are refused.
pub(super) fn parsed_challenge(challenge: &Challenge) {
    match BasicChallenge::parse(challenge) {
        Ok(basic) => {
            assert!(challenge.scheme_is("Basic"));
            assert_eq!(Some(basic.realm()), challenge.realm());
            let utf8 = challenge
                .param("charset")
                .is_some_and(|v| v.eq_ignore_ascii_case(b"UTF-8"));
            assert_eq!(basic.charset() == Charset::Utf8, utf8);
            round_trip(&basic);
        }
        Err(Error::NotBasic) => assert!(!challenge.scheme_is("Basic")),
        Err(e) => {
            assert_eq!(e, Error::InvalidChallenge);
            assert!(challenge.scheme_is("Basic") && challenge.realm().is_none());
        }
    }
}

/// `find` gives the first `Basic` challenge that parses.
pub(super) fn find(list: &[Challenge]) {
    let first = list.iter().find_map(|c| BasicChallenge::parse(c).ok());
    assert_eq!(BasicChallenge::find(list), first);
}
