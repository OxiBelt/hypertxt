//! `sec_basic_bearer` and `sec_digest_auth`: the password and token
//! authentication schemes of `whitetext_security`, `Basic` (RFC 7617),
//! `Bearer` (RFC 6750 as updated by RFC 9700) and Digest access
//! authentication (RFC 7616).
//!
//! `sec_basic_bearer` reads a mode byte, then:
//!
//! - Received `Basic` credentials (`basic::received`): a size limit, a
//!   password to compare and an `Authorization` value, or octets sent as
//!   the base64 user-pass. What decodes is what strict base64 gives,
//!   split at the first colon, within the limit and without controls;
//!   built again from its octets it is the same `token68`; built by a
//!   client in either charset from its enforced user-id and password it
//!   decodes to them; a password matches exactly when it is (or, with
//!   `charset="UTF-8"`, enforces to) the received one.
//! - A `Basic` client (`basic::client`): a charset, a realm, a user-id,
//!   a password and another password. Credentials are built exactly when
//!   the user-id has no colon, neither holds a control and, with UTF-8,
//!   the PRECIS profiles hold; they decode to the prepared strings, match
//!   the password and no other. Challenges round trip.
//! - A bearer token or `Authorization` value (`bearer::token`): the
//!   `b64token` check agrees with the grammar, tokens round trip through
//!   `Authorization`, the form body and the URI query, the form body is
//!   refused with `GET`, `HEAD`, `DELETE`, `TRACE` and `CONNECT` and when
//!   not ASCII, and a request with two methods is refused. With a flag,
//!   the token grown to `MAX_TOKEN_LEN` octets is accepted from every
//!   source and one octet longer is `TokenTooLong` from every source.
//! - Token sources (`bearer::sources`): a method, a content type, an
//!   `Authorization` value, a body and a query. The form body and the
//!   query agree with an independent form decoder, the form body with
//!   §2.2, the query is read only with the opt-in, and the sources
//!   together give a token only when exactly one does.
//! - A `Bearer` challenge built from fuzzed parameters
//!   (`bearer::challenge`): each builder takes exactly the characters
//!   of §3 and the challenge parses back equal, with the status of its
//!   error code.
//! - A `WWW-Authenticate` value (`challenges`): every `Basic` and
//!   `Bearer` challenge that parses has the parameters of the field,
//!   writes a challenge that parses equal, and is refused exactly when
//!   its parameters break the scheme's rules.
//!
//! `sec_digest_auth` reads a mode byte, then:
//!
//! - Field values (`digest::parse`): challenges, credentials and nonces
//!   from arbitrary bytes. A challenge that parses writes one that parses
//!   equal, and `choose` picks the first of the strongest; credentials
//!   that parse hold the values of their parameters, and a server that
//!   knows one user accepts them exactly when their `response` is the
//!   digest of §3.4.1 computed independently; a nonce that a `NonceKey`
//!   gives an issue time for (`check_issued`) is one it issued, checked
//!   at the fuzzed time, and one without is invalid.
//!   With a flag, a parameter value is first grown past `MAX_PARAM_LEN`,
//!   and challenges and credentials over the limits are `TooLarge`.
//! - An exchange (`exchange::exchange`): a server configuration, user
//!   name, password, request and clocks. The server's challenges parse to
//!   its configuration, the client answers the strongest, and the server
//!   verifies with a `NonceKey` nonce checked at a fuzzed time. The
//!   client's `response` and the server's `rspauth` are the digests
//!   computed independently; the right password succeeds exactly when
//!   the nonce is fresh, any changed parameter or a wrong password fails
//!   before the nonce hook is called, a replayed nonce count is refused
//!   by the harness's nonce hook, `Authentication-Info` verifies on
//!   the client and fails when changed, a new challenge that downgrades
//!   the algorithm, `userhash` or `auth-int` is refused, and fuzzed
//!   `Authentication-Info` values verify only with the right `rspauth`.

use whitetext_security::precis::{OpaqueString, UsernameCasePreserved};

use crate::input::{Input, put_short_field};

mod basic;
mod bearer;
mod digest;
mod exchange;

/// The `sec_basic_bearer` fuzz target.
pub fn sec_basic_bearer(data: &[u8]) {
    let mut input = Input::new(data);
    match input.choose(7) {
        0 => basic::received(&mut input, false),
        1 => basic::received(&mut input, true),
        2 => basic::client(&mut input),
        3 => bearer::token(&mut input),
        4 => bearer::sources(&mut input),
        5 => bearer::challenge(&mut input),
        _ => challenges(input.rest()),
    }
}

/// The `sec_digest_auth` fuzz target.
pub fn sec_digest_auth(data: &[u8]) {
    let mut input = Input::new(data);
    if input.bool() {
        exchange::exchange(&mut input);
    } else {
        digest::parse(&mut input);
    }
}

/// The `Basic` and `Bearer` challenges of a `WWW-Authenticate` value.
fn challenges(value: &[u8]) {
    let Ok(list) = whitetext_core::auth::Challenge::parse_list(value) else {
        return;
    };
    for challenge in &list {
        basic::parsed_challenge(challenge);
        bearer::parsed_challenge(challenge);
    }
    basic::find(&list);
    bearer::find(&list);
}

/// `bytes` as text, invalid UTF-8 replaced.
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Whether `text` holds a control character: C0, DEL or C1, which `Basic`
/// and `Digest` refuse in user names and passwords.
fn has_control(text: &str) -> bool {
    text.chars().any(char::is_control)
}

/// A user name as `Basic` and `Digest` enforce it under UTF-8: each
/// userpart of RFC 8265 §3.5 enforced as UsernameCasePreserved, the
/// spaces between them kept, no space at either end and no colon.
fn enforce_username(name: &str) -> Option<String> {
    if name.is_empty() || name.starts_with(' ') || name.ends_with(' ') {
        return None;
    }
    let mut out = String::new();
    for (i, part) in name.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if !part.is_empty() {
            out.push_str(&UsernameCasePreserved.enforce(part).ok()?);
        }
    }
    (!out.contains(':')).then_some(out)
}

/// The user name and password a client sends: without control
/// characters, the user name without a colon, and with UTF-8 both
/// enforced (UsernameCasePreserved by userpart, OpaqueString).
fn prepare(utf8: bool, user: &str, password: &str) -> Option<(String, String)> {
    if has_control(user) || has_control(password) {
        return None;
    }
    if utf8 {
        let user = enforce_username(user)?;
        Some((user, OpaqueString.enforce(password).ok()?))
    } else if user.contains(':') {
        None
    } else {
        Some((String::from(user), String::from(password)))
    }
}

/// Seeds of `sec_basic_bearer`.
pub(crate) fn sec_basic_bearer_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    // Received credentials, as a field value and as a user-pass.
    for (value, limit) in [
        (&b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="[..], 4096u16),
        (b"Basic dGVzdDoxMjPCow==", 9),
        (b"basic dGVzdDoxMjPCow==", 4),
        (b"Basic dGVzdDoxMjPCow", 4096),
        (b"Basic dGVzdA==", 4096),
        (b"Bearer mF_9.B5f-4.1JqM", 4096),
    ] {
        let mut seed = vec![0];
        seed.extend_from_slice(&limit.to_be_bytes());
        put_short_field(&mut seed, "123\u{a3}".as_bytes());
        seed.extend_from_slice(value);
        seeds.push(seed);
    }
    for user_pass in [
        &b"Aladdin:open sesame"[..],
        "J\u{e4}s\u{f8}n Doe:Secret, or not?".as_bytes(),
        "\u{FF2A}ULIET:pass\u{3000}word".as_bytes(),
        b"a:b:c",
        b"\xe9t\xe9:\xff",
        b"user:\x85",
    ] {
        let mut seed = vec![1];
        seed.extend_from_slice(&4096u16.to_be_bytes());
        put_short_field(&mut seed, b"open sesame");
        seed.extend_from_slice(user_pass);
        seeds.push(seed);
    }
    // Clients.
    for (utf8, realm, user, password, other) in [
        (1u8, "WallyWorld", "Aladdin", "open sesame", "open sesame "),
        (1, "foo", "test", "123\u{a3}", "123\u{a3}"),
        (0, "foo", "test", "123\u{a3}", "123"),
        (1, "r\u{7f}", "J\u{e4}s\u{f8}n  Doe", "Secret", "Secret"),
        (0, "", "a:b", "c", "c"),
        (1, "x", "\u{FF1A}", "p", "p"),
        (1, "x", "\u{212B}ngstr\u{f6}m", "\u{2163}", "IV"),
    ] {
        let mut seed = vec![2, utf8];
        put_short_field(&mut seed, realm.as_bytes());
        put_short_field(&mut seed, user.as_bytes());
        put_short_field(&mut seed, password.as_bytes());
        seed.extend_from_slice(other.as_bytes());
        seeds.push(seed);
    }
    seeds.extend(bearer::seeds());
    // Challenges.
    for value in [
        &br#"Basic realm="foo", charset="UTF-8""#[..],
        br#"Newauth realm="apps", type=1, Basic realm="simple", Bearer realm="example""#,
        br#"Bearer realm="example", error="invalid_token", error_description="The access token expired""#,
        br#"Bearer error="insufficient_scope", scope="openid profile", error_uri="https://e.example/x""#,
        br#"Bearer scope="a  b", Bearer error="", Basic charset=utf-8, Bearer"#,
        b"Bearer abc==, basic realm=\"\xe9\"",
    ] {
        let mut seed = vec![6];
        seed.extend_from_slice(value);
        seeds.push(seed);
    }
    seeds
}

/// Seeds of `sec_digest_auth`.
pub(crate) fn sec_digest_auth_seeds() -> Vec<Vec<u8>> {
    let mut seeds = digest::seeds();
    seeds.extend(exchange::seeds());
    seeds
}

/// Appends a 64-bit time, big-endian.
fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}
