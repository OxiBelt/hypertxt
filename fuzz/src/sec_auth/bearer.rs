//! `Bearer` tokens (RFC 6750, RFC 9700) of `sec_basic_bearer`.

use whitetext_core::Method;
use whitetext_core::StatusCode;
use whitetext_core::auth::{Challenge, Credentials};
use whitetext_core::field;
use whitetext_core::media_type::MediaType;
use whitetext_security::bearer::{
    self, BearerChallenge, BearerToken, Error, ErrorCode, MAX_TOKEN_LEN, TokenSources,
};

use super::text;
use crate::input::{Input, put_field, put_short_field};

const FORM: &[u8] = b"application/x-www-form-urlencoded";

/// Methods whose content has no defined semantics (RFC 9110 §9.3), with
/// which RFC 6750 §2.2 forbids the form body.
const NO_CONTENT: [Method; 5] = [
    Method::GET,
    Method::HEAD,
    Method::DELETE,
    Method::TRACE,
    Method::CONNECT,
];

/// What a token source gives, with the token as a string.
type Found = Result<Option<String>, Error>;

fn found(result: Result<Option<BearerToken>, Error>) -> Found {
    if let Ok(Some(token)) = &result {
        // Every token is a `b64token` within the limit (§2.1).
        assert!(grammar(token.as_str().as_bytes()));
        assert!(token.as_str().len() <= MAX_TOKEN_LEN);
    }
    if let Err(e) = &result {
        check_error_code(*e);
    }
    result.map(|t| t.map(|t| String::from(t.as_str())))
}

/// The `b64token` of RFC 6750 §2.1: `1*( ALPHA / DIGIT / "-" / "." / "_"
/// / "~" / "+" / "/" ) *"="`.
fn grammar(bytes: &[u8]) -> bool {
    let chars = bytes
        .iter()
        .take_while(|&&b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
        .count();
    chars > 0 && bytes[chars..].iter().all(|&b| b == b'=')
}

/// The error codes of §3.1 for each error.
fn check_error_code(e: Error) {
    let expected = match e {
        Error::InvalidToken | Error::TokenTooLong => Some(ErrorCode::InvalidToken),
        Error::DuplicateToken
        | Error::MultipleMethods
        | Error::FormBodyMethod
        | Error::NonAsciiFormBody => Some(ErrorCode::InvalidRequest),
        _ => None,
    };
    assert_eq!(e.error_code(), expected);
}

/// What `BearerToken::new` gives for `token`.
fn expected_token(token: &[u8]) -> Result<(), &'static [Error]> {
    match (token.len() > MAX_TOKEN_LEN, grammar(token)) {
        (false, true) => Ok(()),
        (false, false) => Err(&[Error::InvalidToken]),
        (true, true) => Err(&[Error::TokenTooLong]),
        (true, false) => Err(&[Error::TokenTooLong, Error::InvalidToken]),
    }
}

/// A token, also read as an `Authorization` value: flags, another token,
/// then the bytes.
pub(super) fn token(input: &mut Input<'_>) {
    let flags = input.byte();
    let other = text(input.short_field());
    let bytes = input.rest();
    assert_eq!(bearer::is_b64token(bytes), grammar(bytes));

    if let Ok(credentials) = Credentials::parse(bytes) {
        let result = BearerToken::from_credentials(&credentials);
        if !credentials.scheme_is(bearer::SCHEME) {
            assert_eq!(result.as_ref().unwrap_err(), &Error::NotBearer);
        } else if let Some(token) = credentials.token68() {
            match (expected_token(token.as_bytes()), &result) {
                (Ok(()), Ok(t)) => assert_eq!(t.as_str(), token),
                (Err(allowed), Err(e)) => assert!(allowed.contains(e)),
                (expected, result) => panic!("expected {expected:?}, got {result:?}"),
            }
        } else {
            assert_eq!(result.as_ref().unwrap_err(), &Error::InvalidToken);
        }
        let alone = found(
            TokenSources::new()
                .authorization(Some(&credentials))
                .extract(),
        );
        match result {
            Ok(t) => assert_eq!(alone, Ok(Some(String::from(t.as_str())))),
            Err(Error::NotBearer) => assert_eq!(alone, Ok(None)),
            Err(e) => assert_eq!(alone, Err(e)),
        }
    }

    let Ok(string) = std::str::from_utf8(bytes) else {
        return;
    };
    let result = BearerToken::new(string);
    let token = match (expected_token(bytes), result) {
        (Ok(()), Ok(token)) => token,
        (Err(allowed), Err(e)) => {
            assert!(allowed.contains(&e));
            return;
        }
        (expected, result) => panic!("expected {expected:?}, got {result:?}"),
    };
    assert_eq!(token.as_str(), string);
    assert!(token.ct_eq(string));
    assert_eq!(token.ct_eq(&other), other == string);
    let credentials = token.to_credentials();
    let value = credentials.to_header_value();
    assert!(value.is_sensitive());
    assert_eq!(value.as_bytes(), [b"Bearer ", bytes].concat());
    let received = Credentials::parse(value.as_bytes()).unwrap();
    assert_eq!(received, credentials);
    let back = BearerToken::from_credentials(&received).unwrap();
    assert_eq!(back.as_str(), string);
    sent_in_body(string, flags, &received);
    if flags & 32 != 0 {
        at_limit(string, flags);
    }
}

/// A valid token grown to `MAX_TOKEN_LEN` octets and to one more, its
/// characters repeated before its `=` padding: at the limit every source
/// gives it, past the limit every source fails with `TokenTooLong`, and
/// a form body with `GET` still with `FormBodyMethod` (§2.2).
fn at_limit(token: &str, flags: u8) {
    let chars = token.trim_end_matches('=');
    let padding = &token[chars.len()..];
    for len in [MAX_TOKEN_LEN, MAX_TOKEN_LEN + 1] {
        let mut long: String = chars.chars().cycle().take(len - padding.len()).collect();
        long.push_str(padding);
        assert_eq!(long.len(), len);
        assert!(grammar(long.as_bytes()));
        let expected: Found = if len <= MAX_TOKEN_LEN {
            Ok(Some(long.clone()))
        } else {
            Err(Error::TokenTooLong)
        };
        assert_eq!(found(BearerToken::new(long.as_str()).map(Some)), expected);
        let value = [b"Bearer ", long.as_bytes()].concat();
        let credentials = Credentials::parse(&value).unwrap();
        let result = BearerToken::from_credentials(&credentials).map(Some);
        assert_eq!(found(result), expected);
        let sources = TokenSources::new().authorization(Some(&credentials));
        assert_eq!(found(sources.extract()), expected);

        let mut body = b"access_token=".to_vec();
        body.extend_from_slice(&form_encode(&long, flags & 4 != 0, flags & 8 != 0));
        assert_eq!(form_token(&body), expected);
        let result = BearerToken::from_form_body(&Method::POST, FORM, &body);
        assert_eq!(found(result), expected);
        let result = BearerToken::from_form_body(&Method::GET, FORM, &body);
        assert_eq!(found(result), Err(Error::FormBodyMethod));
        let query = TokenSources::new().accept_uri_query(&body).extract();
        assert_eq!(found(query), expected);
    }
}

/// The `access_token` of `application/x-www-form-urlencoded` data, by
/// the form decoding of the WHATWG URL Standard that §2.2 refers to:
/// pairs split at `&`, name and value at the first `=`, `+` a space and
/// `%` with two hexadecimal digits an octet. A second `access_token` is
/// `DuplicateToken`; a value longer than `MAX_TOKEN_LEN` once decoded is
/// `TokenTooLong`, and one that is not a `b64token` `InvalidToken`.
fn form_token(data: &[u8]) -> Found {
    let mut token = None;
    for pair in data.split(|&b| b == b'&') {
        let (name, value) = match pair.iter().position(|&b| b == b'=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (pair, &[][..]),
        };
        if form_decode(name) != b"access_token" {
            continue;
        }
        if token.is_some() {
            return Err(Error::DuplicateToken);
        }
        let value = form_decode(value);
        if value.len() > MAX_TOKEN_LEN {
            return Err(Error::TokenTooLong);
        }
        if !grammar(&value) {
            return Err(Error::InvalidToken);
        }
        token = Some(value.iter().map(|&b| char::from(b)).collect());
    }
    Ok(token)
}

/// Form-decoded octets: `+` is a space, `%` with two hexadecimal digits
/// the octet they give, and any other octet itself.
fn form_decode(input: &[u8]) -> Vec<u8> {
    let hex = |b: Option<&u8>| b.and_then(|&b| char::from(b).to_digit(16));
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&b) = input.get(i) {
        i += 1;
        out.push(match b {
            b'+' => b' ',
            b'%' => match (hex(input.get(i)), hex(input.get(i + 1))) {
                (Some(high), Some(low)) => {
                    i += 2;
                    u8::try_from(high << 4 | low).unwrap()
                }
                _ => b'%',
            },
            b => b,
        });
    }
    out
}

/// Percent-encodes `token` for a form body: `+` and `/` always (§2.2),
/// every octet when `all`, in lowercase hexadecimal when `lower`.
fn form_encode(token: &str, all: bool, lower: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for b in token.bytes() {
        if all || b == b'+' || b == b'/' {
            let hex = if lower {
                format!("%{b:02x}")
            } else {
                format!("%{b:02X}")
            };
            out.extend_from_slice(hex.as_bytes());
        } else {
            out.push(b);
        }
    }
    out
}

/// A valid token sent in a form body and a query (§2.2, §2.3).
fn sent_in_body(token: &str, flags: u8, authorization: &Credentials) {
    let mut body = Vec::new();
    if flags & 1 != 0 {
        body.extend_from_slice(b"grant=x+y&");
    }
    let name: &[u8] = if flags & 2 != 0 {
        b"access%5Ftoken"
    } else {
        b"access_token"
    };
    body.extend_from_slice(name);
    body.push(b'=');
    body.extend_from_slice(&form_encode(token, flags & 4 != 0, flags & 8 != 0));
    if flags & 16 != 0 {
        body.extend_from_slice(b"&state=%zz");
    }
    let expected: Found = Ok(Some(String::from(token)));
    assert_eq!(form_token(&body), expected);
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::OPTIONS] {
        let result = BearerToken::from_form_body(&method, FORM, &body);
        assert_eq!(found(result), expected);
    }
    for method in &NO_CONTENT {
        let result = BearerToken::from_form_body(method, FORM, &body);
        assert_eq!(found(result), Err(Error::FormBodyMethod));
    }
    let text_plain = BearerToken::from_form_body(&Method::POST, b"text/plain", &body);
    assert_eq!(found(text_plain), Ok(None));
    let query = TokenSources::new().accept_uri_query(&body).extract();
    assert_eq!(found(query), expected);
    // Without the opt-in, nothing reads the query.
    assert_eq!(found(TokenSources::new().extract()), Ok(None));

    // More than one method (§2).
    let post = Method::POST;
    let both = TokenSources::new()
        .form_body(&post, FORM, &body)
        .accept_uri_query(&body);
    assert_eq!(found(both.extract()), Err(Error::MultipleMethods));
    let both = TokenSources::new()
        .authorization(Some(authorization))
        .accept_uri_query(&body);
    assert_eq!(found(both.extract()), Err(Error::MultipleMethods));
    let both = TokenSources::new()
        .authorization(Some(authorization))
        .form_body(&post, FORM, &body);
    assert_eq!(found(both.extract()), Err(Error::MultipleMethods));

    // The parameter twice, and a body that is not ASCII.
    let mut twice = body.clone();
    twice.extend_from_slice(b"&access_token=x");
    let result = BearerToken::from_form_body(&post, FORM, &twice);
    assert_eq!(found(result), Err(Error::DuplicateToken));
    let mut non_ascii = body.clone();
    non_ascii.extend_from_slice(b"&name=\xc3\xa9");
    let result = BearerToken::from_form_body(&post, FORM, &non_ascii);
    assert_eq!(found(result), Err(Error::NonAsciiFormBody));
    let query = TokenSources::new().accept_uri_query(&non_ascii).extract();
    assert_eq!(found(query), expected);
}

/// The sources of a request: a method, a content type, an `Authorization`
/// value, a body, then a query.
pub(super) fn sources(input: &mut Input<'_>) {
    let extension = Method::from_bytes(b"BREW").unwrap();
    let methods = [
        Method::GET,
        Method::HEAD,
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::CONNECT,
        Method::OPTIONS,
        Method::TRACE,
        Method::PATCH,
        extension,
    ];
    let method = input.pick(&methods).clone();
    let content_type: &[u8] = match input.choose(3) {
        0 => FORM,
        1 => b"Application/X-WWW-Form-URLencoded; charset=us-ascii",
        _ => input.short_field(),
    };
    let authorization = Credentials::parse(input.short_field()).ok();
    let body = input.field();
    let query = input.rest();

    let is_form =
        MediaType::parse(content_type).is_ok_and(|m| m.is(MediaType::APPLICATION_FORM_URLENCODED));
    // The form body and the query, read by an independent decoder.
    let in_body = form_token(body);
    let query_parser = TokenSources::new().accept_uri_query(body).extract();
    assert_eq!(found(query_parser), in_body);
    let post = found(BearerToken::from_form_body(
        &Method::POST,
        content_type,
        body,
    ));
    let form = found(BearerToken::from_form_body(&method, content_type, body));
    if !is_form {
        assert_eq!(post, Ok(None));
        assert_eq!(form, Ok(None));
    } else if in_body == Ok(None) {
        // A body without `access_token` does not use the method of §2.2.
        assert_eq!(post, Ok(None));
        assert_eq!(form, Ok(None));
    } else {
        let expected = if body.is_ascii() {
            in_body.clone()
        } else {
            Err(Error::NonAsciiFormBody)
        };
        assert_eq!(post, expected);
        if NO_CONTENT.contains(&method) {
            assert_eq!(form, Err(Error::FormBodyMethod));
        } else {
            assert_eq!(form, post);
        }
    }

    let from_authorization = match authorization.as_ref().map(BearerToken::from_credentials) {
        None | Some(Err(Error::NotBearer)) => Ok(None),
        Some(result) => found(result.map(Some)),
    };
    let from_query = found(TokenSources::new().accept_uri_query(query).extract());
    assert_eq!(from_query, form_token(query));
    let sources = TokenSources::new()
        .authorization(authorization.as_ref())
        .form_body(&method, content_type, body);
    let without_query = found(sources.extract());
    combined(&without_query, &[&from_authorization, &form]);
    let all = found(sources.accept_uri_query(query).extract());
    combined(&all, &[&from_authorization, &form, &from_query]);
}

/// The result of several sources: a token only when exactly one gives
/// one and none fails, `MultipleMethods` when more than one gives one,
/// and otherwise an error one of them gave.
fn combined(all: &Found, parts: &[&Found]) {
    let errors: Vec<Error> = parts
        .iter()
        .filter_map(|r| r.as_ref().err().copied())
        .collect();
    let tokens: Vec<&String> = parts
        .iter()
        .filter_map(|r| r.as_ref().ok().and_then(Option::as_ref))
        .collect();
    if errors.is_empty() {
        let expected = match tokens.as_slice() {
            [] => Ok(None),
            [token] => Ok(Some(String::clone(token))),
            _ => Err(Error::MultipleMethods),
        };
        assert_eq!(*all, expected);
    } else {
        match all {
            Err(Error::MultipleMethods) => assert!(tokens.len() > 1),
            Err(e) => assert!(errors.contains(e)),
            Ok(_) => panic!("{all:?} despite {errors:?}"),
        }
    }
}

/// `%x20-21 / %x23-5B / %x5D-7E` (§3).
fn is_error_char(b: u8) -> bool {
    matches!(b, 0x20..=0x21 | 0x23..=0x5b | 0x5d..=0x7e)
}

/// `NQCHAR` (RFC 6749 Appendix A).
fn is_nqchar(b: u8) -> bool {
    b != b' ' && is_error_char(b)
}

/// A `scope` (RFC 6749 §3.3): `NQCHAR` tokens separated by single spaces.
fn is_scope(value: &[u8]) -> bool {
    value
        .split(|&b| b == b' ')
        .all(|t| !t.is_empty() && t.iter().all(|&b| is_nqchar(b)))
}

fn is_error_text(value: &[u8]) -> bool {
    !value.is_empty() && value.iter().all(|&b| is_error_char(b))
}

fn is_error_uri(value: &[u8]) -> bool {
    !value.is_empty() && value.iter().all(|&b| is_nqchar(b))
}

const REGISTERED: [(&str, u16); 3] = [
    ("invalid_request", 400),
    ("invalid_token", 401),
    ("insufficient_scope", 403),
];

/// A challenge built from flags, a realm, a scope, an error code, a
/// description and an error URI.
pub(super) fn challenge(input: &mut Input<'_>) {
    let flags = input.byte();
    let realm = input.short_field();
    let scope = text(input.short_field());
    let code = text(input.short_field());
    let description = text(input.short_field());
    let uri = text(input.rest());

    let mut challenge = BearerChallenge::new();
    if flags & 1 != 0 {
        let result = challenge.clone().with_realm(realm);
        let valid = realm.iter().all(|&b| field::is_quoted_pair_char(b));
        assert_eq!(result.is_ok(), valid);
        challenge = result.unwrap_or(challenge);
    }
    if flags & 2 != 0 {
        let result = challenge.clone().with_scope(scope.as_str());
        assert_eq!(result.is_ok(), is_scope(scope.as_bytes()));
        challenge = result.unwrap_or(challenge);
    }
    if flags & 4 != 0 {
        let registered = REGISTERED.iter().any(|(name, _)| *name == code);
        let new = ErrorCode::new(code.as_str());
        assert_eq!(new.is_ok(), registered || is_error_text(code.as_bytes()));
        assert_eq!(ErrorCode::parse(code.as_bytes()), new);
        if let Ok(new) = &new {
            assert_eq!(new.as_str(), code);
        }
        let error = if flags & 32 != 0 {
            // Built directly, unchecked: `to_challenge` checks it.
            ErrorCode::Other(code.clone())
        } else if let Ok(new) = new {
            new
        } else {
            ErrorCode::InvalidToken
        };
        challenge = challenge.with_error(error);
    }
    if flags & 8 != 0 {
        let result = challenge
            .clone()
            .with_error_description(description.as_str());
        let valid = description.bytes().all(is_error_char);
        assert_eq!(result.is_ok(), valid);
        challenge = result.unwrap_or(challenge);
    }
    if flags & 16 != 0 {
        let result = challenge.clone().with_error_uri(uri.as_str());
        assert_eq!(result.is_ok(), is_error_uri(uri.as_bytes()));
        challenge = result.unwrap_or(challenge);
    }

    let status = challenge.error().map_or(401, |e| {
        let registered = REGISTERED.iter().find(|(name, _)| *name == e.as_str());
        assert_eq!(
            e.status().map(|s| s.as_u16()),
            registered.map(|(_, status)| *status)
        );
        registered.map_or(401, |(_, status)| *status)
    });
    assert_eq!(challenge.status(), StatusCode::from_u16(status).unwrap());
    let scopes: Vec<&str> = challenge.scopes().collect();
    assert_eq!(scopes.join(" "), challenge.scope().unwrap_or(""));

    let empty = challenge == BearerChallenge::new();
    let error_valid = challenge
        .error()
        .is_none_or(|e| is_error_text(e.as_str().as_bytes()));
    match challenge.to_challenge() {
        Ok(built) => {
            assert!(!empty && error_valid);
            let value = built.to_header_value();
            let list = Challenge::parse_list(value.as_bytes()).unwrap();
            assert_eq!(list.len(), 1);
            assert_eq!(BearerChallenge::parse(&list[0]).as_ref(), Ok(&challenge));
            assert_eq!(BearerChallenge::find(&list).as_ref(), Some(&challenge));
        }
        Err(Error::EmptyChallenge) => assert!(empty),
        Err(e) => {
            assert_eq!(e, Error::InvalidChallenge);
            assert!(!error_valid);
        }
    }
}

/// A received challenge: a `Bearer` one with parameters of the
/// characters of §3 reads them and round trips; others are refused.
pub(super) fn parsed_challenge(challenge: &Challenge) {
    let param = |name| challenge.param(name);
    let valid = challenge.scheme_is(bearer::SCHEME)
        && challenge.token68().is_none()
        && param("scope").is_none_or(is_scope)
        && param("error").is_none_or(is_error_text)
        && param("error_description").is_none_or(|v| v.iter().all(|&b| is_error_char(b)))
        && param("error_uri").is_none_or(is_error_uri);
    let result = BearerChallenge::parse(challenge);
    assert_eq!(result.is_ok(), valid);
    let Ok(parsed) = result else {
        assert_eq!(result.unwrap_err(), Error::InvalidChallenge);
        return;
    };
    assert_eq!(parsed.realm(), param("realm"));
    assert_eq!(parsed.scope().map(str::as_bytes), param("scope"));
    assert_eq!(
        parsed.error().map(|e| e.as_str().as_bytes()),
        param("error")
    );
    let description = parsed.error_description().map(str::as_bytes);
    assert_eq!(description, param("error_description"));
    assert_eq!(parsed.error_uri().map(str::as_bytes), param("error_uri"));
    match parsed.to_challenge() {
        Ok(built) => {
            let value = built.to_header_value();
            let list = Challenge::parse_list(value.as_bytes()).unwrap();
            assert_eq!(BearerChallenge::parse(&list[0]), Ok(parsed));
        }
        Err(e) => {
            assert_eq!(e, Error::EmptyChallenge);
            assert_eq!(parsed, BearerChallenge::new());
        }
    }
}

/// `find` gives the first `Bearer` challenge that parses.
pub(super) fn find(list: &[Challenge]) {
    let first = list.iter().find_map(|c| BearerChallenge::parse(c).ok());
    assert_eq!(BearerChallenge::find(list), first);
}

/// Seeds: tokens of RFC 6750, token sources and challenges.
pub(super) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for (flags, token) in [
        (0u8, &b"mF_9.B5f-4.1JqM"[..]),
        (0x1f, b"abc/+=="),
        (0x06, b"A-._~+/9"),
        (0x20, b"mF_9.B5f-4.1JqM"),
        (0x2c, b"a/b+=="),
        (0, b"Bearer mF_9.B5f-4.1JqM"),
        (0, b"bearer a=b"),
        (0, b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
        (0, b"a%2B"),
        (0, b"="),
    ] {
        let mut seed = vec![3, flags];
        put_short_field(&mut seed, b"mF_9.B5f-4.1Jqm");
        seed.extend_from_slice(token);
        seeds.push(seed);
    }
    for (method, content_type, authorization, body, query) in [
        (
            2u8,
            0u8,
            &b""[..],
            &b"access_token=mF_9.B5f-4.1JqM&p=q"[..],
            &b""[..],
        ),
        (0, 0, b"", b"access_token=mF_9.B5f-4.1JqM", b""),
        (2, 1, b"Bearer abc", b"access_token=x", b"access_token=y"),
        (
            9,
            0,
            b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
            b"a=b",
            b"access_token=y",
        ),
        (2, 0, b"", b"access_token=a&access_token=b", b""),
        (3, 0, b"", b"access_token=%2B%2f\xff", b""),
        (2, 0, b"Bearer a=b", b"", b"%61ccess_token=a+b"),
        (8, 2, b"", b"access_token=abc", b"x=y"),
    ] {
        let mut seed = vec![4, method, content_type];
        if content_type == 2 {
            put_short_field(&mut seed, b"application/x-www-form-urlencoded;q=1");
        }
        put_short_field(&mut seed, authorization);
        put_field(&mut seed, body);
        seed.extend_from_slice(query);
        seeds.push(seed);
    }
    for (flags, fields) in [
        (
            0x1fu8,
            [
                "example",
                "openid profile",
                "invalid_token",
                "expired",
                "https://x/y",
            ],
        ),
        (0x04, ["", "", "insufficient_scope", "", ""]),
        (0x24, ["", "", "bad\"code", "", ""]),
        (0x0e, ["", "a  b", "x_y", "\u{e9}", ""]),
        (0x00, ["", "", "", "", ""]),
        (0x11, ["r\u{7f}", "", "", "", "a b"]),
    ] {
        let mut seed = vec![5, flags];
        for field in &fields[..4] {
            put_short_field(&mut seed, field.as_bytes());
        }
        seed.extend_from_slice(fields[4].as_bytes());
        seeds.push(seed);
    }
    seeds
}
