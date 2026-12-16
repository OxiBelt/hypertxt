//! Tests of `Bearer` tokens, with the examples of RFC 6750.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::auth::{AuthData, Challenge, Credentials};
use whitetext_core::{Method, StatusCode};

use super::*;

const FORM: &[u8] = b"application/x-www-form-urlencoded";
const POST: Method = Method::POST;

fn challenge(value: &[u8]) -> Challenge {
    let mut list = Challenge::parse_list(value).unwrap();
    assert_eq!(list.len(), 1);
    list.remove(0)
}

#[test]
fn b64token_syntax() {
    // RFC 6750 §2.1.
    for ok in ["mF_9.B5f-4.1JqM", "a", "a=", "a==", "A-._~+/9", "abc/+=="] {
        assert!(is_b64token(ok.as_bytes()), "{ok}");
        assert!(BearerToken::new(ok).is_ok(), "{ok}");
    }
    for bad in [
        "", "=", "a=b", "a b", "a,b", "a\"", "\u{e9}", "a%2B", "a;", " a",
    ] {
        assert!(!is_b64token(bad.as_bytes()), "{bad}");
        assert_eq!(BearerToken::new(bad).unwrap_err(), Error::InvalidToken);
    }
    let long = "a".repeat(MAX_TOKEN_LEN);
    assert!(BearerToken::new(long.clone()).is_ok());
    assert_eq!(
        BearerToken::new(long + "a").unwrap_err(),
        Error::TokenTooLong
    );
}

#[test]
fn rfc6750_section_2_1_authorization_field() {
    let token = BearerToken::new("mF_9.B5f-4.1JqM").unwrap();
    let credentials = token.to_credentials();
    assert_eq!(credentials.to_header_value(), "Bearer mF_9.B5f-4.1JqM");
    assert!(credentials.to_header_value().is_sensitive());

    let received = Credentials::parse(b"Bearer mF_9.B5f-4.1JqM").unwrap();
    let token = BearerToken::from_credentials(&received).unwrap();
    assert_eq!(token.as_str(), "mF_9.B5f-4.1JqM");
    assert!(token.ct_eq("mF_9.B5f-4.1JqM"));
    assert!(!token.ct_eq("mF_9.B5f-4.1Jqm"));
    let received = Credentials::parse(b"bearer mF_9.B5f-4.1JqM").unwrap();
    assert!(BearerToken::from_credentials(&received).is_ok());
}

#[test]
fn credentials_of_another_shape() {
    let basic = Credentials::parse(b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==").unwrap();
    assert_eq!(
        BearerToken::from_credentials(&basic).unwrap_err(),
        Error::NotBearer
    );
    let params = Credentials::parse(b"Bearer a=b").unwrap();
    assert_eq!(
        BearerToken::from_credentials(&params).unwrap_err(),
        Error::InvalidToken
    );
    let none = Credentials::new("Bearer", AuthData::None).unwrap();
    assert_eq!(
        BearerToken::from_credentials(&none).unwrap_err(),
        Error::InvalidToken
    );
}

#[test]
fn rfc6750_section_2_2_form_body() {
    let token =
        BearerToken::from_form_body(&Method::POST, FORM, b"access_token=mF_9.B5f-4.1JqM").unwrap();
    assert_eq!(token.unwrap().as_str(), "mF_9.B5f-4.1JqM");
    // Other parameters, separated by `&`.
    let token =
        BearerToken::from_form_body(&Method::POST, FORM, b"a=1&&access_token=mF_9.B5f-4.1JqM&b")
            .unwrap();
    assert_eq!(token.unwrap().as_str(), "mF_9.B5f-4.1JqM");
    // Parameters on the content type and case do not matter.
    let ct = b"Application/X-WWW-Form-URLEncoded; charset=US-ASCII";
    assert!(
        BearerToken::from_form_body(&Method::POST, ct, b"access_token=x")
            .unwrap()
            .is_some()
    );
    // Percent-encoding, of the name and of `+`, `/` and `=`.
    let token =
        BearerToken::from_form_body(&Method::POST, FORM, b"access%5Ftoken=a%2Bb%2fc%3D").unwrap();
    assert_eq!(token.unwrap().as_str(), "a+b/c=");
}

#[test]
fn form_body_without_a_token() {
    for (ct, body) in [
        (FORM, &b""[..]),
        (FORM, b"access_tokens=x"),
        (FORM, b"xaccess_token=x"),
        (FORM, b"ACCESS_TOKEN=x"),
        (&b"multipart/form-data; boundary=x"[..], b"access_token=x"),
        (b"application/json", b"access_token=x"),
        (b"not a media type", b"access_token=x"),
    ] {
        assert!(
            BearerToken::from_form_body(&Method::POST, ct, body)
                .unwrap()
                .is_none(),
            "{body:?}"
        );
    }
}

#[test]
fn form_body_with_a_bad_token() {
    // `+` decodes to a space, which a b64token cannot hold.
    assert_eq!(
        BearerToken::from_form_body(&Method::POST, FORM, b"access_token=a+b").unwrap_err(),
        Error::InvalidToken
    );
    for body in [
        &b"access_token="[..],
        b"access_token",
        b"access_token=%zz",
        b"access_token=%C3%A9",
        b"access_token=a%00",
    ] {
        assert_eq!(
            BearerToken::from_form_body(&Method::POST, FORM, body).unwrap_err(),
            Error::InvalidToken,
            "{body:?}"
        );
    }
    assert_eq!(
        BearerToken::from_form_body(&Method::POST, FORM, b"access_token=a&access_token=a")
            .unwrap_err(),
        Error::DuplicateToken
    );
    assert_eq!(
        BearerToken::from_form_body(&Method::POST, FORM, b"access_token=a&access%5ftoken=b")
            .unwrap_err(),
        Error::DuplicateToken
    );
    let mut body = Vec::from(&b"access_token="[..]);
    body.extend(core::iter::repeat_n(b'a', MAX_TOKEN_LEN + 1));
    assert_eq!(
        BearerToken::from_form_body(&Method::POST, FORM, &body).unwrap_err(),
        Error::TokenTooLong
    );
    body.pop();
    assert!(
        BearerToken::from_form_body(&Method::POST, FORM, &body)
            .unwrap()
            .is_some()
    );
    // A long name is skipped without decoding it.
    let mut body: Vec<u8> = core::iter::repeat_n(b'%', 1000).collect();
    body.extend_from_slice(b"=1&access_token=a");
    let token = BearerToken::from_form_body(&Method::POST, FORM, &body).unwrap();
    assert_eq!(token.unwrap().as_str(), "a");
}

#[test]
fn rfc6750_section_2_2_form_body_rules() {
    let body = b"access_token=mF_9.B5f-4.1JqM";
    // The method MUST give the content defined semantics: not `GET`,
    // `HEAD`, `DELETE`, `TRACE` or `CONNECT` (RFC 9110 §9.3).
    for method in [
        Method::GET,
        Method::HEAD,
        Method::DELETE,
        Method::TRACE,
        Method::CONNECT,
    ] {
        let e = BearerToken::from_form_body(&method, FORM, body).unwrap_err();
        assert_eq!(e, Error::FormBodyMethod, "{method:?}");
        assert_eq!(e.error_code(), Some(ErrorCode::InvalidRequest));
    }
    // Even with a malformed or repeated token.
    for body in [&b"access_token=a+b"[..], b"access_token=a&access_token=b"] {
        assert_eq!(
            BearerToken::from_form_body(&Method::GET, FORM, body).unwrap_err(),
            Error::FormBodyMethod
        );
    }
    // A `GET` body without a token is not this method.
    assert!(
        BearerToken::from_form_body(&Method::GET, FORM, b"a=1")
            .unwrap()
            .is_none()
    );
    // Methods whose content has defined semantics, and extension
    // methods.
    let extension = Method::from_bytes(b"PROPFIND").unwrap();
    for method in [Method::POST, Method::PUT, Method::PATCH, extension] {
        assert!(
            BearerToken::from_form_body(&method, FORM, body)
                .unwrap()
                .is_some()
        );
    }
    // The body MUST be ASCII, wherever the other octets are.
    for body in [
        "access_token=a&name=\u{e9}".as_bytes(),
        "n\u{e9}=1&access_token=a".as_bytes(),
        b"access_token=a&x=\xff",
    ] {
        let e = BearerToken::from_form_body(&POST, FORM, body).unwrap_err();
        assert_eq!(e, Error::NonAsciiFormBody, "{body:?}");
        assert_eq!(e.error_code(), Some(ErrorCode::InvalidRequest));
    }
    // Percent-encoded octets are ASCII; a body without a token is not
    // this method either.
    assert!(
        BearerToken::from_form_body(&POST, FORM, b"access_token=a&name=%C3%A9")
            .unwrap()
            .is_some()
    );
    assert!(
        BearerToken::from_form_body(&POST, FORM, "name=\u{e9}".as_bytes())
            .unwrap()
            .is_none()
    );
    // Through the sources.
    let e = TokenSources::new()
        .form_body(&Method::GET, FORM, body)
        .extract()
        .unwrap_err();
    assert_eq!(e, Error::FormBodyMethod);
}

#[test]
fn rfc6750_section_2_3_query_only_by_opt_in() {
    let query = b"access_token=mF_9.B5f-4.1JqM&p=q";
    let token = TokenSources::new()
        .accept_uri_query(query)
        .extract()
        .unwrap();
    assert_eq!(token.unwrap().as_str(), "mF_9.B5f-4.1JqM");
    assert!(TokenSources::new().extract().unwrap().is_none());
}

#[test]
fn extract_refuses_more_than_one_method() {
    let header = Credentials::parse(b"Bearer abc").unwrap();
    let basic = Credentials::parse(b"Basic YTpi").unwrap();
    let body = b"access_token=def";
    let query = b"access_token=ghi";

    let only_header = TokenSources::new().authorization(Some(&header));
    assert_eq!(only_header.extract().unwrap().unwrap().as_str(), "abc");
    for sources in [
        only_header.form_body(&POST, FORM, body),
        only_header.accept_uri_query(query),
        TokenSources::new()
            .form_body(&POST, FORM, body)
            .accept_uri_query(query),
    ] {
        let e = sources.extract().unwrap_err();
        assert_eq!(e, Error::MultipleMethods);
        assert_eq!(e.error_code(), Some(ErrorCode::InvalidRequest));
    }
    // Another scheme carries no bearer token.
    let token = TokenSources::new()
        .authorization(Some(&basic))
        .form_body(&POST, FORM, body)
        .extract()
        .unwrap();
    assert_eq!(token.unwrap().as_str(), "def");
    // A body that is not form-encoded carries none either.
    let token = only_header
        .form_body(&POST, b"text/plain", body)
        .extract()
        .unwrap();
    assert_eq!(token.unwrap().as_str(), "abc");
    // Malformed tokens.
    let bad = Credentials::parse(b"Bearer a=b").unwrap();
    let e = TokenSources::new()
        .authorization(Some(&bad))
        .extract()
        .unwrap_err();
    assert_eq!(e.error_code(), Some(ErrorCode::InvalidToken));
    let e = TokenSources::new()
        .accept_uri_query(b"access_token=a&access_token=b")
        .extract()
        .unwrap_err();
    assert_eq!(e, Error::DuplicateToken);
    assert_eq!(e.error_code(), Some(ErrorCode::InvalidRequest));
}

#[test]
fn rfc6750_section_3_challenges() {
    // RFC 6750 §3 and §3.1: a request without authentication.
    let value = br#"Bearer realm="example""#;
    let parsed = BearerChallenge::parse(&challenge(value)).unwrap();
    assert_eq!(parsed.realm(), Some(&b"example"[..]));
    assert_eq!(parsed.error(), None);
    assert_eq!(parsed.status(), StatusCode::UNAUTHORIZED);
    let built = BearerChallenge::new().with_realm("example").unwrap();
    assert_eq!(built, parsed);
    assert_eq!(
        built.to_challenge().unwrap().to_header_value().as_bytes(),
        value
    );

    // RFC 6750 §3: an expired token.
    let value = br#"Bearer realm="example", error="invalid_token", error_description="The access token expired""#;
    let parsed = BearerChallenge::parse(&challenge(value)).unwrap();
    assert_eq!(parsed.error(), Some(&ErrorCode::InvalidToken));
    assert_eq!(parsed.error_description(), Some("The access token expired"));
    assert_eq!(parsed.status(), StatusCode::UNAUTHORIZED);
    let built = BearerChallenge::new()
        .with_realm("example")
        .unwrap()
        .with_error(ErrorCode::InvalidToken)
        .with_error_description("The access token expired")
        .unwrap();
    assert_eq!(built, parsed);
    assert_eq!(
        built.to_challenge().unwrap().to_header_value().as_bytes(),
        value
    );
}

#[test]
fn rfc6750_section_3_scope_examples() {
    for scope in [
        "openid profile email",
        "urn:example:channel=HBO&urn:example:rating=G,PG-13",
    ] {
        let built = BearerChallenge::new()
            .with_error(ErrorCode::InsufficientScope)
            .with_scope(scope)
            .unwrap();
        assert_eq!(built.status(), StatusCode::FORBIDDEN);
        let value = built.to_challenge().unwrap().to_header_value();
        assert_eq!(
            value,
            format!(r#"Bearer scope="{scope}", error="insufficient_scope""#).as_str()
        );
        let parsed = BearerChallenge::parse(&challenge(value.as_bytes())).unwrap();
        assert_eq!(parsed, built);
    }
    let parsed = BearerChallenge::new()
        .with_scope("openid profile email")
        .unwrap();
    assert_eq!(
        parsed.scopes().collect::<Vec<_>>(),
        ["openid", "profile", "email"]
    );
    assert_eq!(BearerChallenge::new().scopes().count(), 0);
}

#[test]
fn error_codes_and_statuses() {
    for (code, text, status) in [
        (ErrorCode::InvalidRequest, "invalid_request", 400),
        (ErrorCode::InvalidToken, "invalid_token", 401),
        (ErrorCode::InsufficientScope, "insufficient_scope", 403),
    ] {
        assert_eq!(code.as_str(), text);
        assert_eq!(ErrorCode::parse(text.as_bytes()).unwrap(), code);
        assert_eq!(code.status().unwrap().as_u16(), status);
        let c = BearerChallenge::new().with_error(code);
        assert_eq!(c.status().as_u16(), status);
    }
    // An `Other` that names a registered code is that code.
    for (code, text) in [
        (ErrorCode::InvalidRequest, "invalid_request"),
        (ErrorCode::InvalidToken, "invalid_token"),
        (ErrorCode::InsufficientScope, "insufficient_scope"),
    ] {
        let other = ErrorCode::Other(String::from(text));
        assert_eq!(other, code);
        assert_eq!(other.status(), code.status());
        assert!(matches!(ErrorCode::new(text).unwrap(), c if c == code));
        let challenge = BearerChallenge::new().with_error(other);
        assert!(!matches!(challenge.error(), Some(ErrorCode::Other(_))));
        assert_eq!(challenge.status(), code.status().unwrap());
    }
    assert!(matches!(
        ErrorCode::new("invalid_token").unwrap(),
        ErrorCode::InvalidToken
    ));
    assert!(matches!(
        ErrorCode::parse(b"invalid_token").unwrap(),
        ErrorCode::InvalidToken
    ));
    assert_eq!(
        ErrorCode::new("use_dpop_nonce").unwrap(),
        ErrorCode::Other(String::from("use_dpop_nonce"))
    );
    assert_ne!(ErrorCode::InvalidToken, ErrorCode::InvalidRequest);
    for bad in ["", "a\"b", "a\\b", "\u{e9}"] {
        assert_eq!(ErrorCode::new(bad).unwrap_err(), Error::InvalidChallenge);
    }
    let other = ErrorCode::parse(b"use_dpop_nonce").unwrap();
    assert_eq!(other, ErrorCode::Other(String::from("use_dpop_nonce")));
    assert_eq!(other.status(), None);
    assert_eq!(
        BearerChallenge::new().with_error(other).status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(ErrorCode::parse(b"").is_err());
    assert!(ErrorCode::parse(b"a\"b").is_err());
    assert!(ErrorCode::parse(b"a\\b").is_err());
    let bad = BearerChallenge::new().with_error(ErrorCode::Other(String::from("a\\b")));
    assert_eq!(bad.to_challenge().unwrap_err(), Error::InvalidChallenge);
}

#[test]
fn character_restrictions_of_section_3() {
    // scope: NQCHARs, single spaces between scope tokens.
    for bad in ["", " a", "a ", "a  b", "a\"b", "a\\b", "a\tb", "\u{e9}"] {
        assert_eq!(
            BearerChallenge::new().with_scope(bad).unwrap_err(),
            Error::InvalidChallenge,
            "{bad:?}"
        );
    }
    // error_description: spaces allowed, `"` and `\` not.
    assert!(
        BearerChallenge::new()
            .with_error_description(" a b ")
            .is_ok()
    );
    for bad in ["a\"b", "a\\b", "a\tb", "\u{e9}", "a\u{7f}"] {
        assert_eq!(
            BearerChallenge::new()
                .with_error_description(bad)
                .unwrap_err(),
            Error::InvalidChallenge,
            "{bad:?}"
        );
    }
    // error_uri: no spaces.
    let ok = BearerChallenge::new()
        .with_error_uri("https://server.example.com/error?x=1#y")
        .unwrap();
    assert_eq!(
        ok.to_challenge().unwrap().to_header_value(),
        r#"Bearer error_uri="https://server.example.com/error?x=1#y""#
    );
    for bad in ["", "a b", "a\"b", "a\\b"] {
        assert_eq!(
            BearerChallenge::new().with_error_uri(bad).unwrap_err(),
            Error::InvalidChallenge,
            "{bad:?}"
        );
    }
    assert!(BearerChallenge::new().with_realm("a\nb").is_err());
    // The same rules when parsing.
    for bad in [
        &br#"Bearer scope="a  b""#[..],
        br#"Bearer error="a\\b""#,
        b"Bearer error_description=\"caf\xc3\xa9\"",
        br#"Bearer error_uri="a b""#,
        br#"Bearer error_uri="""#,
        br#"Bearer error="""#,
    ] {
        assert_eq!(
            BearerChallenge::parse(&challenge(bad)).unwrap_err(),
            Error::InvalidChallenge,
            "{}",
            bad.escape_ascii()
        );
    }
}

#[test]
fn parse_tolerates_extensions_and_bare_scheme() {
    let c = BearerChallenge::parse(&challenge(b"Bearer foo=bar, realm=x")).unwrap();
    assert_eq!(c.realm(), Some(&b"x"[..]));
    let c = BearerChallenge::parse(&challenge(b"Bearer")).unwrap();
    assert_eq!(c, BearerChallenge::new());
    assert_eq!(c.to_challenge().unwrap_err(), Error::EmptyChallenge);
    assert_eq!(
        BearerChallenge::parse(&challenge(b"Bearer abc==")).unwrap_err(),
        Error::InvalidChallenge
    );
    assert_eq!(
        BearerChallenge::parse(&challenge(br#"Basic realm="x""#)).unwrap_err(),
        Error::InvalidChallenge
    );
    let list = Challenge::parse_list(br#"Basic realm="x", Bearer realm="y""#).unwrap();
    assert_eq!(
        BearerChallenge::find(&list).unwrap().realm(),
        Some(&b"y"[..])
    );
}

#[test]
fn tokens_stay_out_of_debug() {
    let token = BearerToken::new("mF_9.B5f-4.1JqM").unwrap();
    let credentials = token.to_credentials();
    let sources = TokenSources::new().authorization(Some(&credentials));
    let shown = format!("{token:?} {credentials:?} {sources:?}");
    assert!(!shown.contains("mF_9"), "{shown}");
}
