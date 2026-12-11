//! `core_auth`: the authentication framework of `hypertxt_core::auth`
//! (RFC 9110 §11).
//!
//! The whole input is parsed as a challenge list, as credentials and as
//! `Authentication-Info` parameters. What parses writes a field value that
//! parses to equal values, schemes are tokens, parameter names are unique
//! lowercase tokens, and `token68` data is a `token68`.

use hypertxt_core::auth::{self, AuthData, Challenge, Credentials};
use hypertxt_core::field;

/// The `core_auth` fuzz target.
pub fn core_auth(data: &[u8]) {
    if let Ok(challenges) = Challenge::parse_list(data) {
        let mut joined = Vec::new();
        for challenge in &challenges {
            check(challenge.scheme(), challenge.data());
            let value = challenge.to_header_value();
            let again = Challenge::parse_list(value.as_bytes()).unwrap();
            assert_eq!(again.as_slice(), std::slice::from_ref(challenge));
            joined.extend_from_slice(value.as_bytes());
            joined.extend_from_slice(b", ");
        }
        assert_eq!(Challenge::parse_list(&joined).unwrap(), challenges);
    }
    if let Ok(credentials) = Credentials::parse(data) {
        check(credentials.scheme(), credentials.data());
        let value = credentials.to_sensitive_header_value();
        assert!(value.is_sensitive());
        assert_eq!(Credentials::parse(value.as_bytes()), Ok(credentials));
    }
    if let Ok(params) = auth::parse_params(data) {
        let value = auth::params_to_header_value(&params).unwrap();
        assert_eq!(auth::parse_params(value.as_bytes()), Ok(params));
    }
}

fn check(scheme: &str, data: &AuthData) {
    assert!(field::is_token(scheme.as_bytes()));
    match data {
        AuthData::None => {}
        AuthData::Token68(token) => assert!(auth::is_token68(token.as_bytes())),
        AuthData::Params(params) => {
            assert!(!params.is_empty());
            for (i, param) in params.iter().enumerate() {
                assert!(field::is_token(param.name().as_bytes()));
                assert!(!param.name().bytes().any(|b| b.is_ascii_uppercase()));
                assert!(params[..i].iter().all(|p| p.name() != param.name()));
            }
        }
    }
}
