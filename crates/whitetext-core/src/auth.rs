//! The HTTP authentication framework (RFC 9110 §11).
//!
//! A server asks for authentication with challenges in `WWW-Authenticate`
//! (or `Proxy-Authenticate`), and a client answers with credentials in
//! `Authorization` (or `Proxy-Authorization`). Both are an authentication
//! scheme followed by either a `token68` or a list of parameters
//! (§11.1-§11.4). This module parses and writes that framework; each scheme
//! (`Basic`, `Bearer`, `Digest` and others) defines what its token or
//! parameters mean on top of it.
//!
//! ```
//! use whitetext_core::auth::{AuthData, Challenge};
//!
//! let value = br#"Newauth realm="apps", type=1, title="Login to \"apps\"", Basic realm="simple""#;
//! let challenges = Challenge::parse_list(value).unwrap();
//! assert_eq!(challenges.len(), 2);
//! assert!(challenges[1].scheme_is("basic"));
//! assert_eq!(challenges[0].param("title").unwrap(), br#"Login to "apps""#);
//! assert_eq!(challenges[1].realm(), Some(&b"simple"[..]));
//! ```

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::field::{self, Cursor, InvalidField};
use crate::header::HeaderValue;

/// Whether `byte` may appear in a `token68` before its trailing `=`
/// (RFC 9110 §11.2).
const fn is_token68_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
}

/// Whether `bytes` is a `token68`: at least one character of
/// `ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/"`, then any number of
/// `=`.
pub fn is_token68(bytes: &[u8]) -> bool {
    let chars = bytes.iter().take_while(|&&b| is_token68_char(b)).count();
    chars > 0 && bytes[chars..].iter().all(|&b| b == b'=')
}

/// An authentication parameter (RFC 9110 §11.2): a case-insensitive name,
/// kept in lowercase, and a value.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AuthParam {
    name: String,
    value: Vec<u8>,
    quoted: bool,
}

impl AuthParam {
    /// A parameter, if `name` is a token and `value` can be written as a
    /// token or a quoted string. It is written as a token when it is one
    /// and as a quoted string otherwise.
    pub fn new(name: &str, value: impl Into<Vec<u8>>) -> Result<Self, InvalidField> {
        Self::build(name, value.into(), false)
    }

    /// A parameter that is always written as a quoted string, as some
    /// schemes require for some parameters (such as `realm`, §11.5).
    pub fn quoted(name: &str, value: impl Into<Vec<u8>>) -> Result<Self, InvalidField> {
        Self::build(name, value.into(), true)
    }

    fn build(name: &str, value: Vec<u8>, quoted: bool) -> Result<Self, InvalidField> {
        if !field::is_token(name.as_bytes())
            || !value.iter().all(|&b| field::is_quoted_pair_char(b))
        {
            return Err(InvalidField);
        }
        // A value that is not a token can only be written quoted.
        let quoted = quoted || !field::is_token(&value);
        Ok(Self {
            name: name.to_ascii_lowercase(),
            value,
            quoted,
        })
    }

    /// The name, in lowercase.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The value, unescaped if it was a quoted string.
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Whether the value was (or will be) written as a quoted string.
    pub fn is_quoted(&self) -> bool {
        self.quoted
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.name.as_bytes());
        out.push(b'=');
        // The constructors and the parser checked the value.
        let _ = if self.quoted {
            field::write_quoted(&self.value, out)
        } else {
            field::write_token_or_quoted(&self.value, out)
        };
    }
}

impl fmt::Debug for AuthParam {
    /// Shows the name only: parameters of credentials carry secrets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AuthParam({}=<redacted>)", self.name)
    }
}

/// What follows the scheme of a challenge or of credentials.
///
/// The `Debug` output does not show tokens or parameter values, which are
/// secrets in credentials.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub enum AuthData {
    /// Nothing: the scheme alone.
    #[default]
    None,
    /// A `token68`, such as the base64 user and password of `Basic`.
    Token68(String),
    /// Parameters, at most one of each name (§11.2).
    Params(Vec<AuthParam>),
}

impl fmt::Debug for AuthData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Token68(_) => f.write_str("Token68(<redacted>)"),
            Self::Params(params) => f.debug_tuple("Params").field(params).finish(),
        }
    }
}

/// The scheme and data shared by challenges and credentials.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Auth {
    scheme: String,
    data: AuthData,
}

impl Auth {
    fn new(scheme: &str, mut data: AuthData) -> Result<Self, InvalidField> {
        if !field::is_token(scheme.as_bytes()) {
            return Err(InvalidField);
        }
        if matches!(&data, AuthData::Params(params) if params.is_empty()) {
            // No parameters is written, and parsed back, as no data.
            data = AuthData::None;
        }
        match &data {
            AuthData::Token68(token) if !is_token68(token.as_bytes()) => return Err(InvalidField),
            AuthData::Params(params) if has_duplicates(params) => return Err(InvalidField),
            _ => {}
        }
        Ok(Self {
            scheme: String::from(scheme),
            data,
        })
    }

    fn header_value(&self) -> HeaderValue {
        // Tokens, token68 and checked parameter values hold no NUL, CR or
        // LF.
        let mut out = Vec::new();
        self.write_to(&mut out);
        HeaderValue::from_vec(out).unwrap_or_else(|_| HeaderValue::from_static(""))
    }

    fn param(&self, name: &str) -> Option<&[u8]> {
        match &self.data {
            AuthData::Params(params) => params
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case(name))
                .map(|p| p.value.as_slice()),
            _ => None,
        }
    }

    /// Parses `auth-scheme [ 1*SP ( token68 / #auth-param ) ]` at the cursor.
    /// With `in_list`, the data ends at a comma that starts the next
    /// challenge; otherwise it runs to the end.
    fn parse(cursor: &mut Cursor<'_>, in_list: bool) -> Result<Self, InvalidField> {
        let scheme = cursor.token().ok_or(InvalidField)?;
        let spaces = cursor.rest().iter().take_while(|&&b| b == b' ').count();
        let after_scheme = cursor.clone();
        cursor.skip_ows();
        let at_end = |c: &Cursor<'_>| {
            let mut c = c.clone();
            c.skip_ows();
            c.is_empty() || c.peek() == Some(b',')
        };
        if spaces == 0 || at_end(&after_scheme) {
            *cursor = after_scheme;
            return Self::new(scheme, AuthData::None);
        }
        // Parameters first: `a=b` is also a token68 prefix, but a token68
        // is never followed by `=` and a value.
        if let Some(param) = parse_param(cursor)? {
            let mut params = alloc::vec![param];
            loop {
                let before = cursor.clone();
                if !cursor.list_separator() {
                    break;
                }
                if cursor.is_empty() {
                    break;
                }
                // After a comma: another parameter of this challenge, or
                // (in a list) the scheme of the next one.
                match parse_param(cursor)? {
                    Some(param) => params.push(param),
                    None if in_list => {
                        *cursor = before;
                        break;
                    }
                    None => return Err(InvalidField),
                }
            }
            // `new` refuses repeated parameter names.
            return Self::new(scheme, AuthData::Params(params));
        }
        let rest = cursor.rest();
        let len = rest.iter().take_while(|&&b| is_token68_char(b)).count();
        let len = len + rest[len..].iter().take_while(|&&b| b == b'=').count();
        let token = &rest[..len];
        if !is_token68(token) {
            return Err(InvalidField);
        }
        for &b in token {
            cursor.eat(b);
        }
        if !at_end(cursor) {
            return Err(InvalidField);
        }
        let token = core::str::from_utf8(token).map_err(|_| InvalidField)?;
        Self::new(scheme, AuthData::Token68(String::from(token)))
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.scheme.as_bytes());
        match &self.data {
            AuthData::None => {}
            AuthData::Token68(token) => {
                out.push(b' ');
                out.extend_from_slice(token.as_bytes());
            }
            AuthData::Params(params) => {
                for (i, param) in params.iter().enumerate() {
                    out.extend_from_slice(if i == 0 { b" " } else { b", " });
                    param.write_to(out);
                }
            }
        }
    }
}

/// Parses `token BWS "=" BWS ( token / quoted-string )` at the cursor, or
/// returns `Ok(None)`, consuming nothing, if the cursor is not at a
/// parameter (no `=` after the token).
fn parse_param(cursor: &mut Cursor<'_>) -> Result<Option<AuthParam>, InvalidField> {
    let start = cursor.clone();
    let Some(name) = cursor.token() else {
        return Ok(None);
    };
    cursor.skip_ows();
    if !cursor.eat(b'=') {
        *cursor = start;
        return Ok(None);
    }
    cursor.skip_ows();
    let quoted = cursor.peek() == Some(b'"');
    let Some(value) = cursor.token_or_quoted()? else {
        // `name=` with no value: a token68 that ends in `=`, if anything.
        *cursor = start;
        return Ok(None);
    };
    Ok(Some(AuthParam {
        name: name.to_ascii_lowercase(),
        value: value.into_owned(),
        quoted,
    }))
}

/// Whether a (lowercase) parameter name repeats, in O(n log n) so that a
/// hostile field with thousands of parameters stays cheap.
fn has_duplicates(params: &[AuthParam]) -> bool {
    let mut names: Vec<&str> = params.iter().map(|p| p.name.as_str()).collect();
    names.sort_unstable();
    names.windows(2).any(|pair| pair[0] == pair[1])
}

macro_rules! auth_type {
    ($(#[$doc:meta])* $ty:ident, $what:literal) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $ty(Auth);

        impl $ty {
            #[doc = concat!("A ", $what, " with `scheme` and `data`.")]
            ///
            /// Returns an error if the scheme is not a token, a `token68`
            /// is malformed, or a parameter name repeats.
            pub fn new(scheme: &str, data: AuthData) -> Result<Self, InvalidField> {
                Auth::new(scheme, data).map(Self)
            }

            /// The authentication scheme, as sent. Schemes are
            /// case-insensitive: compare with [`scheme_is`](Self::scheme_is).
            pub fn scheme(&self) -> &str {
                &self.0.scheme
            }

            /// Whether the scheme is `scheme`, without regard to case.
            pub fn scheme_is(&self, scheme: &str) -> bool {
                self.0.scheme.eq_ignore_ascii_case(scheme)
            }

            /// What follows the scheme.
            pub fn data(&self) -> &AuthData {
                &self.0.data
            }

            /// The `token68`, if the data is one.
            pub fn token68(&self) -> Option<&str> {
                match &self.0.data {
                    AuthData::Token68(token) => Some(token),
                    _ => None,
                }
            }

            /// The value of the parameter named `name` (without regard to
            /// case), if the data holds parameters.
            pub fn param(&self, name: &str) -> Option<&[u8]> {
                self.0.param(name)
            }

            /// The `realm` parameter (§11.5).
            pub fn realm(&self) -> Option<&[u8]> {
                self.param("realm")
            }

        }

    };
}

auth_type! {
    /// A challenge (RFC 9110 §11.3), as sent in `WWW-Authenticate` and
    /// `Proxy-Authenticate`.
    Challenge, "challenge"
}

impl Challenge {
    /// The challenge as a field value.
    pub fn to_header_value(&self) -> HeaderValue {
        self.0.header_value()
    }
}

auth_type! {
    /// Credentials (RFC 9110 §11.4), as sent in `Authorization` and
    /// `Proxy-Authorization`.
    ///
    /// Credentials are secrets: their `Debug` output shows only the scheme,
    /// and [`to_header_value`](Self::to_header_value) marks the value
    /// sensitive, so that HTTP/2 never indexes it.
    Credentials, "credentials"
}

/// Challenges are not secret: their `Debug` output shows the parameters
/// in full, unlike that of [`AuthParam`] and [`Credentials`].
impl fmt::Debug for Challenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = Vec::new();
        self.0.write_to(&mut out);
        write!(f, "Challenge({})", out.escape_ascii())
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Credentials({} <redacted>)", self.0.scheme)
    }
}

impl Challenge {
    /// Parses a `WWW-Authenticate` or `Proxy-Authenticate` value: a
    /// comma-separated list of challenges (§11.6.1). Empty elements are
    /// skipped; a field line with no challenge gives an empty list.
    ///
    /// A field can appear on several lines; callers parse each line and
    /// join the lists.
    pub fn parse_list(bytes: &[u8]) -> Result<Vec<Self>, InvalidField> {
        let mut cursor = Cursor::new(field::trim_ows(bytes));
        let mut challenges = Vec::new();
        loop {
            cursor.list_separator();
            if cursor.is_empty() {
                return Ok(challenges);
            }
            challenges.push(Self(Auth::parse(&mut cursor, true)?));
            cursor.skip_ows();
            if !cursor.is_empty() && cursor.peek() != Some(b',') {
                return Err(InvalidField);
            }
        }
    }
}

impl Credentials {
    /// Parses an `Authorization` or `Proxy-Authorization` value (§11.6.2).
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidField> {
        let mut cursor = Cursor::new(field::trim_ows(bytes));
        let credentials = Auth::parse(&mut cursor, false)?;
        if !cursor.is_empty() {
            return Err(InvalidField);
        }
        Ok(Self(credentials))
    }

    /// The credentials as a field value, marked sensitive so that HTTP/2
    /// never indexes it.
    pub fn to_header_value(&self) -> HeaderValue {
        let mut value = self.0.header_value();
        value.set_sensitive(true);
        value
    }
}

/// Parses an `Authentication-Info` or `Proxy-Authentication-Info` value: a
/// list of parameters (§11.6.3), at most one of each name.
pub fn parse_params(bytes: &[u8]) -> Result<Vec<AuthParam>, InvalidField> {
    let mut cursor = Cursor::new(field::trim_ows(bytes));
    let mut params = Vec::new();
    loop {
        cursor.list_separator();
        if cursor.is_empty() {
            break;
        }
        params.push(parse_param(&mut cursor)?.ok_or(InvalidField)?);
        cursor.skip_ows();
        if !cursor.is_empty() && cursor.peek() != Some(b',') {
            return Err(InvalidField);
        }
    }
    if has_duplicates(&params) {
        return Err(InvalidField);
    }
    Ok(params)
}

/// Writes parameters as an `Authentication-Info` value.
pub fn params_to_header_value(params: &[AuthParam]) -> Result<HeaderValue, InvalidField> {
    if has_duplicates(params) {
        return Err(InvalidField);
    }
    let mut out = Vec::new();
    for (i, param) in params.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b", ");
        }
        param.write_to(&mut out);
    }
    HeaderValue::from_vec(out).map_err(|_| InvalidField)
}

#[cfg(test)]
#[path = "auth_tests.rs"]
mod tests;
