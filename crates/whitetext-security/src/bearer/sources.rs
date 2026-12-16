//! Where a resource server finds the token of a request (RFC 6750 §2).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use whitetext_core::Method;
use whitetext_core::auth::Credentials;
use whitetext_core::media_type::MediaType;
use zeroize::Zeroizing;

use super::{BearerToken, Error, MAX_TOKEN_LEN};

/// The parameter name of the form body and query methods (§2.2, §2.3).
const ACCESS_TOKEN: &[u8] = b"access_token";

/// The parts of a request that a resource server reads a token from, as
/// the server accepts them (RFC 6750 §2).
///
/// The `Authorization` field (§2.1) is always read when given. The form
/// body (§2.2) is read only when given with
/// [`form_body`](Self::form_body), and refused with a method whose
/// content has no defined semantics, such as `GET`. The URI
/// query (§2.3) is read only when given with
/// [`accept_uri_query`](Self::accept_uri_query): RFC 9700 §4.3.2 says
/// clients MUST NOT send tokens there, and RFC 6750 §2.3 already said
/// servers MAY support it, so a server reads it only when it chooses
/// to, for clients it cannot change.
///
/// ```
/// use whitetext_core::Method;
/// use whitetext_security::bearer::{Error, TokenSources};
///
/// let body = b"access_token=mF_9.B5f-4.1JqM&p=q";
/// let content_type = b"application/x-www-form-urlencoded";
/// let post = Method::POST;
/// let token = TokenSources::new().form_body(&post, content_type, body).extract()?;
/// assert_eq!(token.unwrap().as_str(), "mF_9.B5f-4.1JqM");
///
/// // §2.2: never with `GET`, `HEAD`, `DELETE`, `TRACE` or `CONNECT`.
/// let get = TokenSources::new().form_body(&Method::GET, content_type, body);
/// assert_eq!(get.extract().unwrap_err(), Error::FormBodyMethod);
///
/// // The query is ignored unless the server opts in.
/// let query = b"access_token=mF_9.B5f-4.1JqM";
/// assert!(TokenSources::new().extract()?.is_none());
/// let token = TokenSources::new().accept_uri_query(query).extract()?;
/// assert_eq!(token.unwrap().as_str(), "mF_9.B5f-4.1JqM");
///
/// // Two methods in one request are an `invalid_request`.
/// let both = TokenSources::new().form_body(&post, content_type, body).accept_uri_query(query);
/// assert_eq!(both.extract().unwrap_err(), Error::MultipleMethods);
/// # Ok::<(), Error>(())
/// ```
#[derive(Clone, Copy, Default)]
pub struct TokenSources<'a> {
    authorization: Option<&'a Credentials>,
    form: Option<(&'a Method, &'a [u8], &'a [u8])>,
    query: Option<&'a [u8]>,
}

impl<'a> TokenSources<'a> {
    /// No sources yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The parsed `Authorization` field of the request, if it has one.
    /// Credentials of another scheme carry no bearer token.
    pub fn authorization(mut self, credentials: Option<&'a Credentials>) -> Self {
        self.authorization = credentials;
        self
    }

    /// Accepts the form-encoded body method (§2.2), with the request's
    /// method, `Content-Type` value and body: see
    /// [`BearerToken::from_form_body`] for what the caller passes and
    /// for the refusal of methods whose content has no defined semantics
    /// and of a body that is not ASCII.
    pub fn form_body(mut self, method: &'a Method, content_type: &'a [u8], body: &'a [u8]) -> Self {
        self.form = Some((method, content_type, body));
        self
    }

    /// Opts in to the URI query method (§2.3), with the query component
    /// of the request target (without `?`).
    ///
    /// RFC 9700 §4.3.2 forbids clients to send tokens this way, because
    /// URIs are logged, kept in browser histories and leaked through
    /// `Referer`. Accept it only for clients that cannot be changed; RFC
    /// 6750 §2.3 asks the server to answer such requests with
    /// `Cache-Control: private`.
    pub fn accept_uri_query(mut self, query: &'a [u8]) -> Self {
        self.query = Some(query);
        self
    }

    /// The token of the request, or `None` if no accepted source carries
    /// one.
    ///
    /// Fails with [`Error::MultipleMethods`] if more than one does (§2),
    /// [`Error::DuplicateToken`] if the body or query repeats
    /// `access_token`, [`Error::FormBodyMethod`] or
    /// [`Error::NonAsciiFormBody`] for a form body that breaks §2.2, and
    /// [`Error::InvalidToken`] or
    /// [`Error::TokenTooLong`] for a malformed token;
    /// [`Error::error_code`] gives the error code to answer with.
    pub fn extract(&self) -> Result<Option<BearerToken>, Error> {
        let mut found = None;
        if let Some(credentials) = self.authorization {
            match BearerToken::from_credentials(credentials) {
                Ok(token) => found = Some(token),
                Err(Error::NotBearer) => {}
                Err(e) => return Err(e),
            }
        }
        if let Some((method, content_type, body)) = self.form
            && let Some(token) = form_body(method, content_type, body)?
        {
            if found.is_some() {
                return Err(Error::MultipleMethods);
            }
            found = Some(token);
        }
        if let Some(query) = self.query
            && let Some(token) = find_access_token(query)?
        {
            if found.is_some() {
                return Err(Error::MultipleMethods);
            }
            found = Some(token);
        }
        Ok(found)
    }
}

impl fmt::Debug for TokenSources<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The sources hold the token: show which are given only.
        f.debug_struct("TokenSources")
            .field("authorization", &self.authorization.is_some())
            .field("form_body", &self.form.is_some())
            .field("uri_query", &self.query.is_some())
            .finish()
    }
}

/// The token of a form-encoded body (§2.2).
pub(super) fn form_body(
    method: &Method,
    content_type: &[u8],
    body: &[u8],
) -> Result<Option<BearerToken>, Error> {
    match MediaType::parse(content_type) {
        Ok(media) if media.is(MediaType::APPLICATION_FORM_URLENCODED) => {}
        _ => return Ok(None),
    }
    let found = find_access_token(body);
    if matches!(found, Ok(None)) {
        // The body does not use the method of §2.2: its rules do not
        // apply.
        return Ok(None);
    }
    // §2.2: the request content MUST have defined semantics for the
    // method, and the body MUST be ASCII.
    if !content_has_semantics(method) {
        return Err(Error::FormBodyMethod);
    }
    if !body.is_ascii() {
        return Err(Error::NonAsciiFormBody);
    }
    found
}

/// Whether RFC 9110 gives request content defined semantics for
/// `method`, as RFC 6750 §2.2 requires of the form body method. RFC 9110
/// §9.3.1 (`GET`), §9.3.2 (`HEAD`) and §9.3.5 (`DELETE`) say that their
/// content has no generally defined semantics, §9.3.6 that a `CONNECT`
/// request has no content, and §9.3.8 that clients MUST NOT send content
/// in `TRACE`. Other methods, extension methods included, are left to the
/// server, which chose to accept the form body.
fn content_has_semantics(method: &Method) -> bool {
    ![
        Method::GET,
        Method::HEAD,
        Method::DELETE,
        Method::TRACE,
        Method::CONNECT,
    ]
    .contains(method)
}

/// The `access_token` of `application/x-www-form-urlencoded` data.
fn find_access_token(data: &[u8]) -> Result<Option<BearerToken>, Error> {
    let mut found = None;
    for pair in data.split(|&b| b == b'&') {
        let (name, value) = match pair.iter().position(|&b| b == b'=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (pair, &[][..]),
        };
        if !is_access_token(name) {
            continue;
        }
        if found.is_some() {
            return Err(Error::DuplicateToken);
        }
        let value = form_decode(value, MAX_TOKEN_LEN).ok_or(Error::TokenTooLong)?;
        if !super::is_b64token(&value) {
            return Err(Error::InvalidToken);
        }
        // A `b64token` is ASCII; the string is sized once, so that no
        // copy of the token is left behind by a reallocation.
        let mut token = String::with_capacity(value.len());
        token.extend(value.iter().map(|&b| char::from(b)));
        found = Some(BearerToken::new(token)?);
    }
    Ok(found)
}

/// Whether a form-encoded name decodes to `access_token`.
fn is_access_token(name: &[u8]) -> bool {
    // The encoded name is at most three octets per decoded one.
    name.len() <= 3 * ACCESS_TOKEN.len()
        && form_decode(name, ACCESS_TOKEN.len()).is_some_and(|n| n.as_slice() == ACCESS_TOKEN)
}

/// Decodes form-encoded octets, as the WHATWG URL Standard does: `+` is a
/// space and `%` with two hexadecimal digits an octet; any other `%` is
/// kept. Returns `None` if the result would exceed `max_len` octets.
fn form_decode(input: &[u8], max_len: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len().min(max_len)));
    let mut i = 0;
    while let Some(&b) = input.get(i) {
        if out.len() == max_len {
            return None;
        }
        let decoded = match b {
            b'+' => b' ',
            b'%' => match (
                input.get(i + 1).and_then(|&h| hex(h)),
                input.get(i + 2).and_then(|&l| hex(l)),
            ) {
                (Some(h), Some(l)) => {
                    i += 2;
                    (h << 4) | l
                }
                _ => b'%',
            },
            b => b,
        };
        out.push(decoded);
        i += 1;
    }
    Some(out)
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
