//! Redirection (RFC 9110 §15.4): what a user agent does with a `3xx`
//! response that has a `Location`.
//!
//! [`Redirect::from_response`] reads a `301`, `302`, `303`, `307` or `308`
//! response to a request: the new target (the `Location` resolved against
//! the request's target, with the request's fragment when the `Location`
//! has none, §10.2.2), the method of the next request, whether its content
//! is sent again, and whether the target has another origin.
//! [`Redirect::apply`] turns the request's head into the next one.
//!
//! The methods follow §15.4: `303` makes any method but `HEAD` a `GET`;
//! `301` and `302` make `POST` a `GET`, as user agents have long done and
//! §15.4.2 and §15.4.3 allow; `307` and `308` keep the method and content.
//! `300` and `304` are not followed.
//!
//! Following redirects is the user agent's choice: it bounds the number
//! of redirects to stop loops (§15.4 asks clients to detect them) and
//! decides which schemes and origins it follows. Credentials and cookies
//! are dropped when the origin changes, so that a server cannot send the
//! request's credentials to another one.
//!
//! ```
//! use whitetext_core::redirect::{Redirect, request_target};
//! use whitetext_core::{
//!     HeaderName, HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Uri,
//! };
//!
//! let uri = Uri::from_bytes(b"http://example.com/a/b").unwrap();
//! let mut head = RequestHead::from_uri(Method::POST, uri);
//! let mut response = ResponseHead::new(StatusCode::SEE_OTHER);
//! response
//!     .headers
//!     .append(HeaderName::LOCATION, HeaderValue::from_static("../c?d"));
//!
//! let base = request_target(&head).unwrap();
//! let redirect = Redirect::from_response(&base, &head.method, &response)
//!     .unwrap()
//!     .unwrap();
//! assert_eq!(redirect.target.to_string(), "http://example.com/c?d");
//! redirect.apply(&mut head).unwrap();
//! assert_eq!(head.method, Method::GET);
//! ```

use core::fmt;

use crate::uri::{InvalidUri, Reference};
use crate::{HeaderName, Method, RequestHead, ResponseHead, StatusCode, Uri};

/// What a redirect asks of the next request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Redirect {
    /// The status code of the redirect.
    pub status: StatusCode,
    /// The target of the next request: the `Location` resolved against the
    /// request's target, keeping the request's fragment when the
    /// `Location` has none.
    pub target: Reference,
    /// The method of the next request.
    pub method: Method,
    /// Whether the next request sends the request content again. When it
    /// does not, it has no content and no content fields.
    pub keep_content: bool,
    /// Whether the target has another origin (scheme, host and port) than
    /// the request.
    pub cross_origin: bool,
}

/// The fields that describe or announce a request's content, removed
/// when the next request has none: an `Expect` without content is not
/// allowed (RFC 9110 §10.1.1), and digests describe content no longer
/// sent (RFC 9530).
const CONTENT_FIELDS: [HeaderName; 10] = [
    HeaderName::CONTENT_ENCODING,
    HeaderName::CONTENT_LANGUAGE,
    HeaderName::CONTENT_LENGTH,
    HeaderName::CONTENT_LOCATION,
    HeaderName::CONTENT_TYPE,
    HeaderName::TRANSFER_ENCODING,
    HeaderName::EXPECT,
    HeaderName::TRAILER,
    HeaderName::from_static("content-digest"),
    HeaderName::from_static("repr-digest"),
];

/// The fields that carry credentials, removed when the origin changes:
/// the client has no proxy, so `Proxy-Authorization` can only reach the
/// origin. `Host` is removed too, since it names the old origin.
const ORIGIN_FIELDS: [HeaderName; 5] = [
    HeaderName::AUTHORIZATION,
    HeaderName::PROXY_AUTHORIZATION,
    HeaderName::COOKIE,
    HeaderName::from_static("cookie2"),
    HeaderName::HOST,
];

/// Whether `status` is a redirect that [`Redirect::from_response`]
/// follows: `301`, `302`, `303`, `307` or `308`.
pub fn is_redirect(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

/// The target of `head` as a URI reference, if it has a scheme, an
/// authority and a path.
pub fn request_target(head: &RequestHead) -> Option<Reference> {
    let uri = Uri::from_parts(
        Some(head.scheme.clone()?),
        Some(head.authority.clone()?),
        head.path.clone()?,
    );
    Some(Reference::from(&uri))
}

/// Whether `a` and `b` have the same origin: scheme, host (without regard
/// to case) and port, an absent port being the scheme's default.
pub fn same_origin(a: &Reference, b: &Reference) -> bool {
    fn port(r: &Reference) -> Option<u16> {
        r.port_u16().or(match r.scheme()? {
            "http" => Some(80),
            "https" => Some(443),
            _ => None,
        })
    }
    a.scheme().is_some()
        && a.scheme() == b.scheme()
        && a.host()
            .zip(b.host())
            .is_some_and(|(x, y)| x.eq_ignore_ascii_case(y))
        && port(a) == port(b)
}

impl Redirect {
    /// The redirect that `response` asks for, for a request with `method`
    /// to the target `base` (which must have a scheme): `None` if the
    /// status is not a redirect or there is no `Location`, an error if
    /// there are several or it is not a URI reference.
    ///
    /// The `Location` is parsed leniently
    /// ([`Reference::parse_lenient`]), since servers send spaces and
    /// non-ASCII bytes in it.
    pub fn from_response(
        base: &Reference,
        method: &Method,
        response: &ResponseHead,
    ) -> Option<Result<Self, InvalidLocation>> {
        if !is_redirect(response.status) {
            return None;
        }
        let mut locations = response.headers.get_all(HeaderName::LOCATION);
        let location = locations.next()?;
        if locations.next().is_some() {
            return Some(Err(InvalidLocation(())));
        }
        Some(Self::build(
            base,
            method,
            response.status,
            location.as_bytes(),
        ))
    }

    fn build(
        base: &Reference,
        method: &Method,
        status: StatusCode,
        location: &[u8],
    ) -> Result<Self, InvalidLocation> {
        let location = Reference::parse_lenient(location).map_err(|_| InvalidLocation(()))?;
        let mut target = location.resolve(base).map_err(|_| InvalidLocation(()))?;
        if target.fragment().is_none() {
            // The fragment of a valid reference is valid.
            let _ = target.set_fragment(base.fragment());
        }
        let to_get = match status.as_u16() {
            303 => *method != Method::HEAD && *method != Method::GET,
            301 | 302 => *method == Method::POST,
            _ => false,
        };
        let (method, keep_content) = if to_get {
            (Method::GET, false)
        } else {
            (method.clone(), status.as_u16() != 303)
        };
        let cross_origin = !same_origin(base, &target);
        Ok(Self {
            status,
            target,
            method,
            keep_content,
            cross_origin,
        })
    }

    /// Turns `head` (the request that was redirected) into the head of the
    /// next request: the target and method of the redirect; without the
    /// content fields (and `Expect`, `Trailer` and the digest fields) if
    /// the content is not sent again; and without `Authorization`,
    /// `Proxy-Authorization`, `Cookie`, `Cookie2` and `Host` if the origin
    /// changes. Other fields are kept: a caller that set fields holding
    /// secrets (an API key, a `Referer` with a token) removes them in its
    /// redirect policy.
    ///
    /// Fails, leaving `head` unchanged, if the target cannot be a request
    /// target ([`Reference::to_uri`]).
    pub fn apply(&self, head: &mut RequestHead) -> Result<(), InvalidUri> {
        let (scheme, authority, path) = self.target.to_uri()?.into_parts();
        head.scheme = scheme;
        head.authority = authority;
        head.path = Some(path);
        head.method = self.method.clone();
        if !self.keep_content {
            for name in &CONTENT_FIELDS {
                head.headers.remove(name);
            }
        }
        if self.cross_origin {
            for name in &ORIGIN_FIELDS {
                head.headers.remove(name);
            }
        }
        Ok(())
    }
}

/// The `Location` of a redirect is missing a single valid value: there
/// are several, or it is not a URI reference that resolves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidLocation(());

impl fmt::Display for InvalidLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid Location of a redirect")
    }
}

impl core::error::Error for InvalidLocation {}

#[cfg(test)]
#[path = "redirect_tests.rs"]
mod tests;
