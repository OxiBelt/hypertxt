//! Requests and responses (RFC 9110 §6).

use crate::{
    Authority, HeaderMap, Method, PathAndQuery, Protocol, Scheme, StatusCode, Uri, Version,
};

/// The control data and header section of a request.
///
/// The target is held as the components that HTTP/2 and HTTP/3 send as
/// pseudo-header fields (RFC 9113 §8.3.1); HTTP/1.1 maps them to and from
/// its request target and `Host` field (RFC 9112 §3.2):
///
/// | Request | `scheme` | `authority` | `path` |
/// |---|---|---|---|
/// | origin form, `GET /x` | `None` (HTTP/1.1) | from `Host` | `/x` |
/// | absolute form, `GET http://h/x` | `http` | `h` | `/x` |
/// | asterisk form, `OPTIONS *` | as above | as above | `*` |
/// | `CONNECT h:443` | `None` | `h:443` | `None` |
///
/// An extended `CONNECT` request (RFC 8441, HTTP/2 only so far) also has
/// a [`protocol`](Self::protocol), and then a scheme, an authority and a
/// path like other requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestHead {
    /// The method.
    pub method: Method,
    /// The target URI's scheme, when known.
    pub scheme: Option<Scheme>,
    /// The target URI's authority, when known.
    pub authority: Option<Authority>,
    /// The path and query, or `*`; `None` for `CONNECT`.
    pub path: Option<PathAndQuery>,
    /// The protocol of an extended `CONNECT` request (the `:protocol`
    /// pseudo-header field, RFC 8441 §4); `None` for every other request.
    /// HTTP/1.1 cannot carry it.
    pub protocol: Option<Protocol>,
    /// The HTTP version the request was received with or is to be sent
    /// with.
    pub version: Version,
    /// The header section, without pseudo-header fields.
    pub headers: HeaderMap,
}

impl RequestHead {
    /// A request for `path` with no scheme, authority or fields, in
    /// HTTP/1.1.
    pub fn new(method: Method, path: PathAndQuery) -> Self {
        Self {
            method,
            scheme: None,
            authority: None,
            path: Some(path),
            protocol: None,
            version: Version::Http11,
            headers: HeaderMap::new(),
        }
    }

    /// A request for the target `uri`, in HTTP/1.1.
    pub fn from_uri(method: Method, uri: Uri) -> Self {
        let (scheme, authority, path) = uri.into_parts();
        Self {
            method,
            scheme,
            authority,
            path: Some(path),
            protocol: None,
            version: Version::Http11,
            headers: HeaderMap::new(),
        }
    }
}

/// The control data and header section of a response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseHead {
    /// The status code.
    pub status: StatusCode,
    /// The HTTP version the response was received with or is to be sent
    /// with.
    pub version: Version,
    /// The header section, without pseudo-header fields.
    pub headers: HeaderMap,
}

impl ResponseHead {
    /// A response with `status` and no fields, in HTTP/1.1.
    pub fn new(status: StatusCode) -> Self {
        Self {
            status,
            version: Version::Http11,
            headers: HeaderMap::new(),
        }
    }
}

/// A request: its head and a body of type `B`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request<B> {
    /// The control data and header section.
    pub head: RequestHead,
    /// The body.
    pub body: B,
}

impl<B> Request<B> {
    /// A request from its parts.
    pub fn new(head: RequestHead, body: B) -> Self {
        Self { head, body }
    }

    /// The method.
    pub fn method(&self) -> &Method {
        &self.head.method
    }

    /// The header section.
    pub fn headers(&self) -> &HeaderMap {
        &self.head.headers
    }

    /// The header section, mutably.
    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.head.headers
    }

    /// The head and the body.
    pub fn into_parts(self) -> (RequestHead, B) {
        (self.head, self.body)
    }

    /// The request with its body mapped by `f`.
    pub fn map_body<C>(self, f: impl FnOnce(B) -> C) -> Request<C> {
        Request {
            head: self.head,
            body: f(self.body),
        }
    }
}

/// A response: its head and a body of type `B`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response<B> {
    /// The status code, version and header section.
    pub head: ResponseHead,
    /// The body.
    pub body: B,
}

impl<B> Response<B> {
    /// A response from its parts.
    pub fn new(head: ResponseHead, body: B) -> Self {
        Self { head, body }
    }

    /// The status code.
    pub fn status(&self) -> StatusCode {
        self.head.status
    }

    /// The header section.
    pub fn headers(&self) -> &HeaderMap {
        &self.head.headers
    }

    /// The header section, mutably.
    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.head.headers
    }

    /// The head and the body.
    pub fn into_parts(self) -> (ResponseHead, B) {
        (self.head, self.body)
    }

    /// The response with its body mapped by `f`.
    pub fn map_body<C>(self, f: impl FnOnce(B) -> C) -> Response<C> {
        Response {
            head: self.head,
            body: f(self.body),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_from_uri() {
        let uri = Uri::from_bytes(b"http://h:1/p?q").unwrap();
        let head = RequestHead::from_uri(Method::GET, uri);
        assert_eq!(head.scheme, Some(Scheme::HTTP));
        assert_eq!(head.authority.as_ref().map(Authority::as_str), Some("h:1"));
        assert_eq!(head.path.as_ref().map(PathAndQuery::as_str), Some("/p?q"));
        let request = Request::new(head, ()).map_body(|()| 1u8);
        assert_eq!(request.body, 1);
        assert_eq!(request.method(), &Method::GET);
    }

    #[test]
    fn response_defaults() {
        let response = Response::new(ResponseHead::new(StatusCode::NO_CONTENT), ());
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(response.head.version, Version::Http11);
        assert!(response.headers().is_empty());
    }
}
