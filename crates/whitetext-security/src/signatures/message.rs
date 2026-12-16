//! The view of a message that a signature base is built from (RFC 9421
//! §2, §7.4.3).

use whitetext_core::{Authority, HeaderMap, RequestHead, ResponseHead, Scheme};

/// A request as the signer or the verifier sees it: its head, and what
/// the head does not say.
///
/// The derived components come from the head: the method, the target's
/// scheme, authority and path, and the fields. What the head lacks can be
/// set here: the scheme of a request received over HTTP/1.1, where the
/// connection (TLS or not) tells it; an authority other than the
/// request's (a proxy that signs for the upstream); the trailers; the
/// request target of an absolute-form request. Without a set authority,
/// the authority of the head is used, and then the `Host` field.
#[derive(Clone, Copy, Debug)]
pub struct RequestContext<'a> {
    pub(super) head: &'a RequestHead,
    pub(super) scheme: Option<&'a Scheme>,
    pub(super) authority: Option<&'a Authority>,
    pub(super) request_target: Option<&'a str>,
    pub(super) trailers: Option<&'a HeaderMap>,
}

impl<'a> RequestContext<'a> {
    /// The context of `head` alone.
    pub fn new(head: &'a RequestHead) -> Self {
        Self {
            head,
            scheme: None,
            authority: None,
            request_target: None,
            trailers: None,
        }
    }

    /// Sets the scheme, which takes the place of the head's.
    pub fn with_scheme(mut self, scheme: &'a Scheme) -> Self {
        self.scheme = Some(scheme);
        self
    }

    /// Sets the authority, which takes the place of the head's and of the
    /// `Host` field.
    pub fn with_authority(mut self, authority: &'a Authority) -> Self {
        self.authority = Some(authority);
        self
    }

    /// Sets the request target, as the HTTP/1.1 request line has it: the
    /// absolute form of a request to a proxy. Without it,
    /// `@request-target` is the origin form (path and query), the
    /// authority of `CONNECT` or `*`.
    pub fn with_request_target(mut self, target: &'a str) -> Self {
        self.request_target = Some(target);
        self
    }

    /// Sets the trailer section, for the `tr` parameter.
    pub fn with_trailers(mut self, trailers: &'a HeaderMap) -> Self {
        self.trailers = Some(trailers);
        self
    }

    /// The request head.
    pub fn head(&self) -> &'a RequestHead {
        self.head
    }

    /// The scheme: the one set, or the head's.
    pub fn scheme(&self) -> Option<&'a Scheme> {
        self.scheme.or(self.head.scheme.as_ref())
    }
}

/// A response as the signer or the verifier sees it: its head, its
/// trailers and the request it answers.
#[derive(Clone, Copy, Debug)]
pub struct ResponseContext<'a> {
    pub(super) head: &'a ResponseHead,
    pub(super) trailers: Option<&'a HeaderMap>,
    pub(super) request: Option<RequestContext<'a>>,
}

impl<'a> ResponseContext<'a> {
    /// The context of `head` alone.
    pub fn new(head: &'a ResponseHead) -> Self {
        Self {
            head,
            trailers: None,
            request: None,
        }
    }

    /// Sets the trailer section, for the `tr` parameter.
    pub fn with_trailers(mut self, trailers: &'a HeaderMap) -> Self {
        self.trailers = Some(trailers);
        self
    }

    /// Sets the request the response answers, for the `req` parameter
    /// (RFC 9421 §2.4). The requester keeps the request to verify the
    /// response.
    pub fn with_request(mut self, request: RequestContext<'a>) -> Self {
        self.request = Some(request);
        self
    }

    /// The response head.
    pub fn head(&self) -> &'a ResponseHead {
        self.head
    }
}

/// The target message of a signature.
#[derive(Clone, Copy, Debug)]
pub enum Message<'a> {
    /// A request.
    Request(RequestContext<'a>),
    /// A response.
    Response(ResponseContext<'a>),
}

impl<'a> Message<'a> {
    /// The header section.
    pub fn headers(&self) -> &'a HeaderMap {
        match self {
            Self::Request(r) => &r.head.headers,
            Self::Response(r) => &r.head.headers,
        }
    }

    /// The trailer section, if the context has one.
    pub fn trailers(&self) -> Option<&'a HeaderMap> {
        match self {
            Self::Request(r) => r.trailers,
            Self::Response(r) => r.trailers,
        }
    }
}

impl<'a> From<RequestContext<'a>> for Message<'a> {
    fn from(request: RequestContext<'a>) -> Self {
        Self::Request(request)
    }
}

impl<'a> From<ResponseContext<'a>> for Message<'a> {
    fn from(response: ResponseContext<'a>) -> Self {
        Self::Response(response)
    }
}

impl<'a> From<&'a RequestHead> for Message<'a> {
    fn from(head: &'a RequestHead) -> Self {
        Self::Request(RequestContext::new(head))
    }
}

impl<'a> From<&'a ResponseHead> for Message<'a> {
    fn from(head: &'a ResponseHead) -> Self {
        Self::Response(ResponseContext::new(head))
    }
}
