//! Immutable responses (RFC 8246): the `immutable` response directive.
//!
//! A fresh response with `Cache-Control: immutable` will not change while
//! it is fresh, so a reload need not revalidate it (§2): a request
//! `max-age` (which a reload sends, typically `max-age=0`) does not make
//! [`CachePolicy::before_request`] revalidate it, while a request
//! `no-cache` (a force reload) still does, and so does `min-fresh` beyond
//! its lifetime. Once stale, the response is revalidated as any other.
//!
//! §3 asks clients to ignore the directive outside an authenticated
//! context such as HTTPS, and for responses whose end was not known
//! (content delimited by the closing of the connection). The policy
//! therefore honours it only for `https` targets, unless
//! [`CacheOptions::immutable_over_http`] allows `http` ones too, and only
//! when the response had a `Content-Length`, ended in the `chunked`
//! transfer coding or came over HTTP/2 or HTTP/3, whose frames delimit
//! the content.

use super::policy::{CacheOptions, CachePolicy};
use crate::date::HttpDate;
use crate::field;
use crate::{HeaderName, RequestHead, ResponseHead, Scheme, Version};

/// What RFC 8246 §3 needs to know about how a response was received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Context {
    /// The target was `https`.
    secure: bool,
    /// The content had a known end.
    delimited: bool,
}

impl Context {
    pub(super) fn new(request: &RequestHead, response: &ResponseHead) -> Self {
        let secure = request
            .scheme
            .as_ref()
            .is_some_and(|scheme| scheme.as_str().eq_ignore_ascii_case(Scheme::HTTPS.as_str()));
        let chunked = response
            .headers
            .get_all(HeaderName::TRANSFER_ENCODING)
            .flat_map(|value| field::list(value.as_bytes()).collect::<alloc::vec::Vec<_>>())
            .last()
            .is_some_and(|coding| coding.eq_ignore_ascii_case(b"chunked"));
        let delimited = matches!(response.version, Version::Http2 | Version::Http3)
            || response.headers.contains(HeaderName::CONTENT_LENGTH)
            || chunked;
        Self { secure, delimited }
    }
}

impl CacheOptions {
    /// These options honouring `immutable` for `http` targets as well as
    /// `https` ones. RFC 8246 §3 asks clients not to, since a response
    /// received without TLS may have been changed on the way and would
    /// then be pinned for its whole freshness lifetime.
    pub fn immutable_over_http(mut self, allow: bool) -> Self {
        self.immutable_over_http = allow;
        self
    }
}

impl CachePolicy {
    /// Whether the response is immutable at `now` (RFC 8246): fresh, with
    /// the `immutable` directive (whose arguments are ignored), received
    /// for an `https` target (or an `http` one if
    /// [`CacheOptions::immutable_over_http`]) and with a known end of
    /// content.
    pub fn is_immutable(&self, now: HttpDate) -> bool {
        let Some(control) = &self.control else {
            return false;
        };
        let context = self.immutable_context;
        control.contains("immutable")
            && (context.secure || self.options.immutable_over_http)
            && context.delimited
            && self.is_fresh(now)
    }
}
