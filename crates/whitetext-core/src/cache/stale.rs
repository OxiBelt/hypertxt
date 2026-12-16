//! Serving stale responses (RFC 5861): the `stale-while-revalidate` and
//! `stale-if-error` directives.
//!
//! `stale-while-revalidate=N` in a response lets a cache serve it for N
//! seconds after it became stale while it revalidates it in the
//! background (§3): [`CachePolicy::before_request`] answers
//! `BeforeRequest::StaleWhileRevalidate`. `stale-if-error=N`, in a response
//! or a request, lets a cache serve a response that is stale by at most N
//! seconds when revalidation meets an error (§4):
//! [`CachePolicy::serves_stale_on_error`].
//!
//! Where RFC 9111, the newer RFC, forbids stale responses, it wins: a
//! response with `must-revalidate` or `no-cache` (and in a shared cache
//! `proxy-revalidate` or `s-maxage`) is never served stale (RFC 9111
//! §4.2.4, §5.2.2), nor to a request with `no-cache`. A request with
//! `max-age` or `min-fresh` and without `max-stale` wants no stale
//! response (§5.2.1.1, §5.2.1.3), so `stale-while-revalidate` does not
//! serve it; on errors, as for a disconnected cache (§4.2.4), a request
//! `max-age` bounds the age of what is served instead. The `Warning`
//! field that RFC 5861 asks stale responses to carry was obsoleted by RFC
//! 9111 and is not added; stale responses carry their `Age`. Directive
//! arguments that are not `delta-seconds` are ignored.

use super::CacheControl;
use super::policy::CachePolicy;
use crate::field::InvalidField;

impl CacheControl {
    /// The `stale-while-revalidate` of a response (RFC 5861 §3).
    pub fn stale_while_revalidate(&self) -> Option<Result<u64, InvalidField>> {
        self.seconds("stale-while-revalidate")
    }

    /// The `stale-if-error` of a request or a response (RFC 5861 §4).
    pub fn stale_if_error(&self) -> Option<Result<u64, InvalidField>> {
        self.seconds("stale-if-error")
    }
}

impl CachePolicy {
    /// Whether a response of `age` is stale by no more than the
    /// `stale-if-error` that applies: the one of `asked` (the request's
    /// directives) if valid, else the response's; `true` without either.
    pub(super) fn within_stale_if_error(&self, asked: &CacheControl, age: u64) -> bool {
        let response = self
            .control
            .as_ref()
            .and_then(CacheControl::stale_if_error)
            .and_then(Result::ok);
        let limit = asked.stale_if_error().and_then(Result::ok).or(response);
        let staleness = age.saturating_sub(self.freshness_lifetime());
        limit.is_none_or(|limit| staleness <= limit)
    }
}
