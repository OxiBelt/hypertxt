//! HTTP caching (RFC 9111).
//!
//! A cache keeps responses to reuse them for later requests: a private
//! cache serves one user (a client's cache), a shared cache serves many
//! (a proxy or a gateway). This module holds what such a cache decides,
//! without the storage, which each cache keeps its own way:
//!
//! - [`CacheControl`] reads the directives of `Cache-Control` (§5.2).
//! - [`CachePolicy`] is computed from a request and its response. It says
//!   whether the response may be stored ([`is_storable`]), how a later
//!   request may use it ([`before_request`]: fresh, stale but allowed,
//!   to revalidate, or not usable for that request), the head to send
//!   with its current `Age` ([`response_head`]), the conditional request
//!   that revalidates it ([`revalidation_request`]), and what to store
//!   after the response to that request ([`after_revalidation`]).
//! - [`CacheKey`] is what a cache looks responses up by: the target URI,
//!   and for methods with request content that can be cached (such as
//!   `QUERY`), a digest of that content chosen by the caller.
//! - [`invalidated`] lists the target URIs a response to an unsafe
//!   method makes stale (§4.4).
//!
//! The times are [`HttpDate`]s from the caller's clock, to the second;
//! durations are seconds that saturate at 2^31 (§1.2.2).
//!
//! Extensions of HTTP caching are features of their own, which add to
//! this module:
//!
//! | Feature | Specification | What the policy does |
//! |---|---|---|
//! | `immutable` | Immutable responses (RFC 8246) | A reload (request `max-age`) does not revalidate a fresh `immutable` response: [`CachePolicy::is_immutable`] |
//! | `stale-content` | `stale-while-revalidate` and `stale-if-error` (RFC 5861) | A response within its `stale-while-revalidate` is served while it is revalidated (`BeforeRequest::StaleWhileRevalidate`); `stale-if-error` bounds [`CachePolicy::serves_stale_on_error`] |
//! | `cache-groups` | Cache groups (RFC 9875) | [`CachePolicy::groups`] from `Cache-Groups`, [`group_invalidations`] from `Cache-Group-Invalidation`, and [`CachePolicy::in_groups`] to find the stored responses of a group |
//! | `targeted-cache-control` | Targeted cache control (RFC 9213) | The first field of [`CacheOptions::targets`] that a response has, such as `CDN-Cache-Control`, replaces its `Cache-Control` and `Expires`: [`targeted_control`] |
//!
//! [`is_storable`]: CachePolicy::is_storable
//! [`before_request`]: CachePolicy::before_request
//! [`response_head`]: CachePolicy::response_head
//! [`revalidation_request`]: CachePolicy::revalidation_request
//! [`after_revalidation`]: CachePolicy::after_revalidation
//!
//! ```
//! use whitetext_core::cache::{BeforeRequest, CacheOptions, CachePolicy};
//! use whitetext_core::date::HttpDate;
//! use whitetext_core::{HeaderName, HeaderValue, Method, RequestHead, ResponseHead, StatusCode, Uri};
//!
//! let uri = Uri::from_bytes(b"http://example.com/a").unwrap();
//! let request = RequestHead::from_uri(Method::GET, uri);
//! let mut response = ResponseHead::new(StatusCode::OK);
//! response.headers.append(HeaderName::CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
//!
//! let t0 = HttpDate::from_unix_secs(1_000_000).unwrap();
//! let policy = CachePolicy::new(&CacheOptions::private(), &request, &response, t0, t0);
//! assert!(policy.is_storable());
//!
//! let later = t0.checked_add_secs(30).unwrap();
//! assert_eq!(policy.before_request(&request, later), BeforeRequest::Fresh);
//! let head = policy.response_head(later);
//! assert_eq!(head.headers.get(HeaderName::AGE).unwrap().as_bytes(), b"30");
//!
//! let stale = t0.checked_add_secs(61).unwrap();
//! assert_eq!(policy.before_request(&request, stale), BeforeRequest::Revalidate);
//! ```

mod control;
#[cfg(feature = "cache-groups")]
mod groups;
mod head;
#[cfg(feature = "immutable")]
mod immutable;
mod policy;
#[cfg(feature = "stale-content")]
mod stale;
#[cfg(feature = "targeted-cache-control")]
mod targeted;

use alloc::vec::Vec;

pub use control::{CacheControl, Directive, FieldNames};
#[cfg(feature = "cache-groups")]
pub use groups::{MAX_GROUPS, group_invalidations, groups};
pub use policy::{BeforeRequest, CacheKey, CacheOptions, CachePolicy, Revalidation, invalidated};
#[cfg(feature = "targeted-cache-control")]
pub use targeted::targeted_control;

use crate::HeaderMap;
use crate::HeaderName;
use crate::date::HttpDate;
use crate::field::{self, InvalidField};

/// The greatest number of seconds that this module computes with: 2^31,
/// which §1.2.2 uses for any `delta-seconds` that overflows (over 68
/// years).
pub const MAX_DELTA_SECONDS: u64 = 1 << 31;

/// Parses `delta-seconds` (§1.2.2): one or more digits, at most
/// [`MAX_DELTA_SECONDS`] (a greater value becomes that).
pub fn parse_delta_seconds(bytes: &[u8]) -> Result<u64, InvalidField> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(InvalidField);
    }
    let mut value: u64 = 0;
    for &digit in bytes {
        value = value * 10 + u64::from(digit - b'0');
        if value >= MAX_DELTA_SECONDS {
            return Ok(MAX_DELTA_SECONDS);
        }
    }
    Ok(value)
}

/// Parses an HTTP-date as a cache does (§4.2): without regard to case,
/// with RFC 850 years read relative to `now`; `None` if it is invalid.
pub fn parse_date(bytes: &[u8], now: HttpDate) -> Option<HttpDate> {
    let bytes = field::trim_ows(bytes);
    // The date formats spell names with one capital: `Sun`, `Sunday`,
    // `Nov`, and `GMT` in capitals.
    let mut normal = Vec::with_capacity(bytes.len());
    let mut word_start = true;
    for &byte in bytes {
        if byte.is_ascii_alphabetic() {
            normal.push(if word_start {
                byte.to_ascii_uppercase()
            } else {
                byte.to_ascii_lowercase()
            });
            word_start = false;
        } else {
            normal.push(byte);
            word_start = true;
        }
    }
    if let Some(at) = normal.windows(3).position(|w| w == b"Gmt") {
        normal[at + 1] = b'M';
        normal[at + 2] = b'T';
    }
    HttpDate::parse_at(&normal, now).ok()
}

/// The `Age` of a response (§5.1): the first member of the field, or
/// `None` without a valid one.
pub fn age(headers: &HeaderMap) -> Option<u64> {
    let value = headers.get(HeaderName::AGE)?;
    let first = field::list(value.as_bytes()).next()?;
    parse_delta_seconds(first).ok()
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "cache/head_tests.rs"]
mod head_tests;

#[cfg(test)]
#[cfg(feature = "immutable")]
#[path = "cache/immutable_tests.rs"]
mod immutable_tests;

#[cfg(test)]
#[cfg(feature = "stale-content")]
#[path = "cache/stale_tests.rs"]
mod stale_tests;

#[cfg(test)]
#[cfg(feature = "cache-groups")]
#[path = "cache/groups_tests.rs"]
mod groups_tests;

#[cfg(test)]
#[cfg(feature = "targeted-cache-control")]
#[path = "cache/targeted_tests.rs"]
mod targeted_tests;
