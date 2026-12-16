//! Freshening stored responses with `HEAD` (RFC 9111 §4.3.5).

use super::{CachePolicy, Revalidation};
use crate::date::HttpDate;
use crate::{HeaderMap, HeaderName, HeaderValue, Method, RequestHead, ResponseHead, StatusCode};

/// The validator fields compared (§4.3.5).
const VALIDATORS: [HeaderName; 2] = [HeaderName::ETAG, HeaderName::LAST_MODIFIED];

impl CachePolicy {
    /// What `response`, the answer to a `HEAD` request sent at
    /// `request_time` for `request` and received at `response_time`, means
    /// for this stored response, whose content is `stored_length` bytes
    /// long (§4.3.5). For a `200` to `HEAD` and a stored response to `GET`
    /// that could answer `request`:
    ///
    /// - [`Revalidation::NotModified`] when both have the same `ETag` and
    ///   the same `Last-Modified` (each the same value or absent from
    ///   both) and the `HEAD` response's `Content-Length`, if any, is
    ///   `stored_length`: the stored response updated with the fields of
    ///   the `HEAD` response (§3.2), to keep, if it
    ///   [`is_storable`](Self::is_storable), instead of storing the
    ///   `HEAD` response;
    /// - [`Revalidation::Unmatched`] otherwise: the stored response is to
    ///   be considered stale (a cache may remove it).
    ///
    /// Any other answer is [`Revalidation::Modified`] with its own
    /// policy, as [`after_revalidation`](Self::after_revalidation) gives.
    pub fn after_head(
        &self,
        request: &RequestHead,
        response: &ResponseHead,
        request_time: HttpDate,
        response_time: HttpDate,
        stored_length: u64,
    ) -> Revalidation {
        let applies = request.method == Method::HEAD
            && *self.method() == Method::GET
            && response.status == StatusCode::OK
            && self.can_satisfy(request);
        if !applies {
            return self.after_revalidation(request, response, request_time, response_time);
        }
        if !same_representation(&self.head.headers, &response.headers, stored_length) {
            return Revalidation::Unmatched;
        }
        Revalidation::NotModified(self.updated_by(
            request,
            &response.headers,
            request_time,
            response_time,
        ))
    }
}

/// Whether the fields of a `HEAD` response describe the stored
/// representation (§4.3.5).
fn same_representation(stored: &HeaderMap, head: &HeaderMap, stored_length: u64) -> bool {
    let validators_match = VALIDATORS.iter().all(|name| {
        stored
            .get_all(name)
            .map(HeaderValue::as_bytes)
            .eq(head.get_all(name).map(HeaderValue::as_bytes))
    });
    let mut lengths = head.get_all(HeaderName::CONTENT_LENGTH);
    let length_matches = match (lengths.next(), lengths.next()) {
        (None, _) => true,
        // Digits only: `str::parse` would also take a sign.
        (Some(length), None) => {
            let digits = length.as_bytes();
            !digits.is_empty()
                && digits.iter().all(u8::is_ascii_digit)
                && core::str::from_utf8(digits)
                    .ok()
                    .and_then(|text| text.parse::<u64>().ok())
                    == Some(stored_length)
        }
        (Some(_), Some(_)) => false,
    };
    validators_match && length_matches
}
