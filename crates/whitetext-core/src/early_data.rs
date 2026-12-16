//! Requests sent in TLS early data (RFC 8470): the `Early-Data` field and
//! the 425 (Too Early) status code.
//!
//! Early data (0-RTT) can be replayed by an attacker. A server that gets
//! a request in early data, or one marked with `Early-Data: 1` by an
//! intermediary that did, processes it only if a replay does no harm, and
//! otherwise answers 425 so that the client repeats it once the handshake
//! is done (RFC 8470 §5). whitetext does not accept or send early data
//! itself until it supports TLS; a server behind a TLS terminator that
//! forwards early data sees the field.
//!
//! ```
//! use whitetext_core::early_data;
//! use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Method};
//!
//! let mut headers = HeaderMap::new();
//! headers.insert(HeaderName::EARLY_DATA, HeaderValue::from_static("1"));
//! assert!(early_data::is_marked(&headers));
//! // A POST might not be safe to replay; a GET is.
//! assert!(early_data::must_reject(&Method::POST, &headers));
//! assert!(!early_data::must_reject(&Method::GET, &headers));
//! assert_eq!(early_data::too_early().status.as_u16(), 425);
//! ```

use crate::{HeaderMap, HeaderName, HeaderValue, Method, ResponseHead, StatusCode};

/// The only valid value of `Early-Data` (RFC 8470 §5.1).
pub const MARKED: HeaderValue = HeaderValue::from_static("1");

/// Whether the request was marked as sent in early data on a previous
/// hop: it has an `Early-Data` field. Several or invalid instances count
/// as one with the value `1` (RFC 8470 §5.1).
pub fn is_marked(headers: &HeaderMap) -> bool {
    headers.contains(HeaderName::EARLY_DATA)
}

/// Marks a request that an intermediary forwards before the handshake
/// with its client completed, or that might be a replay: one
/// `Early-Data: 1` field, replacing any others (RFC 8470 §5.1).
pub fn mark(headers: &mut HeaderMap) {
    headers.insert(HeaderName::EARLY_DATA, MARKED);
}

/// The default policy of a server for a request with `method` and
/// `headers`: whether it must answer 425 (Too Early) because the request
/// is marked and its method is not safe (RFC 9110 §9.2.1), so a replay
/// could change state. A server that knows more about a resource, such
/// as a `POST` that it deduplicates, may decide otherwise; one that knows
/// a safe method has effects may reject that too.
pub fn must_reject(method: &Method, headers: &HeaderMap) -> bool {
    is_marked(headers) && !method.is_safe()
}

/// The head of a 425 (Too Early) answer (RFC 8470 §5.2), which is not
/// cacheable by default.
pub fn too_early() -> ResponseHead {
    ResponseHead::new(StatusCode::TOO_EARLY)
}

/// Removes `Early-Data` from the fields of a response, its trailers or
/// request trailers, where it must not appear (RFC 8470 §5.1), and
/// returns whether there was one.
pub fn remove(headers: &mut HeaderMap) -> bool {
    !headers.remove(HeaderName::EARLY_DATA).is_empty()
}

/// Whether a `Connection` field value names `Early-Data`, which it must
/// not (RFC 8470 §5.1): a hop-by-hop `Early-Data` would be dropped by the
/// next intermediary, which must keep it. A server can treat such a
/// request as malformed.
pub fn in_connection(connection: &[u8]) -> bool {
    connection
        .split(|&b| b == b',')
        .any(|option| option.trim_ascii().eq_ignore_ascii_case(b"early-data"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_and_checks() {
        let mut headers = HeaderMap::new();
        assert!(!is_marked(&headers));
        assert!(!must_reject(&Method::DELETE, &headers));
        // Any value counts as `1`.
        headers.append(HeaderName::EARLY_DATA, HeaderValue::from_static("0"));
        headers.append(HeaderName::EARLY_DATA, HeaderValue::from_static("x"));
        assert!(is_marked(&headers));
        for method in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
            assert!(must_reject(&method, &headers), "{method}");
        }
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(!must_reject(&method, &headers), "{method}");
        }
        mark(&mut headers);
        assert_eq!(headers.get_all(HeaderName::EARLY_DATA).count(), 1);
        assert_eq!(headers.get(HeaderName::EARLY_DATA), Some(&MARKED));
        assert!(remove(&mut headers));
        assert!(!remove(&mut headers));
        assert_eq!(too_early().status, StatusCode::TOO_EARLY);
    }

    #[test]
    fn finds_it_in_connection() {
        assert!(in_connection(b"close, Early-Data"));
        assert!(in_connection(b" early-data "));
        assert!(!in_connection(b"close, early-data-x"));
        assert!(!in_connection(b""));
    }
}
