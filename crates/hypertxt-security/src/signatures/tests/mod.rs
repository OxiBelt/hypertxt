//! Tests of HTTP Message Signatures, on the examples of RFC 9421.

use alloc::string::String;
use alloc::vec::Vec;

use whitetext_core::{
    HeaderMap, HeaderName, HeaderValue, Method, PathAndQuery, RequestHead, ResponseHead, StatusCode,
};

mod components;
mod negative;
mod rfc;

/// A header map of `(name, value)` lines, in order.
pub(super) fn headers(lines: &[(&str, &str)]) -> HeaderMap {
    lines
        .iter()
        .map(|(n, v)| {
            (
                HeaderName::from_bytes(n.as_bytes()).unwrap(),
                HeaderValue::from_bytes(v.as_bytes()).unwrap(),
            )
        })
        .collect()
}

/// A request in origin form, its authority in `Host`, as HTTP/1.1
/// receives it.
pub(super) fn request(method: &str, target: &str, lines: &[(&str, &str)]) -> RequestHead {
    let method = Method::from_bytes(method.as_bytes()).unwrap();
    let path = PathAndQuery::from_bytes(target.as_bytes()).unwrap();
    let mut head = RequestHead::new(method, path);
    head.headers = headers(lines);
    head
}

/// A response.
pub(super) fn response(status: u16, lines: &[(&str, &str)]) -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
    head.headers = headers(lines);
    head
}

/// The Content-Digest of the test request (RFC 9421 Appendix B.2).
pub(super) const REQUEST_DIGEST: &str = concat!(
    "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+T",
    "aPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:",
);

/// The Content-Digest of the test response (RFC 9421 Appendix B.2).
// Used by the provider-backed tests only.
#[cfg_attr(not(feature = "rustcrypto"), allow(dead_code))]
pub(super) const RESPONSE_DIGEST: &str = concat!(
    "sha-512=:mEWXIS7MaLRuGgxOBdODa3xqM1XdEvxoYhvlCFJ41Q",
    "JgJc4GTsPp29l5oGX69wWdXymyU0rjJuahq4l5aGgfLQ==:",
);

/// `test-request` (RFC 9421 Appendix B.2).
pub(super) fn test_request() -> RequestHead {
    request(
        "POST",
        "/foo?param=Value&Pet=dog",
        &[
            ("Host", "example.com"),
            ("Date", "Tue, 20 Apr 2021 02:07:55 GMT"),
            ("Content-Type", "application/json"),
            ("Content-Digest", REQUEST_DIGEST),
            ("Content-Length", "18"),
        ],
    )
}

/// `test-response` (RFC 9421 Appendix B.2).
// Used by the provider-backed tests only.
#[cfg_attr(not(feature = "rustcrypto"), allow(dead_code))]
pub(super) fn test_response() -> ResponseHead {
    response(
        200,
        &[
            ("Date", "Tue, 20 Apr 2021 02:07:56 GMT"),
            ("Content-Type", "application/json"),
            ("Content-Digest", RESPONSE_DIGEST),
            ("Content-Length", "23"),
        ],
    )
}

/// The lines of a signature base, joined with newlines.
pub(super) fn base(lines: &[&str]) -> String {
    lines.join("\n")
}

/// The bytes of padded Base64.
// Used by the provider-backed tests only.
#[cfg_attr(not(feature = "rustcrypto"), allow(dead_code))]
pub(super) fn b64(s: &str) -> Vec<u8> {
    whitetext_core::sf::Item::parse(alloc::format!(":{s}:").as_bytes())
        .unwrap()
        .bare_item
        .as_byte_sequence()
        .unwrap()
        .to_vec()
}

/// The response and request of RFC 9421 §2.4.
pub(super) fn section_2_4() -> (ResponseHead, RequestHead) {
    let req = request(
        "POST",
        "/foo?param=Value&Pet=dog",
        &[
            ("Host", "example.com"),
            ("Date", "Tue, 20 Apr 2021 02:07:55 GMT"),
            ("Content-Digest", REQUEST_DIGEST),
            ("Content-Type", "application/json"),
            ("Content-Length", "18"),
        ],
    );
    let response = response(
        503,
        &[
            ("Date", "Tue, 20 Apr 2021 02:07:56 GMT"),
            ("Content-Type", "application/json"),
            ("Content-Length", "62"),
            (
                "Content-Digest",
                concat!(
                    "sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwn",
                    "HJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:",
                ),
            ),
        ],
    );
    (response, req)
}
