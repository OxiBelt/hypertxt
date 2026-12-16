//! The 451 (Unavailable For Legal Reasons) status code (RFC 7725).
//!
//! A server answers 451 when a legal demand stops it from serving a
//! resource, and says in the body who demanded it and why. A `Link` field
//! with the relation `blocked-by` may name the entity that implements the
//! block, such as the server's operator or an intermediary, rather than
//! the one that demanded it (RFC 7725 §4). The answer is cacheable by
//! default (RFC 7725 §3, RFC 9111 §4.2.2).
//!
//! ```
//! use whitetext_core::legal;
//!
//! let head = legal::unavailable(Some("https://isp.example/blocking")).unwrap();
//! assert_eq!(head.status.as_u16(), 451);
//! assert_eq!(
//!     head.headers.get(legal::LINK).unwrap().as_bytes(),
//!     b"<https://isp.example/blocking>; rel=\"blocked-by\""
//! );
//! ```

use alloc::vec::Vec;
use core::fmt;

use crate::{HeaderName, HeaderValue, ResponseHead, StatusCode, Uri};

/// The `Link` field (RFC 8288), until the field names gain it.
pub const LINK: HeaderName = HeaderName::from_static("link");

/// A `blocked-by` target that is not an absolute URI or an absolute path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidBlockedBy;

impl fmt::Display for InvalidBlockedBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid blocked-by link target")
    }
}

impl core::error::Error for InvalidBlockedBy {}

/// The `Link` field value `<target>; rel="blocked-by"` (RFC 7725 §4),
/// for `target`, an `http` or `https` URI or an absolute path on this
/// server, without a fragment.
pub fn blocked_by(target: &str) -> Result<HeaderValue, InvalidBlockedBy> {
    // Only URI characters (RFC 3986 §2) and no fragment, so the value
    // stays one link.
    let uri_chars = target
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?[]@!$&'()*+,;=%".contains(&b));
    // `//host/...` would name another server.
    let valid = uri_chars
        && target != "*"
        && !target.starts_with("//")
        && Uri::from_bytes(target.as_bytes()).is_ok();
    if !valid {
        return Err(InvalidBlockedBy);
    }
    let mut value = Vec::with_capacity(target.len() + 20);
    value.push(b'<');
    value.extend_from_slice(target.as_bytes());
    value.extend_from_slice(b">; rel=\"blocked-by\"");
    HeaderValue::from_vec(value).map_err(|_| InvalidBlockedBy)
}

/// The head of a 451 answer, with a `blocked-by` link to `blocked_by` if
/// given. The application adds a body that explains the block.
pub fn unavailable(blocked_by: Option<&str>) -> Result<ResponseHead, InvalidBlockedBy> {
    let mut head = ResponseHead::new(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
    if let Some(target) = blocked_by {
        head.headers.append(LINK, self::blocked_by(target)?);
    }
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_the_blocking_entity() {
        assert_eq!(
            blocked_by("/legal").unwrap().as_bytes(),
            b"</legal>; rel=\"blocked-by\""
        );
        for bad in [
            "",
            "*",
            "legal",
            "https://x/#f",
            "https://x/a b",
            "/a>b",
            "<x>",
            "//evil/a",
            "/a\r\nb",
        ] {
            assert_eq!(blocked_by(bad), Err(InvalidBlockedBy), "{bad}");
        }
        let head = unavailable(None).unwrap();
        assert_eq!(head.status, StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        assert!(head.headers.is_empty());
        assert_eq!(unavailable(Some("x")).err(), Some(InvalidBlockedBy));
    }
}
