//! Incremental forwarding of HTTP messages (RFC 10036), without I/O.
//!
//! The `Incremental` field asks intermediaries to forward a message's
//! content as it arrives instead of buffering the whole message (§3). It
//! is a Structured Field Item; only a Boolean is valid, any other value is
//! ignored, and unknown parameters are ignored:
//!
//! ```
//! use whitetext_core::incremental;
//! use whitetext_core::{HeaderMap, HeaderName};
//!
//! let mut headers = HeaderMap::new();
//! headers.append(HeaderName::INCREMENTAL, incremental::header_value(true));
//! assert_eq!(incremental::from_headers(&headers), Some(true));
//! assert!(incremental::wants_incremental(&headers));
//! ```
//!
//! An intermediary that refuses to forward a message incrementally must
//! answer with an error rather than buffer it (§3): [`refusal`] builds the
//! response head that §4 recommends, with its `Proxy-Status` field
//! (RFC 9209).
//!
//! The field applies to one message: a request and its response each need
//! it to be forwarded incrementally in both directions.

use alloc::string::String;
use core::fmt;

use crate::sf::{BareItem, Item, Key, List, ListEntry, SerializeError, Token};
use crate::{HeaderMap, HeaderName, HeaderValue, ResponseHead, StatusCode};

/// The value of `Incremental` in `headers`: `Some(true)` for `?1`,
/// `Some(false)` for `?0`, and `None` when the field is absent or is to be
/// ignored, because it does not parse as an Item, is not a Boolean, or was
/// sent in several field lines (RFC 10036 §3, RFC 9651 §4.2). Parameters
/// are ignored.
pub fn from_headers(headers: &HeaderMap) -> Option<bool> {
    let mut lines = headers.get_all(HeaderName::INCREMENTAL).peekable();
    lines.peek()?;
    Item::parse_lines(lines)
        .ok()
        .and_then(|item| item.bare_item.as_boolean())
}

/// Whether `headers` ask for incremental forwarding: `Incremental: ?1`.
pub fn wants_incremental(headers: &HeaderMap) -> bool {
    from_headers(headers) == Some(true)
}

/// The field value: `?1` to ask for incremental forwarding, `?0` for the
/// default behavior of RFC 9110, which lets intermediaries buffer.
pub fn header_value(incremental: bool) -> HeaderValue {
    HeaderValue::from_static(if incremental { "?1" } else { "?0" })
}

/// The `Proxy-Status` error type (RFC 9209 §2.3) of an intermediary that
/// refuses to forward a message incrementally (RFC 10036 §5).
pub const INCREMENTAL_REFUSED: &str = "incremental_refused";

/// The `Proxy-Status` error type (RFC 9209 §2.3.12) of an intermediary
/// that reached its limit of concurrent incremental requests (RFC 10036
/// §4.2).
pub const CONNECTION_LIMIT_REACHED: &str = "connection_limit_reached";

/// Why an intermediary refuses to forward a message incrementally (RFC
/// 10036 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The intermediary needs the whole content, such as to inspect it
    /// (§4.1): 501 (Not Implemented) with `incremental_refused`.
    Permanent,
    /// The intermediary has no capacity left for incremental messages
    /// (§4.2): 429 (Too Many Requests) with `connection_limit_reached`.
    Temporary,
}

impl Refusal {
    /// The status code of the refusal.
    pub fn status(self) -> StatusCode {
        match self {
            Self::Permanent => StatusCode::NOT_IMPLEMENTED,
            Self::Temporary => StatusCode::TOO_MANY_REQUESTS,
        }
    }

    /// The `Proxy-Status` error type of the refusal.
    pub fn error_type(self) -> &'static str {
        match self {
            Self::Permanent => INCREMENTAL_REFUSED,
            Self::Temporary => CONNECTION_LIMIT_REACHED,
        }
    }
}

/// The response head with which the intermediary `proxy` refuses to
/// forward a message incrementally (RFC 10036 §4): the status of `refusal`
/// and a `Proxy-Status` field that names `proxy` with the error type of
/// `refusal` (RFC 9209 §2). `proxy` identifies the intermediary, such as
/// its host name; it becomes a Token when it has Token syntax and a String
/// otherwise, and must be printable ASCII.
pub fn refusal(proxy: &str, refusal: Refusal) -> Result<ResponseHead, InvalidProxyName> {
    if proxy.is_empty() {
        return Err(InvalidProxyName);
    }
    let name = match Token::new(proxy) {
        Ok(token) => BareItem::Token(token),
        Err(_) => BareItem::String(String::from(proxy)),
    };
    let error = Token::new(refusal.error_type()).map_err(|_| InvalidProxyName)?;
    let key = Key::new("error").map_err(|_| InvalidProxyName)?;
    let item = Item::new(name).with_param(key, error);
    let value = List(alloc::vec![ListEntry::Item(item)])
        .to_header_value()
        .map_err(|_: SerializeError| InvalidProxyName)?;
    let mut head = ResponseHead::new(refusal.status());
    head.headers.insert(HeaderName::PROXY_STATUS, value);
    Ok(head)
}

/// The intermediary's name cannot be sent in `Proxy-Status`: it is empty
/// or not printable ASCII.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidProxyName;

impl fmt::Display for InvalidProxyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid intermediary name for Proxy-Status")
    }
}

impl core::error::Error for InvalidProxyName {}

#[cfg(test)]
mod tests;
