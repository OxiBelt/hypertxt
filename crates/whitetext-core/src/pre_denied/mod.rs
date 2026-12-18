//! The 419 (Purpose Declined) status code (draft-ietf-httpbis-pre-denied-01)
//! and the `Sec-Purpose` request field it answers, without I/O.
//!
//! A user agent marks requests it makes ahead of need, such as prefetches,
//! with `Sec-Purpose` (WHATWG Fetch, "`Sec-Purpose` header"). A server that
//! believes a full response to such a request would not help, and could
//! harm, declines it with 419 instead of 503 or 403, which operators
//! mistake for failures (draft §1, §2):
//!
//! ```
//! use whitetext_core::pre_denied::{self, Purpose};
//! use whitetext_core::{HeaderMap, HeaderName, HeaderValue, StatusCode};
//!
//! let mut headers = HeaderMap::new();
//! headers.insert(HeaderName::SEC_PURPOSE, HeaderValue::from_static("prefetch;prerender"));
//! let purpose = Purpose::from_headers(&headers).expect("a declared purpose");
//! assert!(purpose.is_prefetch());
//! assert!(purpose.has_param("prerender"));
//!
//! let head = pre_denied::declined();
//! assert_eq!(head.status, StatusCode::PURPOSE_DECLINED);
//! assert_eq!(head.headers.get(HeaderName::CACHE_CONTROL).unwrap(), "no-store");
//! ```
//!
//! What the draft asks of each party:
//!
//! - Origin servers and gateways acting for them (CDNs, reverse proxies)
//!   may send 419; proxies that do not act for the origin should not
//!   ([`Generator::may_send`]).
//! - The response is not for display: it should have zero-length content,
//!   and a recipient should discard any content it has
//!   ([`discards_content`]).
//! - 419 is not heuristically cacheable (RFC 9110 §15.1), and the response
//!   should not be cacheable at all, so [`declined`] adds
//!   `Cache-Control: no-store` (RFC 9111 §5.2.2.5).
//! - The status applies to that request only; a later request with the same
//!   purpose might succeed.
//!
//! The status code itself is [`StatusCode::PURPOSE_DECLINED`], available
//! without this feature. The draft's IANA section registers code 419; until
//! the draft is published, the code is provisional.
//!
//! A response with 419 can reveal internal state of the server, such as its
//! load (draft §4): a server that declines by policy should do so in a way
//! that does not depend on such state, or accept that it is visible.

use crate::sf::{BareItem, Item, Parameters, Token};
use crate::{HeaderMap, HeaderName, HeaderValue, ResponseHead, StatusCode};

/// The `prefetch` purpose, the only one that Fetch defines: the resource is
/// expected to be needed shortly.
pub const PREFETCH: &str = "prefetch";

/// The declared purpose of a request: the `Sec-Purpose` field, a
/// Structured Field Item whose value is a Token, with parameters (such as
/// `prerender` that the prerendering specifications add to `prefetch`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Purpose {
    token: Token,
    params: Parameters,
}

impl Purpose {
    /// A purpose without parameters, such as `prefetch` ([`PREFETCH`]).
    pub fn new(token: Token) -> Self {
        Self {
            token,
            params: Parameters::new(),
        }
    }

    /// The declared purpose of a request with `headers`: `None` when
    /// `Sec-Purpose` is absent or is to be ignored, because it does not
    /// parse as an Item, sent as one or several field lines (RFC 9651 §4.2),
    /// or its value is not a Token.
    pub fn from_headers(headers: &HeaderMap) -> Option<Self> {
        let mut lines = headers.get_all(HeaderName::SEC_PURPOSE).peekable();
        lines.peek()?;
        let item = Item::parse_lines(lines).ok()?;
        match item.bare_item {
            BareItem::Token(token) => Some(Self {
                token,
                params: item.params,
            }),
            _ => None,
        }
    }

    /// The purpose's token, such as `prefetch`. Tokens are case-sensitive.
    pub fn token(&self) -> &str {
        self.token.as_str()
    }

    /// Whether the purpose is `prefetch`, with or without parameters.
    pub fn is_prefetch(&self) -> bool {
        self.token() == PREFETCH
    }

    /// The parameters of the purpose.
    pub fn params(&self) -> &Parameters {
        &self.params
    }

    /// Whether the purpose has the parameter `name`, whatever its value.
    pub fn has_param(&self, name: &str) -> bool {
        self.params.contains_key(name)
    }

    /// The field value. Fails only if a parameter cannot be serialized,
    /// such as a non-ASCII String.
    pub fn to_header_value(&self) -> Result<HeaderValue, crate::sf::SerializeError> {
        Item {
            bare_item: BareItem::Token(self.token.clone()),
            params: self.params.clone(),
        }
        .to_header_value()
    }

    /// Sets the purpose of a request with `headers`, replacing any
    /// `Sec-Purpose` it has.
    pub fn apply(&self, headers: &mut HeaderMap) -> Result<(), crate::sf::SerializeError> {
        headers.insert(HeaderName::SEC_PURPOSE, self.to_header_value()?);
        Ok(())
    }
}

/// Marks a request with `headers` as a prefetch: `Sec-Purpose: prefetch`,
/// replacing any declared purpose, as Fetch does for requests whose
/// initiator is `prefetch`.
pub fn mark_prefetch(headers: &mut HeaderMap) {
    headers.insert(HeaderName::SEC_PURPOSE, HeaderValue::from_static(PREFETCH));
}

/// Whether a request with `headers` declares a purpose at all: whether it
/// has a valid `Sec-Purpose` field.
pub fn has_purpose(headers: &HeaderMap) -> bool {
    Purpose::from_headers(headers).is_some()
}

/// The head of a 419 (Purpose Declined) response (draft §2), to send with
/// no content: `Cache-Control: no-store`, so that no cache reuses it.
pub fn declined() -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::PURPOSE_DECLINED);
    head.headers.insert(
        HeaderName::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    head
}

/// Whether a recipient of a response with `status` should discard its
/// content: whether `status` is 419 (draft §2: the response is not for
/// display, and any content sent should be discarded).
pub fn discards_content(status: StatusCode) -> bool {
    status == StatusCode::PURPOSE_DECLINED
}

/// Who would generate a 419 response (draft §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Generator {
    /// The origin server.
    Origin,
    /// A gateway acting on behalf of the origin, such as a CDN or a reverse
    /// proxy.
    Gateway,
    /// A proxy that does not act on behalf of the origin, such as a
    /// forward proxy.
    Proxy,
}

impl Generator {
    /// Whether this party may send 419: origins and gateways may, proxies
    /// should not.
    pub fn may_send(self) -> bool {
        !matches!(self, Self::Proxy)
    }
}

#[cfg(test)]
mod tests;
