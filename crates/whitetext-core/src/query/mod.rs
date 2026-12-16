//! The QUERY method (RFC 10008), without I/O.
//!
//! [`Method::QUERY`] itself is always available: it is a registered,
//! safe and idempotent method. This module adds what a client or a server
//! needs around it:
//!
//! - [`AcceptQuery`]: the `Accept-Query` response field (RFC 10008 §3), a
//!   Structured Field List of the media ranges a resource takes as query
//!   content;
//! - [`check_request`]: the checks a server makes before processing a
//!   QUERY request, with the status code each failure calls for (§2,
//!   §2.1);
//! - [`redirect_method`]: the method of the request that follows a
//!   redirection of a QUERY request (§2.5).
//!
//! ```
//! use whitetext_core::query::{AcceptQuery, check_request};
//! use whitetext_core::{HeaderName, HeaderValue, Method, PathAndQuery, RequestHead, StatusCode};
//!
//! let accepted = AcceptQuery::parse(br#""application/jsonpath", application/sql;charset="UTF-8""#)?;
//! let mut head = RequestHead::new(Method::QUERY, PathAndQuery::ROOT);
//! head.headers.append(HeaderName::CONTENT_TYPE, HeaderValue::from_static("application/json"));
//! let error = check_request(&head, Some(&accepted)).unwrap_err();
//! assert_eq!(error.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! Whether the content is consistent with its media type, and whether the
//! query can be processed (422, Unprocessable Content), depends on the
//! query format and is left to the application. Responses to QUERY are
//! cacheable, with a cache key that covers the request content (§2.7).

mod media;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

pub use media::{InvalidMediaRange, MediaRange};

use crate::media_type::MediaType;

use crate::sf::{BareItem, Item, Key, List, ListEntry, SerializeError, Token};
use crate::{HeaderName, HeaderValue, Method, RequestHead, StatusCode};

/// The `Accept-Query` field (RFC 10008 §3): the media ranges a resource
/// accepts as QUERY content.
///
/// The order of the ranges carries no meaning, but is kept, and two
/// fields compare equal only with their ranges in the same order. An
/// empty field accepts nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AcceptQuery {
    ranges: Vec<MediaRange>,
}

impl AcceptQuery {
    /// The field for `ranges`.
    pub fn new(ranges: Vec<MediaRange>) -> Self {
        Self { ranges }
    }

    /// Parses one field line.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidAcceptQuery> {
        Self::from_list(&List::parse(value).map_err(|_| InvalidAcceptQuery)?)
    }

    /// Parses the field from all its field lines, such as
    /// `headers.get_all(HeaderName::ACCEPT_QUERY)` (RFC 9651 §4.2).
    pub fn parse_lines<I>(lines: I) -> Result<Self, InvalidAcceptQuery>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        Self::from_list(&List::parse_lines(lines).map_err(|_| InvalidAcceptQuery)?)
    }

    /// The members of a Structured Field List: each a Token or a String
    /// holding `type/subtype`, with String or Token parameters, which mean
    /// the same (§3). Anything else makes the whole field invalid, and
    /// RFC 9651 §4.2 then has the recipient ignore it.
    pub fn from_list(list: &List) -> Result<Self, InvalidAcceptQuery> {
        let ranges = list
            .iter()
            .map(|entry| {
                let ListEntry::Item(item) = entry else {
                    return Err(InvalidAcceptQuery);
                };
                let essence = text(&item.bare_item).ok_or(InvalidAcceptQuery)?;
                let mut range = MediaRange::parse(essence).map_err(|_| InvalidAcceptQuery)?;
                for (key, value) in item.params.iter() {
                    let value = text(value).ok_or(InvalidAcceptQuery)?;
                    range = range
                        .with_param(key.as_str(), value)
                        .map_err(|_| InvalidAcceptQuery)?;
                }
                Ok(range)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { ranges })
    }

    /// The media ranges.
    pub fn ranges(&self) -> &[MediaRange] {
        &self.ranges
    }

    /// Whether `media_type` is in one of the ranges.
    pub fn accepts(&self, media_type: &MediaType) -> bool {
        self.ranges.iter().any(|range| range.matches(media_type))
    }

    /// The field as a Structured Field List: a Token where the media range
    /// or parameter value has Token syntax, a String otherwise (§3).
    pub fn to_list(&self) -> List {
        List(
            self.ranges
                .iter()
                .map(|range| {
                    let mut item = Item::new(token_or_string(range.to_string()));
                    for (name, value) in range.params() {
                        // `MediaRange::with_param` takes only Keys, once.
                        if let Ok(key) = Key::new(name) {
                            item.params.insert(key, token_or_string(value.into()));
                        }
                    }
                    ListEntry::Item(item)
                })
                .collect(),
        )
    }

    /// The field value; fails for an empty field, which is omitted
    /// instead, or a value that is not printable ASCII.
    pub fn to_header_value(&self) -> Result<HeaderValue, SerializeError> {
        self.to_list().to_header_value()
    }
}

fn text(item: &BareItem) -> Option<&str> {
    match item {
        BareItem::Token(token) => Some(token.as_str()),
        BareItem::String(string) => Some(string),
        _ => None,
    }
}

fn token_or_string(text: String) -> BareItem {
    match Token::new(text.clone()) {
        Ok(token) => BareItem::Token(token),
        Err(_) => BareItem::String(text),
    }
}

/// The `Accept-Query` field is not a List of media ranges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidAcceptQuery;

impl fmt::Display for InvalidAcceptQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid Accept-Query field")
    }
}

impl core::error::Error for InvalidAcceptQuery {}

/// Checks a QUERY request before it is processed, and returns the media
/// type of its content.
///
/// The request must have exactly one valid `Content-Type` that names a
/// media type, not a range such as `text/*`: the server must not guess
/// the type of the query from its content (RFC 10008 §2, §2.1). With
/// `accepted`, the media type must also be in one of its ranges; a 415
/// response then lists them in `Accept-Query`. The method is not checked:
/// the caller routes QUERY requests here.
pub fn check_request(
    head: &RequestHead,
    accepted: Option<&AcceptQuery>,
) -> Result<MediaType, QueryError> {
    let mut values = head.headers.get_all(HeaderName::CONTENT_TYPE);
    let value = values.next().ok_or(QueryError::MissingContentType)?;
    if values.next().is_some() {
        return Err(QueryError::InvalidContentType);
    }
    let media_type =
        MediaType::parse(value.as_bytes()).map_err(|_| QueryError::InvalidContentType)?;
    // `*` is a token, but a media range such as `*/*` or `text/*` does not
    // name the type of the content.
    if media_type.type_() == "*" || media_type.subtype() == "*" {
        return Err(QueryError::InvalidContentType);
    }
    if accepted.is_some_and(|accepted| !accepted.accepts(&media_type)) {
        return Err(QueryError::UnsupportedMediaType);
    }
    Ok(media_type)
}

/// Why a QUERY request cannot be processed (RFC 10008 §2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum QueryError {
    /// The request has no `Content-Type`.
    MissingContentType,
    /// `Content-Type` is malformed or given more than once.
    InvalidContentType,
    /// The resource does not accept the media type as query content.
    UnsupportedMediaType,
}

impl QueryError {
    /// The status code of the response: 400 (Bad Request) or 415
    /// (Unsupported Media Type).
    pub fn status(self) -> StatusCode {
        match self {
            Self::MissingContentType | Self::InvalidContentType => StatusCode::BAD_REQUEST,
            Self::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        }
    }
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingContentType => "QUERY request without Content-Type",
            Self::InvalidContentType => "QUERY request with an invalid Content-Type",
            Self::UnsupportedMediaType => "QUERY content of an unsupported media type",
        })
    }
}

impl core::error::Error for QueryError {}

/// The method of the request that follows a redirection with `status` of
/// a QUERY request (RFC 10008 §2.5), or `None` if `status` does not
/// redirect.
///
/// 301, 302, 307 and 308 repeat the QUERY, with its content, at the new
/// target: the exceptions that turn a redirected POST into a GET do not
/// apply. 303 (See Other) retrieves the result with a GET.
pub fn redirect_method(status: StatusCode) -> Option<Method> {
    match status.as_u16() {
        301 | 302 | 307 | 308 => Some(Method::QUERY),
        303 => Some(Method::GET),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
