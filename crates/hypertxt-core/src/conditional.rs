//! Conditional requests (RFC 9110 §13).
//!
//! A request's preconditions ([`Preconditions::from_headers`]: `If-Match`,
//! `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since` and
//! `If-Range`) are evaluated against the current state of the target
//! resource ([`Validators`]) in the order of §13.2.2, which gives the
//! [`Outcome`]: go on, `304 Not Modified` or `412 Precondition Failed`.
//! [`Preconditions::range_applies`] decides whether a `Range` is honoured
//! (§13.1.5), and [`not_modified`] builds the head of a `304` from the
//! head of the `200` it stands for (§15.4.5).
//!
//! The server decides when preconditions apply: §13.2.1 asks it to ignore
//! them when the response without them would not be a `2xx` or `412`
//! (for example a `404`, or a request it will refuse anyway), and for
//! methods such as `CONNECT`, `OPTIONS` and `TRACE`, which are not about a
//! representation.
//!
//! ```
//! use hypertxt_core::conditional::{Outcome, Preconditions, Validators};
//! use hypertxt_core::etag::EntityTag;
//! use hypertxt_core::{HeaderMap, HeaderName, HeaderValue, Method};
//!
//! let mut headers = HeaderMap::new();
//! headers.append(HeaderName::IF_NONE_MATCH, HeaderValue::from_static("W/\"v1\", \"v2\""));
//! let preconditions = Preconditions::from_headers(&headers);
//!
//! let etag = EntityTag::strong("v1").unwrap();
//! let current = Validators::new().etag(&etag);
//! assert_eq!(preconditions.evaluate(&Method::GET, &current), Outcome::NotModified);
//! assert_eq!(preconditions.evaluate(&Method::PUT, &current), Outcome::PreconditionFailed);
//! ```

use alloc::vec::Vec;

use crate::date::HttpDate;
use crate::etag::EntityTag;
use crate::field;
use crate::{HeaderMap, HeaderName, HeaderValue, Method, ResponseHead, StatusCode};

/// The value of `If-Match` or `If-None-Match`: `*` or a list of entity
/// tags (RFC 9110 §13.1.1, §13.1.2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EntityTags {
    /// `*`: any current representation.
    Any,
    /// The listed entity tags.
    List(Vec<EntityTag>),
}

impl EntityTags {
    /// Parses the field lines of an `If-Match` or `If-None-Match` (the
    /// list may span several lines). `*` must be the whole value.
    pub fn parse<'a>(
        lines: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, field::InvalidField> {
        let mut tags = Vec::new();
        let mut any = false;
        let mut lines_seen = 0usize;
        for line in lines {
            lines_seen += 1;
            if field::trim_ows(line) == b"*" {
                any = true;
            } else {
                tags.extend(EntityTag::parse_list(line)?);
            }
        }
        match (any, lines_seen) {
            (true, 1) => Ok(Self::Any),
            (true, _) => Err(field::InvalidField),
            (false, _) => Ok(Self::List(tags)),
        }
    }

    /// Whether a current representation with entity tag `etag` (if it has
    /// one) matches: `*` matches any representation, a list matches by
    /// strong comparison (`If-Match`) or by weak comparison
    /// (`If-None-Match`).
    fn matches(&self, exists: bool, etag: Option<&EntityTag>, strong: bool) -> bool {
        match self {
            Self::Any => exists,
            // A missing resource has no current entity tag.
            Self::List(tags) => {
                exists
                    && etag.is_some_and(|etag| {
                        tags.iter().any(|tag| {
                            if strong {
                                tag.strong_eq(etag)
                            } else {
                                tag.weak_eq(etag)
                            }
                        })
                    })
            }
        }
    }
}

/// The value of `If-Range` (RFC 9110 §13.1.5): an entity tag or a date.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IfRange {
    /// An entity tag, compared strongly.
    Tag(EntityTag),
    /// A date, compared exactly with the last modification date.
    Date(HttpDate),
}

impl IfRange {
    /// Parses an `If-Range` value.
    pub fn parse(bytes: &[u8]) -> Result<Self, field::InvalidField> {
        let bytes = field::trim_ows(bytes);
        if let Ok(tag) = EntityTag::parse(bytes) {
            return Ok(Self::Tag(tag));
        }
        HttpDate::parse(bytes)
            .map(Self::Date)
            .map_err(|_| field::InvalidField)
    }
}

/// The current state of the target resource, which preconditions are
/// evaluated against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Validators<'a> {
    /// Whether the resource has a current representation.
    pub exists: bool,
    /// The entity tag of the selected representation, if it has one.
    pub etag: Option<&'a EntityTag>,
    /// The last modification date of the selected representation, if it
    /// has one.
    pub last_modified: Option<HttpDate>,
}

impl Default for Validators<'_> {
    /// [`Validators::new`].
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> Validators<'a> {
    /// An existing representation without validators.
    pub fn new() -> Self {
        Self {
            exists: true,
            etag: None,
            last_modified: None,
        }
    }

    /// A resource without a current representation (as for a `PUT` that
    /// creates it).
    pub fn missing() -> Self {
        Self {
            exists: false,
            ..Self::new()
        }
    }

    /// With the entity tag `etag`.
    pub fn etag(mut self, etag: &'a EntityTag) -> Self {
        self.etag = Some(etag);
        self
    }

    /// With the last modification date `date`.
    pub fn last_modified(mut self, date: HttpDate) -> Self {
        self.last_modified = Some(date);
        self
    }
}

/// What the preconditions of a request call for (RFC 9110 §13.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Outcome {
    /// Every precondition holds (or none applies): perform the method.
    Proceed,
    /// A `GET` or `HEAD` whose representation has not changed: respond
    /// `304 Not Modified`.
    NotModified,
    /// A precondition failed: respond `412 Precondition Failed`.
    PreconditionFailed,
}

impl Outcome {
    /// The status code to respond with, if not [`Proceed`](Self::Proceed).
    pub fn status(self) -> Option<StatusCode> {
        match self {
            Self::Proceed => None,
            Self::NotModified => Some(StatusCode::NOT_MODIFIED),
            Self::PreconditionFailed => Some(StatusCode::PRECONDITION_FAILED),
        }
    }
}

/// The preconditions of a request (RFC 9110 §13.1).
///
/// A date field that is not a valid HTTP-date or has several field lines
/// is ignored, as §13.1.3 and §13.1.4 require. An `If-Match` that does not
/// parse matches nothing, so that a write it was meant to guard fails
/// rather than goes ahead; an `If-None-Match` that does not parse is
/// ignored; an `If-Range` that does not parse never matches, so the whole
/// representation is sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Preconditions {
    /// `If-Match`.
    pub if_match: Option<EntityTags>,
    /// `If-None-Match`.
    pub if_none_match: Option<EntityTags>,
    /// `If-Modified-Since`.
    pub if_modified_since: Option<HttpDate>,
    /// `If-Unmodified-Since`.
    pub if_unmodified_since: Option<HttpDate>,
    /// `If-Range`; `Some(None)` if present but invalid.
    pub if_range: Option<Option<IfRange>>,
}

fn single_date(headers: &HeaderMap, name: HeaderName) -> Option<HttpDate> {
    let mut lines = headers.get_all(name);
    let first = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    HttpDate::parse(first.as_bytes()).ok()
}

impl Preconditions {
    /// The preconditions in `headers`.
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let tags = |name: HeaderName| {
            let mut lines = headers.get_all(name).map(HeaderValue::as_bytes).peekable();
            lines.peek()?;
            Some(EntityTags::parse(lines))
        };
        Self {
            if_match: tags(HeaderName::IF_MATCH)
                .map(|tags| tags.unwrap_or(EntityTags::List(Vec::new()))),
            if_none_match: tags(HeaderName::IF_NONE_MATCH).and_then(Result::ok),
            if_modified_since: single_date(headers, HeaderName::IF_MODIFIED_SINCE),
            if_unmodified_since: single_date(headers, HeaderName::IF_UNMODIFIED_SINCE),
            if_range: {
                let mut lines = headers.get_all(HeaderName::IF_RANGE);
                match (lines.next(), lines.next()) {
                    (None, _) => None,
                    (Some(value), None) => Some(IfRange::parse(value.as_bytes()).ok()),
                    (Some(_), Some(_)) => Some(None),
                }
            },
        }
    }

    /// Whether the request has no precondition.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Evaluates the preconditions for a request with `method` against
    /// `current`, in the order of §13.2.2.
    pub fn evaluate(&self, method: &Method, current: &Validators<'_>) -> Outcome {
        let get_or_head = *method == Method::GET || *method == Method::HEAD;
        // Step 1, else step 2.
        if let Some(if_match) = &self.if_match {
            if !if_match.matches(current.exists, current.etag, true) {
                return Outcome::PreconditionFailed;
            }
        } else if let (Some(since), Some(modified)) =
            (self.if_unmodified_since, current.last_modified)
            && modified > since
        {
            return Outcome::PreconditionFailed;
        }
        // Step 3, else step 4.
        if let Some(if_none_match) = &self.if_none_match {
            if if_none_match.matches(current.exists, current.etag, false) {
                return if get_or_head {
                    Outcome::NotModified
                } else {
                    Outcome::PreconditionFailed
                };
            }
        } else if get_or_head
            && let (Some(since), Some(modified)) = (self.if_modified_since, current.last_modified)
            && modified <= since
        {
            return Outcome::NotModified;
        }
        Outcome::Proceed
    }

    /// Whether a `Range` in a `GET` with these preconditions is honoured
    /// (step 5, §13.1.5): without `If-Range`, or when its entity tag
    /// matches the current one by strong comparison, or its date equals
    /// the last modification date. Otherwise the whole representation is
    /// sent. A date in `If-Range` should only be trusted when the last
    /// modification date is a strong validator (§8.8.2.2); callers that
    /// cannot tell leave `last_modified` out of `current`.
    pub fn range_applies(&self, current: &Validators<'_>) -> bool {
        match &self.if_range {
            None => true,
            Some(None) => false,
            Some(Some(IfRange::Tag(tag))) => current.etag.is_some_and(|etag| tag.strong_eq(etag)),
            Some(Some(IfRange::Date(date))) => current.last_modified == Some(*date),
        }
    }
}

/// The fields a `304 Not Modified` carries from the `200` it stands for
/// (RFC 9110 §15.4.5).
const NOT_MODIFIED_FIELDS: [HeaderName; 6] = [
    HeaderName::CACHE_CONTROL,
    HeaderName::CONTENT_LOCATION,
    HeaderName::DATE,
    HeaderName::ETAG,
    HeaderName::EXPIRES,
    HeaderName::VARY,
];

/// The head of a `304 Not Modified` for the `200` response `ok`: its
/// `Cache-Control`, `Content-Location`, `Date`, `ETag`, `Expires` and
/// `Vary` fields, and `Last-Modified` too, which helps caches (§15.4.5
/// allows it).
pub fn not_modified(ok: &ResponseHead) -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::NOT_MODIFIED);
    head.version = ok.version;
    for name in NOT_MODIFIED_FIELDS
        .iter()
        .chain(core::iter::once(&HeaderName::LAST_MODIFIED))
    {
        for value in ok.headers.get_all(name) {
            head.headers.append(name.clone(), value.clone());
        }
    }
    head
}

#[cfg(test)]
#[path = "conditional_tests.rs"]
mod tests;
