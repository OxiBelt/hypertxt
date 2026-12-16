//! Memento (RFC 7089): time-based access to the past states of a
//! resource, without I/O.
//!
//! An Original Resource (URI-R) has Mementos (URI-M), its states at past
//! datetimes; a TimeGate (URI-G) chooses one of them for the datetime a
//! client asks for with `Accept-Datetime`, and a TimeMap (URI-T) lists them
//! all. A Memento's response carries `Memento-Datetime`, and links of the
//! relation types `original`, `timegate`, `timemap` and `memento` connect
//! them (§2).
//!
//! - [`accept_datetime`], [`memento_datetime`] and [`parse_datetime`]
//!   read the datetimes, which must be IMF-fixdates in GMT with the exact
//!   case of RFC 7089 Figure 1 (and the right day of the week);
//!   [`ask`] adds `Accept-Datetime` to a request.
//! - [`TimeMap`] is the list of Mementos of a resource, in the
//!   `application/link-format` serialization (§5): reading, writing, and
//!   choosing the Memento for a datetime ([`TimeMap::select`]).
//! - [`timegate_redirect`] builds the answer of a TimeGate with the 302
//!   style of negotiation (§4.2.1), [`memento_fields`] the fields of a
//!   Memento's response, and [`original_links`] the links of an Original
//!   Resource's response.
//! - [`Links`] reads the Memento links and datetime of a response.
//!
//! ```
//! use whitetext_core::date::HttpDate;
//! use whitetext_core::memento::{self, Memento, TimeMap};
//! use whitetext_core::{HeaderMap, HeaderName, HeaderValue};
//!
//! let at = |s: &str| HttpDate::parse(s.as_bytes()).unwrap();
//! let map = TimeMap::new("http://a.example.org/")
//!     .unwrap()
//!     .with_memento(Memento::new("http://arxiv.example.net/web/20000620180259/", at("Tue, 20 Jun 2000 18:02:59 GMT")).unwrap())
//!     .with_memento(Memento::new("http://arxiv.example.net/web/20091027204954/", at("Tue, 27 Oct 2009 20:49:54 GMT")).unwrap());
//!
//! let mut request = HeaderMap::new();
//! memento::ask(&mut request, at("Thu, 31 May 2007 20:35:00 GMT"));
//! let head = memento::timegate_redirect(&request, &map, None);
//! assert_eq!(head.status.as_u16(), 302);
//! assert_eq!(
//!     head.headers.get(HeaderName::LOCATION).unwrap().as_bytes(),
//!     b"http://arxiv.example.net/web/20091027204954/",
//! );
//! ```

mod timemap;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use timemap::{Memento, TimeMap};

use crate::date::HttpDate;
use crate::link::Link;
use crate::{HeaderMap, HeaderName, HeaderValue, ResponseHead, StatusCode};

/// The `original` relation type (§2.2.1): from a TimeGate or a Memento to
/// its Original Resource.
pub const ORIGINAL: &str = "original";
/// The `timegate` relation type (§2.2.2).
pub const TIMEGATE: &str = "timegate";
/// The `timemap` relation type (§2.2.3).
pub const TIMEMAP: &str = "timemap";
/// The `memento` relation type (§2.2.4).
pub const MEMENTO: &str = "memento";
/// The media type of the link-value serialization of TimeMaps (§5, RFC
/// 6690).
pub const LINK_FORMAT: &str = "application/link-format";

/// A Memento value that is not valid: a datetime that is not an
/// IMF-fixdate in GMT, or a URI that a link cannot hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidMemento;

impl fmt::Display for InvalidMemento {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid Memento value")
    }
}

impl core::error::Error for InvalidMemento {}

/// Parses a datetime of `Accept-Datetime`, `Memento-Datetime` or of a
/// link attribute (§2.1.1): exactly an IMF-fixdate (`rfc1123-date`), in
/// GMT, with the case of Figure 1 and the right day of the week.
pub fn parse_datetime(bytes: &[u8]) -> Result<HttpDate, InvalidMemento> {
    let date = HttpDate::parse(bytes).map_err(|_| InvalidMemento)?;
    if date.to_header_value().as_bytes() == bytes {
        Ok(date)
    } else {
        Err(InvalidMemento)
    }
}

/// The datetime of the field `name`: `None` without it, an error if it is
/// not one valid datetime.
fn datetime_field(
    headers: &HeaderMap,
    name: &HeaderName,
) -> Option<Result<HttpDate, InvalidMemento>> {
    let mut lines = headers.get_all(name);
    let first = lines.next()?;
    if lines.next().is_some() {
        return Some(Err(InvalidMemento));
    }
    Some(parse_datetime(first.as_bytes()))
}

/// The `Accept-Datetime` of a request (§2.1.1). A TimeGate answers `400`
/// to one that is not valid (§4.5.3).
pub fn accept_datetime(headers: &HeaderMap) -> Option<Result<HttpDate, InvalidMemento>> {
    datetime_field(headers, &HeaderName::ACCEPT_DATETIME)
}

/// The `Memento-Datetime` of a response (§2.1.1): present, the response is
/// a Memento, a state of its Original Resource that will not change.
pub fn memento_datetime(headers: &HeaderMap) -> Option<Result<HttpDate, InvalidMemento>> {
    datetime_field(headers, &HeaderName::MEMENTO_DATETIME)
}

/// Asks for the state of a resource at `datetime`: sets `Accept-Datetime`.
pub fn ask(headers: &mut HeaderMap, datetime: HttpDate) {
    headers.insert(HeaderName::ACCEPT_DATETIME, datetime.to_header_value());
}

/// Adds `accept-datetime` to the `Vary` of `headers`, once.
fn vary_on_datetime(headers: &mut HeaderMap) {
    let listed = headers.get_all(HeaderName::VARY).any(|value| {
        crate::field::list(value.as_bytes())
            .any(|name| name.eq_ignore_ascii_case(b"accept-datetime") || name == b"*")
    });
    if !listed {
        headers.append(
            HeaderName::VARY,
            HeaderValue::from_static("accept-datetime"),
        );
    }
}

/// Appends `links` to `headers` as one `Link` field line.
fn append_links(headers: &mut HeaderMap, links: &[Link]) {
    if !links.is_empty() {
        headers.append(HeaderName::LINK, crate::link::to_header_value(links));
    }
}

/// The answer of a TimeGate for `map`'s Original Resource to a request
/// with `request` fields, in the 302 style of negotiation (§4.2.1):
///
/// - `302` with `Location` set to the Memento that [`TimeMap::select`]
///   chooses for the `Accept-Datetime` (the most recent one without it,
///   the first or last one outside their interval, §4.5.3);
/// - `400` for an `Accept-Datetime` that is not valid (§4.5.3);
/// - `404` if the TimeMap holds no Memento.
///
/// Each has `Vary: accept-datetime` and links to the Original Resource,
/// and to `timemap` (with `from` and `until`) when given; the `302` also
/// links to the first and last Mementos and the chosen one. It has no
/// `Memento-Datetime`. The caller adds `Content-Length: 0` or a body.
pub fn timegate_redirect(
    request: &HeaderMap,
    map: &TimeMap,
    timemap: Option<&str>,
) -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::FOUND);
    vary_on_datetime(&mut head.headers);
    let mut links = map.original_link().into_iter().collect::<Vec<_>>();
    links.extend(timemap.and_then(|uri| map.timemap_link(uri, TIMEMAP)));
    let datetime = match accept_datetime(request) {
        Some(Ok(datetime)) => Some(datetime),
        Some(Err(_)) => {
            head.status = StatusCode::BAD_REQUEST;
            append_links(&mut head.headers, &links);
            return head;
        }
        None => None,
    };
    let Some(index) = map.select(datetime) else {
        head.status = StatusCode::NOT_FOUND;
        append_links(&mut head.headers, &links);
        return head;
    };
    links.extend(map.navigation_links(index, false));
    let chosen = &map.mementos()[index];
    // A Memento URI is a URI reference without NUL, CR or LF.
    if let Ok(location) = HeaderValue::from_bytes(chosen.uri().as_bytes()) {
        head.headers.insert(HeaderName::LOCATION, location);
    }
    append_links(&mut head.headers, &links);
    head
}

/// Adds the fields of the response of the Memento at `index` of `map`
/// (§4.2.1) to `headers`: `Memento-Datetime`, and links to the Original
/// Resource, to `timegate` and `timemap` when given, and to the first,
/// last, previous and next Mementos. Nothing if `index` is out of range.
/// Such a response has no `Vary: accept-datetime`.
pub fn memento_fields(
    headers: &mut HeaderMap,
    map: &TimeMap,
    index: usize,
    timegate: Option<&str>,
    timemap: Option<&str>,
) {
    let Some(memento) = map.mementos().get(index) else {
        return;
    };
    headers.insert(
        HeaderName::MEMENTO_DATETIME,
        memento.datetime().to_header_value(),
    );
    let mut links: Vec<Link> = map.original_link().into_iter().collect();
    links.extend(timegate.and_then(|uri| Link::new(uri).ok()?.with_rel(TIMEGATE).ok()));
    links.extend(timemap.and_then(|uri| map.timemap_link(uri, TIMEMAP)));
    links.extend(map.navigation_links(index, true));
    append_links(headers, &links);
}

/// The links of the response of an Original Resource (§2.2): to its
/// TimeGate and TimeMap, each when given.
pub fn original_links(
    timegate: Option<&str>,
    timemap: Option<&str>,
) -> Result<Vec<Link>, InvalidMemento> {
    let mut links = Vec::new();
    if let Some(uri) = timegate {
        links.push(link(uri, TIMEGATE)?);
    }
    if let Some(uri) = timemap {
        links.push(
            link(uri, TIMEMAP)?
                .with_media_type(LINK_FORMAT)
                .map_err(|_| InvalidMemento)?,
        );
    }
    Ok(links)
}

fn link(uri: &str, rel: &str) -> Result<Link, InvalidMemento> {
    Link::new(uri)
        .and_then(|link| link.with_rel(rel))
        .map_err(|_| InvalidMemento)
}

/// The Memento information of a response (§2): its `Memento-Datetime`
/// and the targets of its Memento links, as sent (relative references
/// are to be resolved against the request URI). Links with an `anchor`
/// are about another context and are left out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Links {
    /// The `Memento-Datetime`, if valid: the response is a Memento.
    pub datetime: Option<HttpDate>,
    /// The Original Resource (`original`), if exactly one is linked.
    pub original: Option<String>,
    /// The TimeGates (`timegate`).
    pub timegates: Vec<String>,
    /// The TimeMaps (`timemap`).
    pub timemaps: Vec<String>,
    /// The Mementos with a valid `datetime` (`memento`).
    pub mementos: Vec<Memento>,
}

impl Links {
    /// The Memento information of a response with `headers`.
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let links = Link::parse_lines(headers.get_all(HeaderName::LINK).map(HeaderValue::as_bytes));
        let mut out = Self {
            datetime: memento_datetime(headers).and_then(Result::ok),
            ..Self::default()
        };
        let mut originals = Vec::new();
        for link in links.iter().filter(|link| link.anchor().is_none()) {
            let target = || String::from(link.target());
            if link.has_rel(ORIGINAL) {
                originals.push(target());
            }
            if link.has_rel(TIMEGATE) {
                out.timegates.push(target());
            }
            if link.has_rel(TIMEMAP) {
                out.timemaps.push(target());
            }
            if link.has_rel(MEMENTO)
                && let Some(memento) = Memento::from_link(link)
            {
                out.mementos.push(memento);
            }
        }
        // §2.2.1: exactly one `original` link.
        if originals.len() == 1 {
            out.original = originals.pop();
        }
        out
    }
}

#[cfg(test)]
mod tests;
