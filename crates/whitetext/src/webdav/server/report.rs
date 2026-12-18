//! `REPORT` (RFC 3253 §3.6): the reports of the extensions, chosen by
//! the root element of the request body, and what they share.

#[cfg(any(feature = "caldav", feature = "carddav"))]
use std::fs::Metadata;

#[cfg(feature = "carddav")]
use whitetext_core::webdav::xml::Element;
use whitetext_core::webdav::xml::{self, Name};
use whitetext_core::webdav::{Condition, Depth, Response as DavResponse};
#[cfg(feature = "carddav")]
use whitetext_core::webdav::{Outcome, PropStat};

use super::path::DavPath;
use super::{Exchange, Found, Inner, error, status};
use crate::{Body, HeaderName, Response, StatusCode};

/// `DAV:supported-report` (RFC 3253 §3.6): the resource does not
/// support the report the request asks for.
const SUPPORTED_REPORT: Name = Name::dav("supported-report");

/// `DAV:number-of-matches-within-limits` (RFC 3744 §9.2, RFC 4791 §7.8,
/// RFC 6352 §8.6.2, RFC 6578 §3.6).
const NUMBER_OF_MATCHES_WITHIN_LIMITS: Name = Name::dav("number-of-matches-within-limits");

/// What a report is asked of.
pub(super) struct Target {
    /// The request URI.
    pub(super) path: DavPath,
    pub(super) found: Found,
    /// The `Depth` field; reports default to 0 (RFC 3253 §3.6).
    pub(super) depth: Option<Depth>,
    /// The request's authority, which absolute `DAV:href`s of this
    /// server name.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub(super) authority: Option<String>,
}

impl Target {
    /// The href of the request URI.
    pub(super) fn href(&self) -> String {
        self.path.href(matches!(self.found, Found::Collection(_)))
    }

    /// The path a `DAV:href` of the request names on this server.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub(super) fn resolve(&self, href: &str) -> Option<DavPath> {
        let reference = whitetext_core::webdav::SimpleRef::parse(href.trim().as_bytes()).ok()?;
        super::path::local(&reference, self.authority.as_deref())
    }

    /// Whether a multiget may name `path` (RFC 4791 §7.9, RFC 6352
    /// §8.7): a resource below the request URI if it is a collection,
    /// or the request URI itself.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub(super) fn holds(&self, path: &DavPath) -> bool {
        match self.found {
            Found::Collection(_) => path.starts_with(&self.path) && *path != self.path,
            _ => *path == self.path,
        }
    }
}

impl Inner {
    /// `REPORT`: the report the root element of the body names, if the
    /// server serves it; 403 (Forbidden) with `DAV:supported-report`
    /// otherwise.
    pub(super) async fn report(
        &self,
        exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        let depth = match exchange.single(HeaderName::DEPTH)? {
            Some(value) => {
                Some(Depth::parse(value.as_bytes()).map_err(|_| status(StatusCode::BAD_REQUEST))?)
            }
            None => None,
        };
        let found = self.find(&exchange.path).await?;
        if !found.exists() {
            return Err(status(StatusCode::NOT_FOUND));
        }
        self.check_if(&exchange).await?;
        let target = Target {
            path: exchange.path.clone(),
            found,
            depth,
            #[cfg(any(feature = "caldav", feature = "carddav"))]
            authority: exchange.authority(),
        };
        let body = self.xml_body(exchange.body).await?;
        let root = xml::parse(&body, &self.limits).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        #[cfg(feature = "webdav-sync")]
        if self.synchronizes() && root.name == whitetext_core::webdav_sync::SYNC_COLLECTION {
            return self.sync_collection(&target, &root).await;
        }
        #[cfg(feature = "caldav")]
        if self.calendars() {
            use whitetext_core::caldav;
            match &root.name {
                name if *name == caldav::CALENDAR_QUERY => {
                    return self.calendar_query(&target, &root).await;
                }
                name if *name == caldav::CALENDAR_MULTIGET => {
                    return self.calendar_multiget(&target, &root).await;
                }
                name if *name == caldav::FREE_BUSY_QUERY => {
                    return self.free_busy_query(&target, &root).await;
                }
                _ => {}
            }
        }
        #[cfg(feature = "carddav")]
        if self.address_books() {
            use whitetext_core::carddav;
            match &root.name {
                name if *name == carddav::ADDRESSBOOK_QUERY => {
                    return self.addressbook_query(&target, &root).await;
                }
                name if *name == carddav::ADDRESSBOOK_MULTIGET => {
                    return self.addressbook_multiget(&target, &root).await;
                }
                _ => {}
            }
        }
        Err(unsupported_report())
    }

    /// The objects a query of `kind` searches (RFC 4791 §7.8, RFC 6352
    /// §8.6): the request URI if it is an object of a collection of
    /// `kind`, or the objects of such a collection with `Depth` 1 (or
    /// infinity, which reaches no more objects, since typed collections
    /// hold none at depth 2), none with `Depth` 0. Other resources do
    /// not support the report. More members than the listing limit get
    /// 507 (Insufficient Storage).
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub(super) async fn query_scope(
        &self,
        target: &Target,
        kind: super::collection::Kind,
    ) -> Result<(super::collection::Collection, Vec<(DavPath, Metadata)>), Response<Body>> {
        let (collection, objects) = match &target.found {
            Found::File(metadata) => {
                let collection = self.parent_collection(&target.path).await?;
                (collection, vec![(target.path.clone(), metadata.clone())])
            }
            Found::Collection(_) => {
                let collection = self.collection(&target.path).await?;
                let mut objects = Vec::new();
                if collection.is_some() && !matches!(target.depth, None | Some(Depth::Zero)) {
                    for member in self.members(&target.path, true).await?.members {
                        if member.metadata.is_file() {
                            objects.push((target.path.join(&member.name), member.metadata));
                        }
                    }
                }
                (collection, objects)
            }
            _ => (None, Vec::new()),
        };
        match collection {
            Some(collection) if collection.kind == kind => Ok((collection, objects)),
            _ => Err(unsupported_report()),
        }
    }
}

#[cfg(any(feature = "caldav", feature = "carddav"))]
impl Inner {
    /// Checks the request URI of a multiget of `kind`: a collection of
    /// that kind or an object of one, which advertise the report (RFC
    /// 4791 §7, RFC 6352 §8); 403 (Forbidden) with
    /// `DAV:supported-report` otherwise.
    pub(super) async fn multiget_scope(
        &self,
        target: &Target,
        kind: super::collection::Kind,
    ) -> Result<(), Response<Body>> {
        let collection = match &target.found {
            Found::File(_) => self.parent_collection(&target.path).await?,
            Found::Collection(_) => self.collection(&target.path).await?,
            _ => None,
        };
        match collection {
            Some(collection) if collection.kind == kind => Ok(()),
            _ => Err(unsupported_report()),
        }
    }
}

/// The bytes of stored objects a report may read and parse, so that the
/// work of one request is bounded however many objects it names.
#[cfg(any(feature = "caldav", feature = "carddav"))]
pub(super) struct Input {
    left: u64,
}

#[cfg(any(feature = "caldav", feature = "carddav"))]
impl Input {
    pub(super) fn new(inner: &Inner) -> Self {
        Self {
            left: inner.ext.max_report_input,
        }
    }

    /// Takes `bytes` read from an object; `false`, before they are
    /// parsed, when the budget does not hold them.
    pub(super) fn charge(&mut self, bytes: usize) -> bool {
        match self.left.checked_sub(bytes as u64) {
            Some(left) => {
                self.left = left;
                true
            }
            None => {
                self.left = 0;
                false
            }
        }
    }
}

/// 403 (Forbidden) with `DAV:supported-report`.
pub(super) fn unsupported_report() -> Response<Body> {
    error(StatusCode::FORBIDDEN, &[Condition::new(SUPPORTED_REPORT)])
}

/// 507 (Insufficient Storage) with
/// `DAV:number-of-matches-within-limits`, for a report the server
/// cannot answer within its limits.
pub(super) fn too_many() -> Response<Body> {
    let condition = Condition::new(NUMBER_OF_MATCHES_WITHIN_LIMITS);
    error(StatusCode::INSUFFICIENT_STORAGE, &[condition])
}

/// The responses of a report, within the server's limits.
pub(super) struct Answer {
    pub(super) responses: Vec<DavResponse>,
    bytes: usize,
    max_results: usize,
    max_bytes: usize,
}

impl Answer {
    pub(super) fn new(inner: &Inner) -> Self {
        Self {
            responses: Vec::new(),
            bytes: 0,
            max_results: inner.ext.max_report_results,
            max_bytes: inner.ext.max_report_bytes,
        }
    }

    /// Whether another response of about `size` bytes of data would pass
    /// the limits.
    pub(super) fn full(&self, size: usize) -> bool {
        self.responses.len() >= self.max_results
            || self.bytes.saturating_add(size).saturating_add(256) > self.max_bytes
    }

    /// Adds a response of about `size` bytes of data.
    pub(super) fn push(&mut self, response: DavResponse, size: usize) {
        self.bytes = self.bytes.saturating_add(size).saturating_add(256);
        self.responses.push(response);
    }

    /// Adds a 404 (Not Found) response for `href`.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub(super) fn not_found(&mut self, href: String) {
        self.status(href, StatusCode::NOT_FOUND);
    }

    /// Adds a response with `code` and no properties for `href`.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub(super) fn status(&mut self, href: String, code: StatusCode) {
        let response = DavResponse::status(vec![href], code);
        self.push(response, 0);
    }

    /// Marks the answer truncated (RFC 4791 §7.8, RFC 6352 §8.6.2, RFC
    /// 6578 §3.6): a 507 (Insufficient Storage) response for the request
    /// URI `href` with `DAV:number-of-matches-within-limits`.
    pub(super) fn truncate(&mut self, href: String) {
        let mut response = DavResponse::status(vec![href], StatusCode::INSUFFICIENT_STORAGE);
        response.error = vec![Condition::new(NUMBER_OF_MATCHES_WITHIN_LIMITS)];
        self.responses.push(response);
    }

    /// The 207 (Multi-Status) response.
    #[cfg(any(feature = "caldav", feature = "carddav"))]
    pub(super) fn into_response(self) -> Result<Response<Body>, Response<Body>> {
        let answer = whitetext_core::webdav::MultiStatus {
            responses: self.responses,
            description: None,
        };
        match answer.to_element() {
            Ok(element) => Ok(super::xml(StatusCode::MULTI_STATUS, &element)),
            Err(_) => Err(status(StatusCode::INTERNAL_SERVER_ERROR)),
        }
    }
}

/// Reports the property `name` of `response` as failed with `code` and
/// `condition` (such as a conversion of address data the server cannot
/// make), in a propstat of its own.
#[cfg(feature = "carddav")]
pub(super) fn fail_property(
    response: &mut DavResponse,
    name: &Name,
    code: StatusCode,
    condition: Condition,
) {
    if let Outcome::PropStat(stats) = &mut response.outcome {
        for stat in stats.iter_mut() {
            stat.properties.retain(|p| p.name != *name);
        }
        stats.retain(|s| !s.properties.is_empty() || s.status == StatusCode::OK);
        let mut stat = PropStat::new(vec![Element::new(name.clone())], code);
        stat.error = vec![condition];
        stats.push(stat);
    }
}

/// Whether a report's properties name `name`.
#[cfg(any(feature = "caldav", feature = "carddav"))]
pub(super) fn names(properties: Option<&whitetext_core::webdav::PropFind>, name: &Name) -> bool {
    matches!(properties, Some(whitetext_core::webdav::PropFind::Prop(names)) if names.contains(name))
}

/// The properties a report asks for: those it names, or none.
#[cfg(any(feature = "caldav", feature = "carddav"))]
pub(super) fn properties(
    properties: Option<&whitetext_core::webdav::PropFind>,
) -> whitetext_core::webdav::PropFind {
    properties
        .cloned()
        .unwrap_or(whitetext_core::webdav::PropFind::Prop(Vec::new()))
}
