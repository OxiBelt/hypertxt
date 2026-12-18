//! `REPORT` (RFC 3253 §3.6): the reports the server answers, chosen by
//! the root element of the request body, and what they share; the
//! expand-property report (RFC 3253 §3.8) on every resource.

use std::fs::Metadata;
use std::sync::Arc;

use whitetext_core::uri::Reference;
#[cfg(any(feature = "webdav-sync", feature = "caldav", feature = "carddav"))]
use whitetext_core::webdav::Response as DavResponse;
use whitetext_core::webdav::report::{
    EXPAND_PROPERTY, ExpandProperty, PropertySource, SUPPORTED_REPORT, parse_request,
};
use whitetext_core::webdav::xml::{Element, Name, Node};
use whitetext_core::webdav::{
    Condition, Depth, MultiStatus, Outcome, PropFind, PropStat, SimpleRef,
};

use super::live::Parents;
use super::path::{self, DavPath};
use super::prefer::{self, Wanted};
use super::props::multistatus;
use super::{Exchange, Found, Inner, error, status};
use crate::{Body, HeaderName, Response, StatusCode};

/// How many properties an expand-property answer may read in all, nested
/// ones included, plus one for each resource read: shared out evenly
/// among the resources of a `Depth: 1` request.
const EXPAND_BUDGET: usize = 100_000;

/// How large the property values an expand-property answer copies may be
/// in all, in bytes of names and text: a value that names a resource many
/// times is copied for each, so the number of reads alone does not bound
/// the answer.
const EXPAND_MAX_OUTPUT: usize = 16 * 1024 * 1024;

/// How many requests may read the tree at once on threads of their own
/// ([`read_tree`]); the others wait for one to finish.
const MAX_TREE_READERS: usize = 4;

/// The permits of [`read_tree`], shared by every server of the process.
static TREE_READERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_TREE_READERS);

/// Runs `work` on a thread of its own, which may wait on the runtime
/// (with the handle it gets) for work that reads the tree, and returns its
/// result; `None` if no thread could be started or `work` panicked. At
/// most [`MAX_TREE_READERS`] run at once.
///
/// Not on the runtime's blocking threads: the descriptions of resources
/// read files through [`tokio::fs`], which needs those threads, so a
/// blocking thread waiting for a description could wait forever once
/// every blocking thread did the same.
pub(super) async fn read_tree<T, F>(work: F) -> Option<T>
where
    T: Send + 'static,
    F: FnOnce(&tokio::runtime::Handle) -> T + Send + 'static,
{
    let _permit = TREE_READERS.acquire().await.ok()?;
    let runtime = tokio::runtime::Handle::current();
    let (send, receive) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("whitetext-webdav-tree".to_owned())
        .spawn(move || {
            let _ = send.send(work(&runtime));
        })
        .ok()?;
    receive.await.ok()
}

#[cfg(any(feature = "webdav-sync", feature = "caldav", feature = "carddav"))]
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
        let reference = SimpleRef::parse(href.trim().as_bytes()).ok()?;
        path::local(&reference, self.authority.as_deref())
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
        self: Arc<Self>,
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
        let wanted = Wanted::of(&exchange.head, Some(depth.unwrap_or(Depth::Zero)));
        let target = Target {
            path: exchange.path.clone(),
            found,
            depth,
            authority: exchange.authority(),
        };
        let body = self.xml_body(exchange.body).await?;
        let root =
            parse_request(&body, &self.limits).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        if root.name == EXPAND_PROPERTY {
            return self.expand_property(target, &root, wanted).await;
        }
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

#[cfg(any(feature = "webdav-sync", feature = "caldav", feature = "carddav"))]
/// 507 (Insufficient Storage) with
/// `DAV:number-of-matches-within-limits`, for a report the server
/// cannot answer within its limits.
pub(super) fn too_many() -> Response<Body> {
    let condition = Condition::new(NUMBER_OF_MATCHES_WITHIN_LIMITS);
    error(StatusCode::INSUFFICIENT_STORAGE, &[condition])
}

#[cfg(any(feature = "webdav-sync", feature = "caldav", feature = "carddav"))]
/// The responses of a report, within the server's limits.
pub(super) struct Answer {
    pub(super) responses: Vec<DavResponse>,
    bytes: usize,
    max_results: usize,
    max_bytes: usize,
}

#[cfg(any(feature = "webdav-sync", feature = "caldav", feature = "carddav"))]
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
        multistatus(&MultiStatus {
            responses: self.responses,
            description: None,
        })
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
pub(super) fn names(properties: Option<&PropFind>, name: &Name) -> bool {
    matches!(properties, Some(PropFind::Prop(names)) if names.contains(name))
}

/// The properties a report asks for: those it names, or none.
#[cfg(any(feature = "caldav", feature = "carddav"))]
pub(super) fn properties(properties: Option<&PropFind>) -> PropFind {
    properties.cloned().unwrap_or(PropFind::Prop(Vec::new()))
}

impl Inner {
    /// The expand-property report (RFC 3253 §3.8) of the request's
    /// resource and, with `Depth: 1`, of the members of its collection;
    /// `Depth: infinity` gets 403 (Forbidden).
    async fn expand_property(
        self: Arc<Self>,
        target: Target,
        root: &Element,
        wanted: Wanted,
    ) -> Result<Response<Body>, Response<Body>> {
        let depth = target.depth.unwrap_or(Depth::Zero);
        if depth == Depth::Infinity {
            return Err(status(StatusCode::FORBIDDEN));
        }
        let request = ExpandProperty::from_element(root, &self.limits)
            .map_err(|_| status(StatusCode::BAD_REQUEST))?;
        let base = target.href();
        let mut hrefs = Vec::new();
        if !wanted.noroot {
            hrefs.push(base.clone());
        }
        if depth == Depth::One && matches!(target.found, Found::Collection(_)) {
            for member in self.members(&target.path, true).await?.members {
                hrefs.push(
                    target
                        .path
                        .join(&member.name)
                        .href(member.metadata.is_dir()),
                );
            }
        }
        let authority = target.authority;
        // Property values can name any resource, so the expansion reads
        // the tree as it goes, off the runtime's threads.
        let inner = self.clone();
        let answer = read_tree(move |runtime| {
            let mut source = Source::new(&inner, runtime, authority.as_deref(), &base);
            let share = (EXPAND_BUDGET / hrefs.len().max(1)).max(1);
            let responses = hrefs
                .iter()
                .map(|href| request.expand(href, &mut source, share))
                .collect::<Result<Vec<_>, _>>();
            (responses, source.output > EXPAND_MAX_OUTPUT)
        })
        .await;
        let responses = match answer {
            Some((_, true)) => return Err(status(StatusCode::INSUFFICIENT_STORAGE)),
            Some((Ok(responses), false)) => responses,
            // Too much to build in memory.
            Some((Err(_), false)) => return Err(status(StatusCode::INSUFFICIENT_STORAGE)),
            None => return Err(status(StatusCode::INTERNAL_SERVER_ERROR)),
        };
        let mut answer = MultiStatus {
            responses,
            description: None,
        };
        wanted.minimize(&mut answer);
        let mut response = multistatus(&answer)?;
        prefer::applied(&mut response, &prefer::applied_to_multistatus(wanted));
        Ok(response)
    }

    /// The metadata of the file or collection `path` names, read without
    /// the runtime, or `None` when there is none or a symbolic link is on
    /// the way, as with [`Inner::find`].
    fn metadata_blocking(&self, path: &DavPath) -> Option<Metadata> {
        let mut file = self.root.clone();
        let mut metadata = std::fs::metadata(&file).ok()?;
        for segment in path.segments() {
            if !metadata.is_dir() {
                return None;
            }
            file.push(segment);
            metadata = std::fs::symlink_metadata(&file).ok()?;
            if metadata.file_type().is_symlink() {
                return None;
            }
        }
        (metadata.is_dir() || metadata.is_file()).then_some(metadata)
    }
}

/// The properties of the server's resources, for an expand-property
/// answer.
struct Source<'a> {
    inner: &'a Inner,
    /// The runtime, on which the thread that reads the tree
    /// ([`read_tree`]) waits for the descriptions of resources.
    runtime: &'a tokio::runtime::Handle,
    /// The kinds of the collections looked up so far.
    parents: Parents,
    /// The request URI, against which references resolve.
    base: Option<Reference>,
    /// The request's authority, or a stand-in that matches nothing a
    /// client can name when it sent none.
    authority: String,
    /// The size of the property values read so far, as [`size`] counts
    /// it; once past [`EXPAND_MAX_OUTPUT`], nothing more is read.
    output: usize,
}

impl<'a> Source<'a> {
    fn new(
        inner: &'a Inner,
        runtime: &'a tokio::runtime::Handle,
        authority: Option<&str>,
        href: &str,
    ) -> Self {
        let authority = authority.unwrap_or("authority.invalid").to_owned();
        let base = Reference::parse(format!("http://{authority}{href}").as_bytes()).ok();
        Self {
            inner,
            runtime,
            parents: Parents::default(),
            base,
            authority,
            output: 0,
        }
    }

    /// The path of a `DAV:href` of this server, resolved against the
    /// request URI and with dot segments removed; `None` for another
    /// server's resource or a path the server refuses.
    fn resolve(&self, href: &str) -> Option<DavPath> {
        let reference = Reference::parse(href.trim().as_bytes()).ok()?;
        let target = reference.resolve(self.base.as_ref()?).ok()?.to_string();
        let target = target.split('#').next()?;
        let simple = SimpleRef::parse(target.as_bytes()).ok()?;
        path::local(&simple, Some(&self.authority))
    }
}

impl PropertySource for Source<'_> {
    fn properties(&mut self, href: &str, names: &[Name]) -> Option<Vec<PropStat>> {
        if self.output > EXPAND_MAX_OUTPUT {
            return None;
        }
        let path = self.resolve(href)?;
        let metadata = self.inner.metadata_blocking(&path)?;
        let request = PropFind::Prop(names.to_vec());
        let described = self.runtime.block_on(self.inner.describe(
            &path,
            &metadata,
            &request,
            Vec::new(),
            &mut self.parents,
        ));
        let response = described.ok()?;
        match response.outcome {
            Outcome::PropStat(propstats) => {
                let read: usize = propstats.iter().flat_map(|p| &p.properties).map(size).sum();
                self.output = self.output.saturating_add(read);
                Some(propstats)
            }
            Outcome::Status(_) => None,
        }
    }
}

/// The size of `element`: the bytes of its names and text, plus a few for
/// each node, so that empty elements count too.
fn size(element: &Element) -> usize {
    let mut total = 0usize;
    let mut pending = vec![element];
    while let Some(element) = pending.pop() {
        total = total.saturating_add(element.name.local.len() + 8);
        for node in &element.children {
            match node {
                Node::Element(child) => pending.push(child),
                Node::Text(text) => total = total.saturating_add(text.len()),
            }
        }
    }
    total
}
