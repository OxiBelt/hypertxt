//! `REPORT` (RFC 3253 §3.6) with the expand-property report (§3.8).

use std::fs::Metadata;
use std::sync::Arc;

use whitetext_core::uri::Reference;
use whitetext_core::webdav::report::{
    EXPAND_PROPERTY, ExpandProperty, PropertySource, SUPPORTED_REPORT, parse_request,
};
use whitetext_core::webdav::xml::{Element, Name, Node};
use whitetext_core::webdav::{
    Condition, Depth, MultiStatus, Outcome, PropFind, PropStat, SimpleRef,
};

use super::path::{self, DavPath};
use super::prefer::{self, Wanted};
use super::props::{Costly, multistatus};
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

impl Inner {
    /// `REPORT`: the expand-property report of the request's resource and,
    /// with `Depth: 1`, of the members of its collection. Other reports
    /// get 403 (Forbidden) with `DAV:supported-report`; `Depth: infinity`
    /// gets 403 too.
    pub(super) async fn report(
        self: Arc<Self>,
        exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        let depth = match exchange.single(HeaderName::DEPTH)? {
            Some(value) => {
                Depth::parse(value.as_bytes()).map_err(|_| status(StatusCode::BAD_REQUEST))?
            }
            None => Depth::Zero,
        };
        if depth == Depth::Infinity {
            return Err(status(StatusCode::FORBIDDEN));
        }
        let found = self.find(&exchange.path).await?;
        if !found.exists() {
            return Err(status(StatusCode::NOT_FOUND));
        }
        self.check_if(&exchange).await?;
        let wanted = Wanted::of(&exchange.head, Some(depth));
        let authority = exchange.authority();
        let path = exchange.path.clone();
        let body = self.xml_body(exchange.body).await?;
        let root =
            parse_request(&body, &self.limits).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        if root.name != EXPAND_PROPERTY {
            let condition = Condition::new(SUPPORTED_REPORT);
            return Err(error(StatusCode::FORBIDDEN, &[condition]));
        }
        let request = ExpandProperty::from_element(&root, &self.limits)
            .map_err(|_| status(StatusCode::BAD_REQUEST))?;
        let base = path.href(matches!(found, Found::Collection(_)));
        let mut hrefs = Vec::new();
        if !wanted.noroot {
            hrefs.push(base.clone());
        }
        if depth == Depth::One && matches!(found, Found::Collection(_)) {
            for member in self.members(&path, true).await?.members {
                hrefs.push(path.join(&member.name).href(member.metadata.is_dir()));
            }
        }
        // Property values can name any resource, so the expansion reads
        // the tree as it goes, off the runtime's threads.
        let costly = Costly::default();
        #[cfg(feature = "webdav-quota")]
        if names(&request.0)
            .iter()
            .any(super::quota::is_quota_property)
        {
            let _ = costly.usage.set(self.usage(false).await);
        }
        let inner = self.clone();
        let answer = tokio::task::spawn_blocking(move || {
            let mut source = Source::new(&inner, authority.as_deref(), &base, costly);
            let share = (EXPAND_BUDGET / hrefs.len().max(1)).max(1);
            let responses = hrefs
                .iter()
                .map(|href| request.expand(href, &mut source, share))
                .collect::<Result<Vec<_>, _>>();
            (responses, source.output > EXPAND_MAX_OUTPUT)
        })
        .await;
        let responses = match answer {
            Ok((_, true)) => return Err(status(StatusCode::INSUFFICIENT_STORAGE)),
            Ok((Ok(responses), false)) => responses,
            // Too much to build in memory.
            Ok((Err(_), false)) => return Err(status(StatusCode::INSUFFICIENT_STORAGE)),
            Err(_) => return Err(status(StatusCode::INTERNAL_SERVER_ERROR)),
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
    /// The request URI, against which references resolve.
    base: Option<Reference>,
    /// The request's authority, or a stand-in that matches nothing a
    /// client can name when it sent none.
    authority: String,
    /// Computed first if the request needs it, else when first needed, on
    /// this blocking thread.
    costly: Costly,
    /// The size of the property values read so far, as [`size`] counts
    /// it; once past [`EXPAND_MAX_OUTPUT`], nothing more is read.
    output: usize,
}

impl<'a> Source<'a> {
    fn new(inner: &'a Inner, authority: Option<&str>, href: &str, costly: Costly) -> Self {
        let authority = authority.unwrap_or("authority.invalid").to_owned();
        let base = Reference::parse(format!("http://{authority}{href}").as_bytes()).ok();
        Self {
            inner,
            base,
            authority,
            costly,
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
        let response = self
            .inner
            .describe(&path, &metadata, &request, &self.costly);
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

/// The names of `items` and of the items nested in them.
#[cfg(feature = "webdav-quota")]
fn names(items: &[whitetext_core::webdav::report::ExpandItem]) -> Vec<Name> {
    let mut names = Vec::new();
    let mut pending: Vec<_> = items.iter().collect();
    while let Some(item) = pending.pop() {
        names.push(item.name.clone());
        pending.extend(&item.expand);
    }
    names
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
