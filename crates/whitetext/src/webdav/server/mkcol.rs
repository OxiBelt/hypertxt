//! Extended `MKCOL` (RFC 5689) of a server that serves no calendars or
//! address books: dead properties set on a new plain collection. With
//! typed collections, `create.rs` makes them.

use whitetext_core::webdav::xml::{self, Name};
use whitetext_core::webdav::{Condition, PropStat, condition};
use whitetext_core::webdav_mkcol::{ExtendedMkcol, MKCOL, MkcolResponse, VALID_RESOURCETYPE};

use super::path::DavPath;
use super::props::outcome;
use super::{Inner, status, xml};
use crate::{Body, HeaderName, RequestHead, Response, StatusCode};

impl Inner {
    /// The extended `MKCOL` request in `body`, or `None` for an empty
    /// body. A body that is declared as something other than XML, or
    /// declares no type and does not parse, or whose root is not
    /// `DAV:mkcol`, gets 415 (Unsupported Media Type), malformed XML
    /// declared as XML 400 (Bad Request), and a body that sets a resource
    /// type other than a plain collection, or a live property, 403
    /// (Forbidden) with a `DAV:mkcol-response` body (RFC 5689 §3).
    pub(super) async fn plain_mkcol_request(
        &self,
        head: &RequestHead,
        body: Body,
    ) -> Result<Option<ExtendedMkcol>, Response<Body>> {
        let body = self.xml_body(body).await?;
        if body.is_empty() {
            return Ok(None);
        }
        if !is_xml(head) {
            return Err(status(StatusCode::UNSUPPORTED_MEDIA_TYPE));
        }
        let root = xml::parse(&body, &self.limits).map_err(|_| {
            // A body that declares no type and is not XML is of a type the
            // server does not take (RFC 4918 §9.3.1).
            if head.headers.contains(HeaderName::CONTENT_TYPE) {
                status(StatusCode::BAD_REQUEST)
            } else {
                status(StatusCode::UNSUPPORTED_MEDIA_TYPE)
            }
        })?;
        if root.name != MKCOL {
            return Err(status(StatusCode::UNSUPPORTED_MEDIA_TYPE));
        }
        let request = ExtendedMkcol::from_element(&root, &MKCOL)
            .map_err(|_| status(StatusCode::BAD_REQUEST))?;
        let names = names(&request);
        let plain = request.resource_type().is_none_or(|types| {
            !types.is_empty() && types.iter().all(|name| name.is_dav("collection"))
        });
        if !plain {
            let failed = [&RESOURCETYPE];
            let condition = Condition::new(VALID_RESOURCETYPE);
            let propstats = outcome(&names, &failed, StatusCode::FORBIDDEN, vec![condition]);
            return Err(refusal(StatusCode::FORBIDDEN, propstats));
        }
        let protected: Vec<&Name> = names
            .iter()
            .filter(|n| **n != RESOURCETYPE && self.is_protected(n))
            .collect();
        if !protected.is_empty() {
            let condition = Condition::new(condition::CANNOT_MODIFY_PROTECTED_PROPERTY);
            let propstats = outcome(&names, &protected, StatusCode::FORBIDDEN, vec![condition]);
            return Err(refusal(StatusCode::FORBIDDEN, propstats));
        }
        Ok(Some(request))
    }

    /// Sets the dead properties of `request` on the collection `path`,
    /// which was just created, all or none; if they do not fit, removes
    /// the collection again and answers 507 (Insufficient Storage).
    pub(super) async fn set_mkcol_properties(
        &self,
        path: &DavPath,
        request: ExtendedMkcol,
    ) -> Result<Response<Body>, Response<Body>> {
        let names = names(&request);
        let changes = request
            .other_properties()
            .map(|p| (p.name.clone(), Some(p.clone())))
            .collect();
        let applied = {
            let mut dead = self.dead();
            dead.remove_tree(path);
            dead.apply(path, changes)
        };
        if applied.is_err() {
            let _ = tokio::fs::remove_dir(path.file(&self.root)).await;
            let all: Vec<&Name> = names.iter().collect();
            let code = StatusCode::INSUFFICIENT_STORAGE;
            return Err(refusal(code, outcome(&names, &all, code, Vec::new())));
        }
        // An empty body: every property was set (RFC 5689 §3).
        Ok(status(StatusCode::CREATED))
    }
}

/// `DAV:resourcetype`.
const RESOURCETYPE: Name = Name::dav("resourcetype");

/// The names of the properties of `request`, each once, in order.
fn names(request: &ExtendedMkcol) -> Vec<Name> {
    let mut names: Vec<Name> = Vec::new();
    for property in &request.properties {
        if !names.contains(&property.name) {
            names.push(property.name.clone());
        }
    }
    names
}

/// A refusal with a `DAV:mkcol-response` body.
fn refusal(code: StatusCode, propstats: Vec<PropStat>) -> Response<Body> {
    match (MkcolResponse { propstats }).to_element() {
        Ok(element) => xml(code, &element),
        Err(_) => status(code),
    }
}

/// Whether the request declares an XML body, or declares none.
fn is_xml(head: &RequestHead) -> bool {
    let Some(value) = head.headers.get(HeaderName::CONTENT_TYPE) else {
        return true;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    let essence = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    essence == "application/xml" || essence == "text/xml" || essence.ends_with("+xml")
}
