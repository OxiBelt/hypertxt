//! Making collections with properties: `MKCALENDAR` (RFC 4791 §5.3.1)
//! and the extended `MKCOL` (RFC 5689), which also makes address books
//! (RFC 6352 §6.3.1).

use std::collections::HashMap;

use whitetext_core::webdav::xml::{self, Attribute, Element, Name, Node};
use whitetext_core::webdav::{Condition, PropStat, condition, property};

use super::collection::{Collection, Kind, write_metadata};
use super::files::{TemporaryDir, temporary_name};
use super::path::DavPath;
use super::{Found, Inner, error, io_error, status, xml as xml_response};
use crate::{Body, Response, StatusCode};

/// `DAV:valid-resourcetype` (RFC 5689 §3): the server cannot make a
/// collection of the resource type the request asks for.
const VALID_RESOURCETYPE: Name = Name::dav("valid-resourcetype");

/// How a failure to set the properties of a new collection is answered.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// 207 (Multi-Status), for `MKCALENDAR` (RFC 4791 §5.3.1.1).
    #[cfg(feature = "caldav")]
    MultiStatus,
    /// 403 (Forbidden) with a `DAV:mkcol-response`, for the extended
    /// `MKCOL` (RFC 5689 §3).
    MkcolResponse,
}

/// Whether a body holds only whitespace, which means no body.
pub(super) fn is_blank(body: &[u8]) -> bool {
    body.iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
}

impl Inner {
    /// `MKCALENDAR` (RFC 4791 §5.3.1): a calendar collection with the
    /// properties of the body, all or none. Every answer has
    /// `Cache-Control: no-cache`, as the RFC requires.
    #[cfg(feature = "caldav")]
    pub(super) async fn mkcalendar(
        &self,
        exchange: super::Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        let mut result = self.make_calendar(exchange).await;
        let response = match &mut result {
            Ok(response) | Err(response) => response,
        };
        response.headers_mut().insert(
            crate::HeaderName::CACHE_CONTROL,
            crate::HeaderValue::from_static("no-cache"),
        );
        result
    }

    #[cfg(feature = "caldav")]
    async fn make_calendar(
        &self,
        mut exchange: super::Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        use whitetext_core::caldav::MkCalendar;
        use whitetext_core::webdav::Write;

        let body = self.xml_body(exchange.take_body()).await?;
        // Held from before the checks, so that they still hold when the
        // calendar is made.
        let _writing = self.hold_writes().await;
        let found = self.find(&exchange.path).await?;
        match found {
            Found::Missing => {}
            Found::Orphan => return Err(status(StatusCode::CONFLICT)),
            _ => {
                let condition = Condition::new(Name::dav("resource-must-be-null"));
                return Err(error(StatusCode::FORBIDDEN, &[condition]));
            }
        }
        let conditions = self.check_if(&exchange).await?;
        self.check_locks(conditions.as_ref(), &[(&exchange.path, Write::Create)])?;
        let request =
            MkCalendar::parse(&body, &self.limits).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        self.create(
            &exchange.path,
            Some(Kind::Calendar),
            request.properties,
            Answer::MultiStatus,
        )
        .await
    }

    /// The extended `MKCOL` (RFC 5689) of `path`, which does not exist,
    /// with the request body `body`: a `DAV:mkcol` whose `DAV:set`s name
    /// the properties, `DAV:resourcetype` among them for a calendar or
    /// an address book. A body that is not XML or not a `DAV:mkcol` gets
    /// 415 (Unsupported Media Type), as for a plain `MKCOL` (RFC 4918
    /// §9.3). The caller holds the writes.
    pub(super) async fn extended_mkcol(
        &self,
        path: &DavPath,
        body: &[u8],
    ) -> Result<Response<Body>, Response<Body>> {
        let unsupported = || status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let root = xml::parse(body, &self.limits).map_err(|_| unsupported())?;
        if !root.name.is_dav("mkcol") {
            return Err(unsupported());
        }
        let mut properties = Vec::new();
        for set in root.elements().filter(|e| e.name.is_dav("set")) {
            let mut props = set.elements().filter(|e| e.name.is_dav("prop"));
            let (Some(prop), None) = (props.next(), props.next()) else {
                return Err(status(StatusCode::BAD_REQUEST));
            };
            for element in prop.elements() {
                properties.push(with_language(element, &[&root, set, prop]));
            }
        }
        if properties.is_empty() {
            return Err(status(StatusCode::BAD_REQUEST));
        }
        let mut properties = last_of_each(properties);
        let mut kind = None;
        let mut failed = Vec::new();
        if let Some(at) = properties
            .iter()
            .position(|p| p.name == property::RESOURCETYPE)
        {
            let resourcetype = properties.remove(at);
            match self.resource_type(&resourcetype) {
                Some(found) => kind = found,
                None => failed.push((
                    property::RESOURCETYPE,
                    StatusCode::FORBIDDEN,
                    Some(Condition::new(VALID_RESOURCETYPE)),
                )),
            }
        }
        if !failed.is_empty() {
            return Err(refused(path, &properties, failed, Answer::MkcolResponse));
        }
        self.create(path, kind, properties, Answer::MkcolResponse)
            .await
    }

    /// The kind of collection a `DAV:resourcetype` asks for: `Some(None)`
    /// for a plain one, `None` for one the server does not make.
    fn resource_type(&self, element: &Element) -> Option<Option<Kind>> {
        let mut collection = false;
        let mut kind = None;
        for child in element.elements() {
            if child.name.is_dav("collection") {
                collection = true;
                continue;
            }
            let found = Kind::from_resource_type(&child.name).filter(|k| self.serves(*k))?;
            if kind.replace(found).is_some() {
                return None;
            }
        }
        collection.then_some(kind)
    }

    /// Makes the collection `path`, of `kind` if any, with `properties`,
    /// all or none: the kept properties of its kind on disk, others as
    /// dead properties, and protected ones refused. A property named
    /// more than once takes its last value.
    ///
    /// A typed collection is made under a temporary name with its type
    /// file and renamed into place, so that it is never seen as a plain
    /// collection. The caller holds the writes.
    async fn create(
        &self,
        path: &DavPath,
        kind: Option<Kind>,
        properties: Vec<Element>,
        answer: Answer,
    ) -> Result<Response<Body>, Response<Body>> {
        // An Inbox or Outbox holds no typed collection, nor is one.
        #[cfg(feature = "caldav-scheduling")]
        if kind.is_some() {
            self.check_mailbox_write(path, false)?;
        }
        let mut kept = Vec::new();
        let mut dead = Vec::new();
        let mut failed = Vec::new();
        for element in last_of_each(properties) {
            if let Some(kind) = kind.filter(|k| k.keeps(&element.name)) {
                match kind.check(&element) {
                    Ok(()) => kept.push(element),
                    Err(name) => failed.push((
                        element.name.clone(),
                        StatusCode::CONFLICT,
                        name.map(Condition::new),
                    )),
                }
            } else if self.is_protected(&element.name) {
                let condition = Condition::new(condition::CANNOT_MODIFY_PROTECTED_PROPERTY);
                failed.push((element.name.clone(), StatusCode::FORBIDDEN, Some(condition)));
            } else {
                dead.push(element);
            }
        }
        let typed = kind.map(|kind| Collection {
            kind,
            properties: kept,
        });
        let document = match &typed {
            Some(typed) if failed.is_empty() => match self.storable(typed) {
                Some(document) => Some(document),
                None => {
                    // More than the server can read back: no room.
                    for property in &typed.properties {
                        let name = property.name.clone();
                        failed.push((name, StatusCode::INSUFFICIENT_STORAGE, None));
                    }
                    None
                }
            },
            _ => None,
        };
        if !failed.is_empty() {
            let kept = typed.map(|t| t.properties).unwrap_or_default();
            let all: Vec<Element> = kept.into_iter().chain(dead).collect();
            return Err(refused(path, &all, failed, answer));
        }
        if let Some(kind) = kind
            && self.typed_ancestor(path).await?.is_some()
        {
            return Err(error(
                StatusCode::FORBIDDEN,
                &[Condition::new(kind.location_ok())],
            ));
        }
        match self.find(path).await? {
            Found::Missing => {}
            Found::Orphan => return Err(status(StatusCode::CONFLICT)),
            // Made meanwhile.
            _ => return Err(status(StatusCode::CONFLICT)),
        }
        let dir = path.file(&self.root);
        // The new directory, under its final name or a temporary one,
        // removed if the request fails or is dropped before it is done.
        let made = match &document {
            Some(document) => {
                let temporary = temporary_name(&dir);
                tokio::fs::create_dir(&temporary).await.map_err(io_error)?;
                let made = TemporaryDir(Some(temporary));
                if let Err(response) = write_metadata(made.path(), document).await {
                    made.remove().await;
                    return Err(response);
                }
                made
            }
            None => {
                tokio::fs::create_dir(&dir).await.map_err(io_error)?;
                TemporaryDir(Some(dir.clone()))
            }
        };
        let names: Vec<Name> = dead.iter().map(|e| e.name.clone()).collect();
        let changes = dead
            .into_iter()
            .map(|e| (e.name.clone(), Some(e)))
            .collect();
        self.dead().remove_tree(path);
        if self.dead().apply(path, changes).is_err() {
            made.remove().await;
            let stat = PropStat::new(
                names.into_iter().map(Element::new).collect(),
                StatusCode::INSUFFICIENT_STORAGE,
            );
            return Err(propstat_answer(path, vec![stat], answer));
        }
        if made.path() != dir
            && let Err(failure) = tokio::fs::rename(made.path(), &dir).await
        {
            self.dead().remove_tree(path);
            made.remove().await;
            return Err(io_error(failure));
        }
        made.keep();
        self.record_changed(path);
        Ok(status(StatusCode::CREATED))
    }
}

/// `properties` with each name once, at the place of its first
/// occurrence, with its last value.
fn last_of_each(properties: Vec<Element>) -> Vec<Element> {
    let mut at: HashMap<Name, usize> = HashMap::new();
    let mut unique: Vec<Element> = Vec::with_capacity(properties.len());
    for element in properties {
        match at.get(&element.name) {
            Some(&i) => unique[i] = element,
            None => {
                at.insert(element.name.clone(), unique.len());
                unique.push(element);
            }
        }
    }
    unique
}

/// The answer to a request whose properties `failed`, each with its
/// condition if any; the others in `properties` fail with them (424).
fn refused(
    path: &DavPath,
    properties: &[Element],
    failed: Vec<(Name, StatusCode, Option<Condition>)>,
    answer: Answer,
) -> Response<Body> {
    let mut propstats = Vec::new();
    for (name, code, condition) in &failed {
        let mut stat = PropStat::new(vec![Element::new(name.clone())], *code);
        stat.error = condition.iter().cloned().collect();
        propstats.push(stat);
    }
    let others: Vec<Element> = properties
        .iter()
        .filter(|p| !failed.iter().any(|(name, _, _)| *name == p.name))
        .map(|p| Element::new(p.name.clone()))
        .collect();
    if !others.is_empty() {
        propstats.push(PropStat::new(others, StatusCode::FAILED_DEPENDENCY));
    }
    propstat_answer(path, propstats, answer)
}

/// `propstats` as `answer` has them.
fn propstat_answer(path: &DavPath, propstats: Vec<PropStat>, answer: Answer) -> Response<Body> {
    match answer {
        #[cfg(feature = "caldav")]
        Answer::MultiStatus => {
            use whitetext_core::webdav::{MultiStatus, Response as DavResponse};
            let multistatus = MultiStatus {
                responses: vec![DavResponse::propstat(path.href(true), propstats)],
                description: None,
            };
            match multistatus.to_element() {
                Ok(element) => xml_response(StatusCode::MULTI_STATUS, &element),
                Err(_) => status(StatusCode::INTERNAL_SERVER_ERROR),
            }
        }
        Answer::MkcolResponse => {
            let _ = path;
            let mut element = Element::new(Name::dav("mkcol-response"));
            for stat in &propstats {
                element.children.push(Node::Element(stat.to_element()));
            }
            xml_response(StatusCode::FORBIDDEN, &element)
        }
    }
}

/// `property` with the `xml:lang` in scope for it among `ancestors`, if
/// it has none of its own (RFC 4918 §4.3).
fn with_language(property: &Element, ancestors: &[&Element]) -> Element {
    let lang = Name::new(xml::XML_NAMESPACE, "lang");
    let mut property = property.clone();
    if property.attribute(&lang).is_none()
        && let Some(value) = ancestors.iter().rev().find_map(|a| a.attribute(&lang))
    {
        property.attributes.push(Attribute {
            name: lang,
            value: value.to_owned(),
        });
    }
    property
}
