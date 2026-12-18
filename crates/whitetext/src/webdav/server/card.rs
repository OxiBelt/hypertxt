//! The CardDAV reports (RFC 6352 §8.6, §8.7): `addressbook-query` and
//! `addressbook-multiget`.
//!
//! Address data is returned in the version it was stored in when the
//! request names none (the server does not convert between vCard
//! versions); a request for another version gets the
//! `CARDDAV:supported-address-data-conversion` condition for that
//! resource's `CARDDAV:address-data`.

use std::collections::{HashMap, HashSet};

use whitetext_core::carddav::condition::{SUPPORTED_ADDRESS_DATA, SUPPORTED_COLLATION};
use whitetext_core::carddav::property::ADDRESS_DATA;
use whitetext_core::carddav::{
    AddressData, AddressDataRequest, AddressbookMultiget, AddressbookQuery, SupportedCollationSet,
};
use whitetext_core::vcard::{self, VCard};
use whitetext_core::webdav::Condition;
use whitetext_core::webdav::xml::{Element, Name};

use super::collection::Kind;
use super::live::Parents;
use super::objects::supported_address_data;
use super::path::DavPath;
use super::report::{Answer, Input, Target, fail_property, names, properties, too_many};
use super::{Found, Inner, error, status};
use crate::{Body, Response, StatusCode};

impl Inner {
    /// `CARDDAV:addressbook-query` (RFC 6352 §8.6): at most the
    /// `CARDDAV:limit` of the request and the server's report limits, a
    /// truncated answer ending with a 507 response for the request URI.
    pub(super) async fn addressbook_query(
        &self,
        target: &Target,
        root: &Element,
    ) -> Result<Response<Body>, Response<Body>> {
        let query =
            AddressbookQuery::from_element(root).map_err(|failure| match failure.condition() {
                Some(condition) => error(failure.status(), &[Condition::new(condition)]),
                None => status(failure.status()),
            })?;
        if query
            .filter
            .unsupported_collation(&SupportedCollationSet::default())
            .is_some()
        {
            return Err(forbidden(SUPPORTED_COLLATION));
        }
        let explicit = check_request(root, query.address_data.as_ref())?;
        let (_, objects) = self.query_scope(target, Kind::AddressBook).await?;
        let wants_data = names(query.properties.as_ref(), &ADDRESS_DATA);
        let request = properties(query.properties.as_ref());
        let limit = query
            .limit
            .map_or(usize::MAX, |l| usize::try_from(l).unwrap_or(usize::MAX));
        let filter = query.filter.prepare();
        let mut answer = Answer::new(self);
        let mut input = Input::new(self);
        let mut parents = Parents::default();
        parents.known(&target.path, Some(Kind::AddressBook));
        let mut found = 0usize;
        for (path, _) in objects {
            let Some(object) = self.read_object(&path).await? else {
                continue;
            };
            if !input.charge(object.data.len()) {
                answer.truncate(target.href());
                break;
            }
            let Ok(card) = VCard::parse(&object.data, &vcard::Limits::DEFAULT) else {
                continue;
            };
            if !filter.matches(&card) {
                continue;
            }
            let data = wants_data.then(|| {
                let request = query.address_data.clone().unwrap_or_default();
                address_data(&request, explicit, &card, &object.data)
            });
            let size = match &data {
                Some(Ok(element)) => element.text().len(),
                _ => 0,
            };
            if found >= limit || answer.full(size) {
                answer.truncate(target.href());
                break;
            }
            found += 1;
            answer.push(
                self.respond(&path, &object.metadata, &request, data, &mut parents)
                    .await?,
                size,
            );
        }
        answer.into_response()
    }

    /// `CARDDAV:addressbook-multiget` (RFC 6352 §8.7) on an address
    /// book or one of its objects: the objects the request lists, each
    /// once, below the request URI or the request URI itself (others get
    /// 403); more than the report limits allow, or than the bytes of
    /// objects a report reads, fail with 507.
    pub(super) async fn addressbook_multiget(
        &self,
        target: &Target,
        root: &Element,
    ) -> Result<Response<Body>, Response<Body>> {
        let request =
            AddressbookMultiget::from_element(root).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        let explicit = check_request(root, request.address_data.as_ref())?;
        if request.hrefs.len() > self.ext.max_report_results {
            return Err(too_many());
        }
        self.multiget_scope(target, Kind::AddressBook).await?;
        let wants_data = names(request.properties.as_ref(), &ADDRESS_DATA);
        let properties = properties(request.properties.as_ref());
        let mut answer = Answer::new(self);
        let mut input = Input::new(self);
        let mut parents = Parents::default();
        // Whether each parent is an address book, read once.
        let mut books: HashMap<DavPath, bool> = HashMap::new();
        let mut seen: HashSet<Result<DavPath, &str>> = HashSet::new();
        for href in &request.hrefs {
            let path = target.resolve(href);
            if !seen.insert(path.clone().ok_or(href.as_str())) {
                continue;
            }
            let Some(path) = path else {
                answer.not_found(href.clone());
                continue;
            };
            if !target.holds(&path) {
                answer.status(href.clone(), StatusCode::FORBIDDEN);
                continue;
            }
            let mut metadata = match self.find(&path).await {
                Ok(Found::File(metadata) | Found::Collection(metadata)) => metadata,
                _ => {
                    answer.not_found(href.clone());
                    continue;
                }
            };
            let mut data = None;
            if metadata.is_file()
                && wants_data
                && let Some(parent) = path.parent()
            {
                if !books.contains_key(&parent) {
                    let kind = self.collection(&parent).await?.map(|c| c.kind);
                    parents.known(&parent, kind);
                    books.insert(parent.clone(), kind == Some(Kind::AddressBook));
                }
                let object = match books.get(&parent) {
                    Some(true) => self.read_object(&path).await?,
                    _ => None,
                };
                if let Some(object) = object {
                    if !input.charge(object.data.len()) {
                        return Err(too_many());
                    }
                    if let Ok(card) = VCard::parse(&object.data, &vcard::Limits::DEFAULT) {
                        let request = request.address_data.clone().unwrap_or_default();
                        data = Some(address_data(&request, explicit, &card, &object.data));
                        metadata = object.metadata;
                    }
                }
            }
            let size = match &data {
                Some(Ok(element)) => element.text().len(),
                _ => 0,
            };
            if answer.full(size) {
                return Err(too_many());
            }
            answer.push(
                self.respond(&path, &metadata, &properties, data, &mut parents)
                    .await?,
                size,
            );
        }
        answer.into_response()
    }

    /// The response for an object, with its address data or the
    /// condition that kept it out.
    async fn respond(
        &self,
        path: &DavPath,
        metadata: &std::fs::Metadata,
        request: &whitetext_core::webdav::PropFind,
        data: Option<Result<Element, Name>>,
        parents: &mut Parents,
    ) -> Result<whitetext_core::webdav::Response, Response<Body>> {
        let (extra, failure) = match data {
            Some(Ok(element)) => (vec![element], None),
            Some(Err(condition)) => (Vec::new(), Some(condition)),
            None => (Vec::new(), None),
        };
        let mut response = self
            .describe(path, metadata, request, extra, parents)
            .await?;
        if let Some(condition) = failure {
            let condition = Condition::new(condition);
            fail_property(
                &mut response,
                &ADDRESS_DATA,
                StatusCode::FORBIDDEN,
                condition,
            );
        }
        Ok(response)
    }
}

/// 403 (Forbidden) with the precondition `name`.
fn forbidden(name: Name) -> Response<Body> {
    error(StatusCode::FORBIDDEN, &[Condition::new(name)])
}

/// Checks the media type the request asks address data in
/// (`CARDDAV:supported-address-data`). Returns whether it names a
/// version: without one, address data comes in its own version.
fn check_request(
    root: &Element,
    request: Option<&AddressDataRequest>,
) -> Result<bool, Response<Body>> {
    let Some(request) = request else {
        return Ok(false);
    };
    let explicit = root
        .dav_child("prop")
        .and_then(|prop| prop.child(&ADDRESS_DATA))
        .is_some_and(|data| data.attribute(&Name::local("version")).is_some());
    let supported = supported_address_data();
    let known = if explicit {
        supported.supports(&request.data_type)
    } else {
        supported.types.iter().any(|t| {
            t.content_type
                .eq_ignore_ascii_case(&request.data_type.content_type)
        })
    };
    if !known {
        return Err(forbidden(SUPPORTED_ADDRESS_DATA));
    }
    Ok(explicit)
}

/// The `CARDDAV:address-data` of `card`, stored as `raw`: as stored when
/// the request wants all of it in its version, else shaped.
fn address_data(
    request: &AddressDataRequest,
    explicit: bool,
    card: &VCard,
    raw: &[u8],
) -> Result<Element, Name> {
    let mut request = request.clone();
    if !explicit && let Some(version) = card.version_value() {
        request.data_type.version = version.trim_matches([' ', '\t']).to_owned();
    }
    if request.props.is_none() {
        let mut data = request.to_address_data(card)?;
        data.text = String::from_utf8_lossy(raw).into_owned();
        return Ok(AddressData::to_element(&data));
    }
    Ok(request.to_address_data(card)?.to_element())
}
