//! Calendar and address object resources: the checks of a write into a
//! calendar or address book collection (RFC 4791 §5.3.2.1, RFC 6352
//! §6.3.2.1), the `UID` index, the conditional fields of writes to
//! objects, and the reading of objects for reports.

use std::fs::Metadata;
use std::sync::Arc;

use tokio::io::AsyncReadExt;
use whitetext_core::webdav::{Condition, IfHeader, Write};

use super::collection::{Collection, Kind};
use super::files::{Member, Place};
use super::path::DavPath;
use super::uid::{MAX_UID, Read, UidIndex};
use super::{ETAG_FIELD, Exchange, Found, Inner, error, etag, io_error, status};
use crate::{Body, HeaderMap, HeaderName, HeaderValue, Response, StatusCode};

/// What [`Inner::prepare_transfer`] found: the collection a file goes
/// into, with the file's `UID` and the state of the file read.
pub(super) struct Prepared(Option<(Collection, (Option<String>, Metadata))>);

/// An object read from its file.
pub(super) struct Object {
    pub(super) data: Vec<u8>,
    /// The metadata of the file read, for its entity tag.
    pub(super) metadata: Metadata,
}

impl Inner {
    /// Reads the object `path`: `None` if it is not a file or is larger
    /// than the object size limit, which no object the server stored is.
    pub(super) async fn read_object(
        &self,
        path: &DavPath,
    ) -> Result<Option<Object>, Response<Body>> {
        let max = self.ext.max_object_size;
        let file = match tokio::fs::File::open(path.file(&self.root)).await {
            Ok(file) => file,
            Err(failure) if failure.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(failure) => return Err(io_error(failure)),
        };
        let metadata = file.metadata().await.map_err(io_error)?;
        if !metadata.is_file() || metadata.len() > max {
            return Ok(None);
        }
        let mut data = Vec::new();
        file.take(max.saturating_add(1))
            .read_to_end(&mut data)
            .await
            .map_err(io_error)?;
        if data.len() as u64 > max {
            return Ok(None);
        }
        Ok(Some(Object { data, metadata }))
    }

    /// Checks `data`, sent with `content_type`, as an object of
    /// `collection`: 403 (Forbidden) with the precondition it breaks,
    /// the validity of the object for a `UID` longer than [`MAX_UID`]
    /// bytes, which the `UID` index would not hold. Returns its `UID`.
    pub(super) fn validate(
        &self,
        collection: &Collection,
        data: &[u8],
        content_type: &str,
    ) -> Result<Option<String>, Response<Body>> {
        let checked = match collection.kind {
            #[cfg(feature = "caldav")]
            Kind::Calendar => validate_calendar(collection, data, content_type),
            #[cfg(feature = "carddav")]
            Kind::AddressBook => {
                use whitetext_core::{carddav, vcard};
                carddav::validate_object(
                    data,
                    content_type,
                    &supported_address_data(),
                    Some(self.ext.max_object_size),
                    &vcard::Limits::DEFAULT,
                )
                .map(|info| Some(info.uid))
            }
        };
        let uid = checked.map_err(|name| error(StatusCode::FORBIDDEN, &[Condition::new(name)]))?;
        if uid.as_ref().is_some_and(|uid| uid.len() > MAX_UID) {
            let name = match collection.kind {
                #[cfg(feature = "caldav")]
                Kind::Calendar => whitetext_core::caldav::condition::VALID_CALENDAR_OBJECT_RESOURCE,
                #[cfg(feature = "carddav")]
                Kind::AddressBook => whitetext_core::carddav::condition::VALID_ADDRESS_DATA,
            };
            return Err(error(StatusCode::FORBIDDEN, &[Condition::new(name)]));
        }
        Ok(uid)
    }

    /// `PUT` of an object into the typed collection `collection`, once
    /// the `If` field and the locks were checked: the body is read up to
    /// the object size limit, checked and staged (written and synced)
    /// as sent, then renamed into place while no other write runs, if
    /// `If-Match` and `If-None-Match` hold, the collection is still what
    /// it was checked against (else it is checked again), no other object
    /// of the collection has its `UID` and the locks still let it. A body
    /// longer than `allowance`, the room the quota leaves, gets 507
    /// (Insufficient Storage).
    pub(super) async fn put_object(
        self: &Arc<Self>,
        exchange: Exchange,
        collection: Collection,
        conditions: Option<IfHeader>,
        allowance: Option<u64>,
    ) -> Result<Response<Body>, Response<Body>> {
        let too_large =
            |kind: Kind| error(StatusCode::FORBIDDEN, &[Condition::new(kind.max_size())]);
        let Exchange {
            path, head, body, ..
        } = exchange;
        let declared = head
            .headers
            .get(HeaderName::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        if declared.is_some_and(|length| length > self.ext.max_object_size) {
            return Err(too_large(collection.kind));
        }
        let data = read_body(body, self.ext.max_object_size)
            .await?
            .ok_or_else(|| too_large(collection.kind))?;
        if allowance.is_some_and(|allowance| data.len() as u64 > allowance) {
            return Err(super::files::quota_exceeded());
        }
        let content_type = head
            .headers
            .get(HeaderName::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let uid = self.validate(&collection, &data, content_type)?;
        #[cfg(feature = "caldav-scheduling")]
        let kind = collection.kind;
        let (Some(dir), Some(name)) = (path.parent(), path.segments().last()) else {
            return Err(status(StatusCode::METHOD_NOT_ALLOWED));
        };
        // The index is read before the writes are held, so that its
        // first reading of the objects does not hold other writes up;
        // what changes meanwhile is read again below.
        let _ = self.refresh_uids(&dir, collection.kind).await;
        // Written and synced before too; renamed into place under the
        // hold if the checks still pass.
        let staged = self.stage(&path, Body::full(data.clone()), None).await?;
        let writing = self.hold_writes().await;
        let checked = self
            .recheck_object(&path, &head.headers, collection, &data, content_type, uid)
            .await;
        let (uid, created) = match checked {
            Ok(checked) => checked,
            Err(response) => {
                staged.discard().await;
                return Err(response);
            }
        };
        #[cfg(feature = "caldav-scheduling")]
        match self.schedule_put(&path, kind, &data, &head.headers).await {
            Ok(None) => {}
            Ok(Some(scheduled)) => {
                staged.discard().await;
                let conditions = conditions.as_ref();
                return self
                    .commit_scheduled(path, uid, created, conditions, scheduled, writing)
                    .await;
            }
            Err(response) => {
                staged.discard().await;
                return Err(response);
            }
        }
        let write = if created {
            Write::Create
        } else {
            Write::Content
        };
        self.commit(staged, &path, conditions.as_ref(), write, Place::Typed)
            .await?;
        if created {
            self.dead().remove_tree(&path);
        }
        self.record_changed(&path);
        let mut response = status(if created {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        });
        if let Ok(metadata) = tokio::fs::metadata(path.file(&self.root)).await {
            if let Ok(value) = HeaderValue::from_vec(etag(&metadata).into_bytes()) {
                response.headers_mut().insert(ETAG_FIELD, value);
            }
            let member = Member {
                name: name.clone(),
                metadata,
            };
            self.uids().written(&dir, name, uid, &member);
        }
        drop(writing);
        Ok(response)
    }

    /// The checks of [`put_object`](Self::put_object) under the hold on
    /// the writes, once other writes are done: the collection, checked
    /// against again if it changed, the conditional fields and the `UID`.
    /// Returns the `UID` and whether the object is new.
    async fn recheck_object(
        &self,
        path: &DavPath,
        headers: &HeaderMap,
        mut collection: Collection,
        data: &[u8],
        content_type: &str,
        mut uid: Option<String>,
    ) -> Result<(Option<String>, bool), Response<Body>> {
        let (Some(dir), Some(name)) = (path.parent(), path.segments().last()) else {
            return Err(status(StatusCode::METHOD_NOT_ALLOWED));
        };
        match self.collection(&dir).await? {
            Some(fresh)
                if fresh.kind == collection.kind && fresh.properties == collection.properties => {}
            Some(fresh) => {
                uid = self.validate(&fresh, data, content_type)?;
                collection = fresh;
            }
            None => return Err(status(StatusCode::CONFLICT)),
        }
        let current = self.find(path).await?;
        let created = match &current {
            Found::File(_) => false,
            Found::Missing => true,
            Found::Collection(_) => return Err(status(StatusCode::METHOD_NOT_ALLOWED)),
            Found::Orphan => return Err(status(StatusCode::CONFLICT)),
        };
        check_match(headers, current.metadata().map(etag).as_deref())?;
        if let Some(uid) = &uid {
            self.check_uid(&dir, collection.kind, uid, &[name]).await?;
        }
        Ok((uid, created))
    }

    /// For a write to the object `found` of a typed collection: whether
    /// `If-Match` and `If-None-Match` hold (412 otherwise).
    pub(super) async fn check_object_match(
        &self,
        exchange: &Exchange,
        found: &Found,
    ) -> Result<(), Response<Body>> {
        if !matches!(found, Found::File(_))
            || self.parent_collection(&exchange.path).await?.is_none()
        {
            return Ok(());
        }
        check_match(
            &exchange.head.headers,
            found.metadata().map(etag).as_deref(),
        )
    }

    /// The checks of [`check_transfer`](Self::check_transfer) that can
    /// be made before the writes are held, so that the reading of an
    /// object and of the `UID` index of its new collection does not hold
    /// other writes up: kept if nothing changed meanwhile, made again
    /// otherwise. Failures are left for the checks under the hold.
    pub(super) async fn prepare_transfer(&self, from: &DavPath, to: &DavPath) -> Prepared {
        if !self.typed_collections() || !matches!(self.find(from).await, Ok(Found::File(_))) {
            return Prepared(None);
        }
        let Ok(Some(collection)) = self.parent_collection(to).await else {
            return Prepared(None);
        };
        let Ok(checked) = self.check_object(from, &collection).await else {
            return Prepared(None);
        };
        if checked.0.is_some()
            && let Some(dir) = to.parent()
        {
            let _ = self.refresh_uids(&dir, collection.kind).await;
        }
        Prepared(Some((collection, checked)))
    }

    /// For a `COPY` or `MOVE` of `from` to `to`, the caller holding the
    /// writes for the whole transfer: a collection may not go below a
    /// typed collection, and a file going into one must be an object of
    /// it whose `UID` no other object there has (RFC 4791 §5.3.2.1, RFC
    /// 6352 §6.3.2.1). The `UID` indexes of the collections at and below
    /// both paths are dropped.
    pub(super) async fn check_transfer(
        &self,
        from: &DavPath,
        to: &DavPath,
        source: &Found,
        moving: bool,
        prepared: Prepared,
    ) -> Result<(), Response<Body>> {
        if !self.typed_collections() {
            return Ok(());
        }
        if matches!(source, Found::Collection(_)) {
            if let Some(collection) = self.typed_ancestor(to).await? {
                let condition = Condition::new(collection.kind.location_ok());
                return Err(error(StatusCode::FORBIDDEN, &[condition]));
            }
            let mut uids = self.uids();
            uids.forget_tree(to);
            if moving {
                uids.forget_tree(from);
            }
            return Ok(());
        }
        let Some(collection) = self.parent_collection(to).await? else {
            return Ok(());
        };
        let now = tokio::fs::symlink_metadata(from.file(&self.root))
            .await
            .ok();
        let (uid, _) = match prepared.0 {
            Some((before, checked))
                if before.kind == collection.kind
                    && before.properties == collection.properties
                    && now
                        .as_ref()
                        .is_some_and(|now| super::uid::same_state(now, &checked.1)) =>
            {
                checked
            }
            _ => self.check_object(from, &collection).await?,
        };
        if let (Some(uid), Some(dir), Some(name)) = (&uid, to.parent(), to.segments().last()) {
            let mut except = vec![name.as_str()];
            if moving
                && from.parent().as_ref() == Some(&dir)
                && let Some(source) = from.segments().last()
            {
                except.push(source);
            }
            self.check_uid(&dir, collection.kind, uid, &except).await?;
        }
        Ok(())
    }

    /// Reads the file `from` and checks it as an object of `collection`:
    /// its `UID` and the state of the file read.
    async fn check_object(
        &self,
        from: &DavPath,
        collection: &Collection,
    ) -> Result<(Option<String>, Metadata), Response<Body>> {
        let kind = collection.kind;
        let object = self
            .read_object(from)
            .await?
            .ok_or_else(|| error(StatusCode::FORBIDDEN, &[Condition::new(kind.max_size())]))?;
        let uid = self.validate(collection, &object.data, media_type(kind))?;
        Ok((uid, object.metadata))
    }

    /// Checks that no object of `dir` but those named in `except` has
    /// `uid`: 403 (Forbidden) with `no-uid-conflict` and the URL of the
    /// one that has. The caller holds the writes.
    async fn check_uid(
        &self,
        dir: &DavPath,
        kind: Kind,
        uid: &str,
        except: &[&str],
    ) -> Result<(), Response<Body>> {
        // Looked up under the same lock as the refresh, so that another
        // collection's refresh does not evict this one in between.
        let found = self
            .refreshed_uids(dir, kind, |uids| uids.conflict(dir, uid, except))
            .await?;
        match found {
            Some(name) => {
                let condition = kind.uid_conflict(dir.join(&name).href(false));
                Err(error(StatusCode::FORBIDDEN, &[condition]))
            }
            None => Ok(()),
        }
    }

    /// The name of the object of `dir`, other than those named in
    /// `except`, that has `uid`, if any. The caller holds the writes.
    #[cfg(feature = "caldav-scheduling")]
    pub(super) async fn uid_holder(
        &self,
        dir: &DavPath,
        kind: Kind,
        uid: &str,
        except: &[&str],
    ) -> Result<Option<String>, Response<Body>> {
        self.refreshed_uids(dir, kind, |uids| uids.conflict(dir, uid, except))
            .await
    }

    /// The objects of `dir` that have one of the `UID`s of `wanted`, by
    /// name: their `UID` and name, as the index has them once brought up
    /// to date. The caller holds the writes.
    #[cfg(feature = "caldav-scheduling")]
    pub(super) async fn named_uids<V>(
        &self,
        dir: &DavPath,
        kind: Kind,
        wanted: &std::collections::HashMap<String, V>,
    ) -> Result<Vec<(String, String)>, Response<Body>> {
        // Read under the lock that refreshed it, before another
        // collection's refresh may drop it to make room.
        self.refreshed_uids(dir, kind, |uids| uids.named_uids(dir, wanted))
            .await
    }

    /// Brings the `UID` index of `dir` up to date with a listing of it:
    /// the objects it does not know, or that changed, are read, at most
    /// the object size limit each. The first time, that is every object
    /// of the collection, which costs a reading and parsing of all of
    /// them; writes call it before they hold the other writes, and again
    /// under them, which reads only what changed in between. 507
    /// (Insufficient Storage) if the index of `dir` does not fit.
    async fn refresh_uids(&self, dir: &DavPath, kind: Kind) -> Result<(), Response<Body>> {
        self.refreshed_uids(dir, kind, |_| ()).await
    }

    /// [`refresh_uids`](Self::refresh_uids), then `then` of the index.
    async fn refreshed_uids<T>(
        &self,
        dir: &DavPath,
        kind: Kind,
        then: impl FnOnce(&UidIndex) -> T,
    ) -> Result<T, Response<Body>> {
        let members = self.members(dir, true).await?.members;
        let stale: Vec<Member> = self
            .uids()
            .stale(dir, &members)
            .into_iter()
            .cloned()
            .collect();
        let mut read = Vec::with_capacity(stale.len());
        for member in stale {
            let path = dir.join(&member.name);
            let (uid, member) = match self.read_object(&path).await? {
                Some(object) => (
                    object_uid(kind, &object.data),
                    Member {
                        name: member.name,
                        metadata: object.metadata,
                    },
                ),
                None => (None, member),
            };
            read.push(Read {
                name: member.name.clone(),
                uid,
                member,
            });
        }
        let mut uids = self.uids();
        uids.refresh(dir, &members, read)
            .map_err(|_| status(StatusCode::INSUFFICIENT_STORAGE))?;
        Ok(then(&uids))
    }

    pub(super) fn uids(&self) -> std::sync::MutexGuard<'_, UidIndex> {
        self.ext
            .uids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// The media type of the objects of `kind`.
pub(super) fn media_type(kind: Kind) -> &'static str {
    match kind {
        #[cfg(feature = "caldav")]
        Kind::Calendar => whitetext_core::icalendar::MEDIA_TYPE,
        #[cfg(feature = "carddav")]
        Kind::AddressBook => whitetext_core::vcard::MEDIA_TYPE,
    }
}

/// The `CARDDAV:supported-address-data` of every address book: vCard
/// 3.0 and 4.0, the versions the server reads, stored as sent.
#[cfg(feature = "carddav")]
pub(super) fn supported_address_data() -> whitetext_core::carddav::SupportedAddressData {
    use whitetext_core::carddav::{AddressDataType, SupportedAddressData};
    use whitetext_core::vcard::Version;
    SupportedAddressData {
        types: vec![
            AddressDataType::vcard(Version::V3),
            AddressDataType::vcard(Version::V4),
        ],
    }
}

/// Checks a calendar object resource (RFC 4791 §4.1, §5.3.2.1): an
/// iCalendar 2.0 `text/calendar` body, valid data whose zones can be
/// read, the rules of `validate_object` and the collection's components.
#[cfg(feature = "caldav")]
fn validate_calendar(
    collection: &Collection,
    data: &[u8],
    content_type: &str,
) -> Result<Option<String>, whitetext_core::webdav::xml::Name> {
    use whitetext_core::caldav::{EvalBudget, condition, validate_object};
    use whitetext_core::icalendar::{self, Component, Timezones};
    if !essence(content_type).eq_ignore_ascii_case(icalendar::MEDIA_TYPE) {
        return Err(condition::SUPPORTED_CALENDAR_DATA);
    }
    let calendar = Component::parse(data, &icalendar::Limits::DEFAULT)
        .map_err(|_| condition::VALID_CALENDAR_DATA)?;
    let version = calendar.property("VERSION").map(|p| p.value.trim());
    if version.is_some_and(|v| v != "2.0") {
        return Err(condition::SUPPORTED_CALENDAR_DATA);
    }
    let info = validate_object(&calendar, collection.components().as_ref())?;
    let mut budget = EvalBudget::DEFAULT;
    match Timezones::from_calendar_metered(&calendar, &mut budget) {
        Ok(Ok(_)) => Ok(info.uid),
        _ => Err(condition::VALID_CALENDAR_DATA),
    }
}

/// The media type of a `Content-Type` value, without its parameters.
#[cfg(feature = "caldav")]
fn essence(content_type: &str) -> &str {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim_matches([' ', '\t'])
}

/// The `UID` of a stored object, if it can be read and is at most
/// [`MAX_UID`] bytes long: a longer one, which only another writer than
/// the server can store, conflicts with no object the server accepts.
fn object_uid(kind: Kind, data: &[u8]) -> Option<String> {
    stored_uid(kind, data).filter(|uid| uid.len() <= MAX_UID)
}

fn stored_uid(kind: Kind, data: &[u8]) -> Option<String> {
    match kind {
        #[cfg(feature = "caldav")]
        Kind::Calendar => {
            use whitetext_core::icalendar::{self, Component};
            let calendar = Component::parse(data, &icalendar::Limits::DEFAULT).ok()?;
            let component = calendar.components.iter().find(|c| c.name != "VTIMEZONE")?;
            Some(component.property("UID")?.value.clone())
        }
        #[cfg(feature = "carddav")]
        Kind::AddressBook => {
            use whitetext_core::vcard::{self, VCard};
            let card = VCard::parse(data, &vcard::Limits::DEFAULT).ok()?;
            Some(card.property("UID")?.value.clone())
        }
    }
}

/// Reads a request body of at most `max` bytes: `None` past them, 400
/// (Bad Request) when it fails.
async fn read_body(mut body: Body, max: u64) -> Result<Option<Vec<u8>>, Response<Body>> {
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|_| status(StatusCode::BAD_REQUEST))?;
        if (data.len() + chunk.len()) as u64 > max {
            return Ok(None);
        }
        data.extend_from_slice(&chunk);
    }
    Ok(Some(data))
}

/// Evaluates `If-Match` and `If-None-Match` (RFC 9110 §13.1.1, §13.1.2)
/// for a write to a resource whose entity tag is `current`, `None` when
/// there is none: 412 (Precondition Failed) when one is false. `If-Match`
/// compares strongly, `If-None-Match` weakly.
pub(super) fn check_match(
    headers: &HeaderMap,
    current: Option<&str>,
) -> Result<(), Response<Body>> {
    let failed = || status(StatusCode::PRECONDITION_FAILED);
    let opaque = |tag: &str| tag.strip_prefix("W/").unwrap_or(tag).to_owned();
    let mut if_match = headers.get_all(HeaderName::IF_MATCH).peekable();
    if if_match.peek().is_some() {
        let tags = list(if_match);
        let holds = match current {
            Some(current) => tags.iter().any(|tag| tag == "*" || tag == current),
            None => false,
        };
        if !holds {
            return Err(failed());
        }
    }
    let mut if_none_match = headers.get_all(HeaderName::IF_NONE_MATCH).peekable();
    if if_none_match.peek().is_some() {
        let tags = list(if_none_match);
        let matched = current.is_some_and(|current| {
            tags.iter()
                .any(|tag| tag == "*" || opaque(tag) == opaque(current))
        });
        if matched {
            return Err(failed());
        }
    }
    Ok(())
}

/// The members of a list field, trimmed. Entity tags hold no commas.
fn list<'a>(values: impl Iterator<Item = &'a HeaderValue>) -> Vec<String> {
    values
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|tag| tag.trim_matches([' ', '\t']).to_owned())
        .filter(|tag| !tag.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditional_writes() {
        let headers = |name: HeaderName, value: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(name, HeaderValue::from_static(value));
            headers
        };
        let tag = Some("\"1-2\"");
        assert!(check_match(&HeaderMap::new(), None).is_ok());
        assert!(check_match(&headers(HeaderName::IF_MATCH, "\"1-2\""), tag).is_ok());
        assert!(check_match(&headers(HeaderName::IF_MATCH, "\"x\", \"1-2\""), tag).is_ok());
        assert!(check_match(&headers(HeaderName::IF_MATCH, "W/\"1-2\""), tag).is_err());
        assert!(check_match(&headers(HeaderName::IF_MATCH, "*"), None).is_err());
        assert!(check_match(&headers(HeaderName::IF_MATCH, "*"), tag).is_ok());
        assert!(check_match(&headers(HeaderName::IF_NONE_MATCH, "*"), tag).is_err());
        assert!(check_match(&headers(HeaderName::IF_NONE_MATCH, "*"), None).is_ok());
        assert!(check_match(&headers(HeaderName::IF_NONE_MATCH, "W/\"1-2\""), tag).is_err());
        assert!(check_match(&headers(HeaderName::IF_NONE_MATCH, "\"3\""), tag).is_ok());
    }
}
