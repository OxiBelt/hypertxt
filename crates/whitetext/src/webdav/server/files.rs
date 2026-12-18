//! The methods that read and change files: `GET`, `HEAD`, `PUT`,
//! `DELETE` and `MKCOL` (RFC 9110 §9.3, RFC 4918 §9).

use std::fs::Metadata;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use whitetext_core::webdav::{IfHeader, Write};

use super::path::{self, DavPath, TEMPORARY};
use super::prefer::{self, Wanted};
use super::{
    CONTENT_RANGE, ETAG_FIELD, Exchange, Found, Inner, LAST_MODIFIED, Writing, etag, io_error,
    status,
};
use crate::{Body, HeaderName, HeaderValue, Response, ResponseHead, StatusCode};

impl Inner {
    /// `GET` and `HEAD`: a file's content, or a collection's member names
    /// as text, one a line.
    pub(super) async fn get(
        &self,
        exchange: Exchange,
        with_body: bool,
    ) -> Result<Response<Body>, Response<Body>> {
        let found = self.find(&exchange.path).await?;
        if !found.exists() {
            return Err(status(StatusCode::NOT_FOUND));
        }
        self.check_if(&exchange).await?;
        // A scheduling object resource is read once, for its schedule tag
        // (RFC 6638 §3.2.10) and content.
        #[cfg(feature = "caldav-scheduling")]
        if matches!(found, Found::File(_))
            && let Some(object) = self.scheduling_object(&exchange.path).await?
        {
            let length = object.data.len() as u64;
            let body = if with_body {
                Body::full(object.data)
            } else {
                Body::empty()
            };
            let mut response = Response::new(ResponseHead::new(StatusCode::OK), body);
            if !with_body {
                let headers = response.headers_mut();
                headers.insert(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(length));
            }
            insert_validators(response.headers_mut(), &object.metadata);
            super::implicit::insert_tag(&mut response, &object.tag);
            return Ok(response);
        }
        let (body, length, metadata) = match found {
            Found::File(_) if with_body => {
                let file = tokio::fs::File::open(exchange.path.file(&self.root))
                    .await
                    .map_err(io_error)?;
                // The file opened, which a `PUT` may have replaced since.
                let metadata = file.metadata().await.map_err(io_error)?;
                if !metadata.is_file() {
                    return Err(status(StatusCode::CONFLICT));
                }
                let length = metadata.len();
                (stream(file).with_length(length), length, metadata)
            }
            Found::File(metadata) => (Body::empty(), metadata.len(), metadata),
            Found::Collection(metadata) => {
                let mut listing = String::new();
                let members = self.members(&exchange.path, true).await?;
                for member in members.members {
                    listing.push_str(&member.name);
                    if member.metadata.is_dir() {
                        listing.push('/');
                    }
                    listing.push('\n');
                }
                let length = listing.len() as u64;
                let body = if with_body {
                    Body::full(listing)
                } else {
                    Body::empty()
                };
                (body, length, metadata)
            }
            _ => return Err(status(StatusCode::NOT_FOUND)),
        };
        let collection = metadata.is_dir();
        let mut response = Response::new(ResponseHead::new(StatusCode::OK), body);
        let headers = response.headers_mut();
        if !with_body {
            headers.insert(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(length));
        }
        if collection {
            headers.insert(
                HeaderName::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
        }
        insert_validators(headers, &metadata);
        Ok(response)
    }

    /// `PUT`: writes the body to a staged file and renames it over the
    /// target, so a failed transfer leaves the old content.
    pub(super) async fn put(
        self: &Arc<Self>,
        exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        // A partial `PUT` would be taken for the whole content (RFC 9110
        // §14.5).
        if exchange.head.headers.contains(CONTENT_RANGE) {
            return Err(status(StatusCode::BAD_REQUEST));
        }
        let declared = exchange
            .head
            .headers
            .get(HeaderName::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        if declared.is_some_and(|length| length > self.max_put) {
            return Err(status(StatusCode::CONTENT_TOO_LARGE));
        }
        let found = self.find(&exchange.path).await?;
        let replaced = found.metadata().map_or(0, Metadata::len);
        let created = match found {
            Found::Collection(_) => return Err(status(StatusCode::METHOD_NOT_ALLOWED)),
            Found::Orphan => return Err(status(StatusCode::CONFLICT)),
            Found::Missing => true,
            Found::File(_) => false,
        };
        if exchange.path.is_root() {
            return Err(status(StatusCode::METHOD_NOT_ALLOWED));
        }
        #[cfg(feature = "caldav-scheduling")]
        self.check_mailbox_write(&exchange.path, false)?;
        let wanted = Wanted::of(&exchange.head, None);
        let conditions = self.check_if(&exchange).await?;
        let write = if created {
            Write::Create
        } else {
            Write::Content
        };
        self.check_locks(conditions.as_ref(), &[(&exchange.path, write)])?;
        let allowance = self.allowance_for(replaced, declared).await?;
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if let Some(collection) = self.parent_collection(&exchange.path).await? {
            return self
                .put_object(exchange, collection, conditions, allowance)
                .await;
        }
        self.replace_file(
            &exchange.path,
            exchange.body,
            conditions.as_ref(),
            write,
            Place::Plain,
            allowance,
        )
        .await?;
        if created {
            // A new resource has no dead properties of an old one.
            self.dead().remove_tree(&exchange.path);
        }
        self.record_changed(&exchange.path);
        Ok(self.stored(&exchange.path, created, wanted).await)
    }

    /// The answer to a write that stored the file of `path`: 201
    /// (Created) or 204 (No Content) with its entity tag, or the file
    /// itself if the request prefers `return=representation`.
    pub(super) async fn stored(
        &self,
        path: &DavPath,
        created: bool,
        wanted: Wanted,
    ) -> Response<Body> {
        let target = path.file(&self.root);
        if wanted.representation
            && let Some(response) = representation(&target, path, created).await
        {
            return response;
        }
        let code = if created {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        };
        let mut response = status(code);
        if let Ok(metadata) = tokio::fs::metadata(&target).await {
            response
                .headers_mut()
                .insert(ETAG_FIELD, header(etag(&metadata)));
        }
        response
    }

    /// How many bytes a write that replaces `replaced` bytes may store
    /// under the quota, `None` without one; 507 (Insufficient Storage)
    /// with `DAV:quota-not-exceeded` if the `declared` length is more.
    pub(super) async fn allowance_for(
        &self,
        replaced: u64,
        declared: Option<u64>,
    ) -> Result<Option<u64>, Response<Body>> {
        #[cfg(feature = "webdav-quota")]
        let allowance = self.allowance(replaced).await?;
        #[cfg(not(feature = "webdav-quota"))]
        let allowance = {
            let _ = replaced;
            None
        };
        if declared
            .zip(allowance)
            .is_some_and(|(length, allowance)| length > allowance)
        {
            return Err(quota_exceeded());
        }
        Ok(allowance)
    }

    /// Writes `body` to a staged file and renames it over `path` if the
    /// locks still let the request make the `write` and, for a file
    /// going into a plain collection, if it is still plain. A body
    /// beyond `allowance`, the room a quota leaves, gets 507 (Insufficient
    /// Storage).
    pub(super) async fn replace_file(
        &self,
        path: &DavPath,
        body: Body,
        conditions: Option<&IfHeader>,
        write: Write,
        place: Place,
        allowance: Option<u64>,
    ) -> Result<(), Response<Body>> {
        let staged = self.stage(path, body, allowance).await?;
        self.commit(staged, path, conditions, write, place).await
    }

    /// Writes `body`, the new content of `path`, to a new file of the
    /// staging directory (see [`staging_file`](Self::staging_file)), up
    /// to the `PUT` limit, and syncs it, without holding other writes.
    pub(super) async fn stage(
        &self,
        path: &DavPath,
        body: Body,
        allowance: Option<u64>,
    ) -> Result<Staged, Response<Body>> {
        let target = path.file(&self.root);
        let mut file = self.staging_file(&target).await;
        // A new file only, so that nothing planted at the name is followed.
        let open = |file: PathBuf| async move {
            let out = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&file)
                .await;
            (file, out)
        };
        let (opened, mut out) = open(file).await;
        file = opened;
        if out
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            && file.parent() != target.parent()
        {
            // The staging directory went: made again for the next one.
            self.staging_ready.store(false, Ordering::Relaxed);
            (file, out) = open(temporary_name(&target)).await;
        }
        let out = out.map_err(io_error)?;
        // Removed if the request fails or is dropped before the rename.
        let staged = Staged(Temporary(Some(file)));
        if let Err(response) = self.write(out, body, allowance).await {
            staged.discard().await;
            return Err(response);
        }
        Ok(staged)
    }

    /// Renames the `staged` file over `path` once the checks of
    /// [`replace_file`](Self::replace_file) hold; it is removed if they
    /// do not.
    pub(super) async fn commit(
        &self,
        staged: Staged,
        path: &DavPath,
        conditions: Option<&IfHeader>,
        write: Write,
        place: Place,
    ) -> Result<(), Response<Body>> {
        let committed = self
            .commit_staged(staged.path(), path, conditions, write, place)
            .await;
        match committed {
            Ok(Committed::Renamed) => staged.keep(),
            // A copy went in its place: the staged file is left.
            Ok(Committed::Copied) | Err(_) => staged.discard().await,
        }
        committed.map(|_| ())
    }

    async fn commit_staged(
        &self,
        file: &Path,
        path: &DavPath,
        conditions: Option<&IfHeader>,
        write: Write,
        place: Place,
    ) -> Result<Committed, Response<Body>> {
        // The collection may have become a typed one, by a `MOVE` or
        // `COPY` onto it, since the request looked; its writes are held
        // while it is checked again and the file goes in.
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        let _writing = match place {
            Place::Plain => {
                let writing = self.hold_writes().await;
                if writing.is_some() && self.parent_collection(path).await?.is_some() {
                    return Err(status(StatusCode::CONFLICT));
                }
                writing
            }
            Place::Typed => None,
        };
        #[cfg(not(any(feature = "caldav", feature = "carddav")))]
        let _ = place;
        // Checked again, since a lock may have come while the body
        // arrived.
        self.check_locks(conditions, &[(path, write)])?;
        let target = path.file(&self.root);
        match tokio::fs::rename(file, &target).await {
            Err(error) if error.kind() == io::ErrorKind::CrossesDevices => {
                // The target is on another file system than the staging
                // directory: copied next to it first.
                // Removed if the copy fails or the request is dropped.
                let copy = temporary_name(&target);
                let mut left = Temporary(Some(copy.clone()));
                let copied = async {
                    tokio::fs::copy(file, &copy).await?;
                    tokio::fs::File::open(&copy).await?.sync_all().await?;
                    tokio::fs::rename(&copy, &target).await
                }
                .await;
                if copied.is_ok() {
                    left.0 = None;
                }
                copied.map(|()| Committed::Copied).map_err(io_error)
            }
            renamed => renamed.map(|()| Committed::Renamed).map_err(io_error),
        }
    }

    /// A new name for a file that will be renamed to `target`: in the
    /// staging directory, [`STAGING`] at the root, so that a `MOVE` or
    /// `DELETE` of the parent collection meanwhile does not strand it
    /// where no request can reach; next to `target` when the directory
    /// cannot be used or, on Unix, is on another file system. The first
    /// use removes files left there for a day, by a server that stopped
    /// during a write.
    async fn staging_file(&self, target: &Path) -> PathBuf {
        let dir = self.root.join(STAGING);
        #[cfg(unix)]
        {
            let parent = match target.parent() {
                Some(parent) => device(parent).await,
                None => None,
            };
            let root = match self.root_device.get() {
                Some(root) => *root,
                None => {
                    let root = device(&self.root).await;
                    *self.root_device.get_or_init(|| root)
                }
            };
            if parent.is_none() || parent != root {
                return temporary_name(target);
            }
        }
        if self.staging_unusable.load(Ordering::Relaxed) {
            return temporary_name(target);
        }
        if !self.staging_ready.load(Ordering::Relaxed) {
            let made = match tokio::fs::create_dir(&dir).await {
                Ok(()) => true,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => true,
                Err(error) => {
                    // A root the server may not write: not tried again
                    // for each write. Other errors may pass.
                    if matches!(
                        error.kind(),
                        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
                    ) {
                        self.staging_unusable.store(true, Ordering::Relaxed);
                    }
                    false
                }
            };
            // A directory of its own, not a link planted at the name.
            let usable = made
                && tokio::fs::symlink_metadata(&dir)
                    .await
                    .is_ok_and(|metadata| metadata.is_dir());
            if !usable {
                return temporary_name(target);
            }
            self.staging_ready.store(true, Ordering::Relaxed);
            if !self.staging_swept.swap(true, Ordering::Relaxed) {
                drop(tokio::spawn(sweep(dir.clone())));
            }
        }
        temporary_name(&dir.join("file"))
    }

    /// Writes `body` to `out`: 413 (Content Too Large) beyond the largest
    /// `PUT`, 507 (Insufficient Storage) beyond `allowance`, the room the
    /// quota leaves.
    async fn write(
        &self,
        mut out: tokio::fs::File,
        mut body: Body,
        allowance: Option<u64>,
    ) -> Result<(), Response<Body>> {
        let mut written: u64 = 0;
        while let Some(data) = body.data().await {
            let data = data.map_err(|_| status(StatusCode::BAD_REQUEST))?;
            written = written.saturating_add(data.len() as u64);
            if written > self.max_put {
                return Err(status(StatusCode::CONTENT_TOO_LARGE));
            }
            if allowance.is_some_and(|allowance| written > allowance) {
                return Err(quota_exceeded());
            }
            out.write_all(&data).await.map_err(io_error)?;
        }
        out.sync_all().await.map_err(io_error)
    }

    /// `DELETE` (RFC 4918 §9.6): removes a file, or a collection and all
    /// its members.
    pub(super) async fn delete(
        self: &Arc<Self>,
        exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        if exchange.path.is_root() {
            return Err(status(StatusCode::FORBIDDEN));
        }
        // A collection goes with the typed collections below it, which no
        // other write may change or take as the place of an object
        // meanwhile: the writes are held from before it is checked.
        let mut writing: Writing = None;
        let found = loop {
            let found = self.find(&exchange.path).await?;
            if !found.exists() {
                return Err(status(StatusCode::NOT_FOUND));
            }
            // With scheduling, the removal of an object of a calendar
            // home delivers messages, which the hold keeps consistent too.
            let held = matches!(found, Found::Collection(_)) || self.near_home(&exchange.path);
            if held && writing.is_none() {
                writing = self.hold_writes().await;
                if writing.is_some() {
                    // Looked at again under the hold.
                    continue;
                }
            }
            break found;
        };
        let conditions = self.check_if(&exchange).await?;
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        self.check_object_match(&exchange, &found).await?;
        self.check_locks(conditions.as_ref(), &[(&exchange.path, Write::Remove)])?;
        #[cfg(feature = "caldav-scheduling")]
        if let Some(plan) = self.schedule_delete(&exchange, &found).await? {
            // Removed and delivered to the end, even if the request goes.
            let inner = Arc::clone(self);
            let path = exchange.path;
            return super::implicit::detached(async move {
                let _writing = writing;
                inner.remove_found(&path, &found).await?;
                inner.apply(plan).await;
                Ok(status(StatusCode::NO_CONTENT))
            })
            .await;
        }
        self.remove_found(&exchange.path, &found).await?;
        drop(writing);
        Ok(status(StatusCode::NO_CONTENT))
    }

    /// Removes `found`, the resource at `path`, for a `DELETE`, with its
    /// properties, locks and `UID` indexes.
    async fn remove_found(&self, path: &DavPath, found: &Found) -> Result<(), Response<Body>> {
        let collection = matches!(found, Found::Collection(_));
        let removed = remove(&path.file(&self.root), found).await;
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if collection {
            self.uids().forget_tree(path);
        }
        if removed.is_ok() || collection {
            self.record_removed(path, collection);
        }
        if removed.is_err() && collection && self.find(path).await.is_ok_and(|f| f.exists()) {
            // Some members may have gone: the collection that stays is
            // another one for synchronization, which starts over.
            self.record_changed(path);
        }
        if let Err(error) = removed {
            // Properties of members that went stay until a new resource
            // takes the name, which drops them.
            if matches!(self.find(path).await, Ok(Found::Missing)) {
                self.dead().remove_tree(path);
                self.drop_locks(path);
            }
            return Err(io_error(error));
        }
        self.dead().remove_tree(path);
        self.drop_locks(path);
        Ok(())
    }

    /// `MKCOL` (RFC 4918 §9.3): creates a collection.
    pub(super) async fn mkcol(
        &self,
        mut exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        // An extended MKCOL (RFC 5689) has a body, read before the writes
        // are held and the request checked; plain WebDAV defines none
        // (§9.3.1).
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if self.typed_collections() {
            let body = self.xml_body(exchange.take_body()).await?;
            let _writing = self.hold_writes().await;
            self.check_mkcol(&exchange).await?;
            if !super::create::is_blank(&body) {
                return self.extended_mkcol(&exchange.path, &body).await;
            }
            return self.make_collection(&exchange.path).await;
        }
        self.check_mkcol(&exchange).await?;
        #[cfg(feature = "webdav-mkcol")]
        {
            let body = exchange.take_body();
            let request = self.plain_mkcol_request(&exchange.head, body).await?;
            let made = self.make_collection(&exchange.path).await?;
            match request {
                Some(request) => self.set_mkcol_properties(&exchange.path, request).await,
                None => Ok(made),
            }
        }
        // RFC 4918 defines no request body for MKCOL (§9.3.1).
        #[cfg(not(feature = "webdav-mkcol"))]
        {
            let body = exchange
                .take_body()
                .collect_limited(0)
                .await
                .map_err(|_| status(StatusCode::UNSUPPORTED_MEDIA_TYPE))?;
            if !body.is_empty() {
                return Err(status(StatusCode::UNSUPPORTED_MEDIA_TYPE));
            }
            self.make_collection(&exchange.path).await
        }
    }

    /// Checks a `MKCOL`: nothing at its path, the parent a collection,
    /// the `If` field true and the locks' tokens submitted.
    async fn check_mkcol(&self, exchange: &Exchange) -> Result<(), Response<Body>> {
        #[cfg(feature = "caldav-scheduling")]
        self.check_mailbox_write(&exchange.path, true)?;
        match self.find(&exchange.path).await? {
            Found::Missing => {}
            Found::Orphan => return Err(status(StatusCode::CONFLICT)),
            _ => return Err(status(StatusCode::METHOD_NOT_ALLOWED)),
        }
        let conditions = self.check_if(exchange).await?;
        self.check_locks(conditions.as_ref(), &[(&exchange.path, Write::Create)])
    }

    /// Creates the collection `path`, without properties. With typed
    /// collections, the caller holds the writes, so that a typed
    /// collection made under a temporary name and renamed here finds the
    /// name free.
    pub(super) async fn make_collection(
        &self,
        path: &DavPath,
    ) -> Result<Response<Body>, Response<Body>> {
        tokio::fs::create_dir(path.file(&self.root))
            .await
            .map_err(io_error)?;
        self.dead().remove_tree(path);
        self.record_changed(path);
        Ok(status(StatusCode::CREATED))
    }

    /// The members of the collection `path` that the server serves: names
    /// that are valid and not symbolic links, sorted by name. With
    /// `limited`, more than the member limit gets 507 (Insufficient
    /// Storage).
    pub(super) async fn members(
        &self,
        path: &DavPath,
        limited: bool,
    ) -> Result<Members, Response<Body>> {
        let mut entries = tokio::fs::read_dir(path.file(&self.root))
            .await
            .map_err(io_error)?;
        let mut members = Members {
            members: Vec::new(),
            skipped: false,
        };
        while let Some(entry) = entries.next_entry().await.map_err(io_error)? {
            // The entry itself: a symbolic link is not followed.
            let (Ok(name), Ok(metadata)) =
                (entry.file_name().into_string(), entry.metadata().await)
            else {
                members.skipped = true;
                continue;
            };
            if path::is_temporary(&name) {
                continue;
            }
            let kind = metadata.file_type();
            if !path::is_name(&name) || kind.is_symlink() || !(kind.is_dir() || kind.is_file()) {
                members.skipped = true;
                continue;
            }
            if limited && members.members.len() >= self.max_members {
                return Err(status(StatusCode::INSUFFICIENT_STORAGE));
            }
            members.members.push(Member { name, metadata });
        }
        members.members.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(members)
    }
}

/// Where [`Inner::replace_file`] puts a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Place {
    /// Into a plain collection, as the request found it.
    Plain,
    /// Into a typed collection, the caller holding the writes.
    #[cfg_attr(not(any(feature = "caldav", feature = "carddav")), allow(dead_code))]
    Typed,
}

/// The members of a collection.
pub(super) struct Members {
    pub(super) members: Vec<Member>,
    /// Whether entries the server does not serve were left out.
    pub(super) skipped: bool,
}

/// A member of a collection.
#[derive(Clone, Debug)]
pub(super) struct Member {
    pub(super) name: String,
    pub(super) metadata: Metadata,
}

/// A file written for a `PUT`, removed when dropped unless renamed into
/// place.
#[derive(Debug)]
pub(super) struct Staged(Temporary);

/// How a staged file went in place of its target.
enum Committed {
    /// It was renamed there.
    Renamed,
    /// It was copied there, from another file system, and is left.
    Copied,
}

impl Staged {
    pub(super) fn path(&self) -> &Path {
        self.0.0.as_deref().unwrap_or(Path::new(""))
    }

    /// Keeps the file, which was renamed into place.
    fn keep(mut self) {
        self.0.0 = None;
    }

    /// Removes the file now.
    pub(super) async fn discard(mut self) {
        if let Some(file) = self.0.0.take() {
            let _ = tokio::fs::remove_file(file).await;
        }
    }
}

/// A temporary file, removed when dropped unless taken.
#[derive(Debug)]
pub(super) struct Temporary(pub(super) Option<PathBuf>);

impl Drop for Temporary {
    fn drop(&mut self) {
        let Some(file) = self.0.take() else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(move || std::fs::remove_file(file))),
            Err(_) => drop(std::fs::remove_file(file)),
        }
    }
}

/// A directory made for a request, removed with its content when
/// dropped unless kept.
#[cfg(any(feature = "caldav", feature = "carddav"))]
#[derive(Debug)]
pub(super) struct TemporaryDir(pub(super) Option<PathBuf>);

#[cfg(any(feature = "caldav", feature = "carddav"))]
impl TemporaryDir {
    pub(super) fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or(Path::new(""))
    }

    /// Keeps the directory, which is in place.
    pub(super) fn keep(mut self) {
        self.0 = None;
    }

    /// Removes the directory now.
    pub(super) async fn remove(mut self) {
        if let Some(dir) = self.0.take() {
            let _ = tokio::fs::remove_dir_all(dir).await;
        }
    }
}

#[cfg(any(feature = "caldav", feature = "carddav"))]
impl Drop for TemporaryDir {
    fn drop(&mut self) {
        let Some(dir) = self.0.take() else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(move || std::fs::remove_dir_all(dir))),
            Err(_) => drop(std::fs::remove_dir_all(dir)),
        }
    }
}

/// A body that reads `file` in pieces as the peer takes them. A read
/// error ends the body early, which the connection reports as an error.
fn stream(mut file: tokio::fs::File) -> Body {
    let (mut sender, body) = Body::channel(4);
    tokio::spawn(async move {
        let mut buffer = vec![0; 64 * 1024];
        loop {
            match file.read(&mut buffer).await {
                Ok(0) => {
                    sender.finish();
                    break;
                }
                Ok(n) => {
                    if sender.send_data(buffer[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    body
}

/// Removes a file or a collection with its members.
pub(super) async fn remove(file: &Path, found: &Found) -> io::Result<()> {
    match found {
        Found::Collection(_) => tokio::fs::remove_dir_all(file).await,
        _ => tokio::fs::remove_file(file).await,
    }
}

/// The staging directory at the root, where `PUT` writes files before
/// they are renamed into place; hidden as the temporary files are.
pub(super) const STAGING: &str = ".~whitetext-staging";

/// How long a file stays in the staging directory before the next run
/// of the server takes it for one left by a write that stopped.
const STALE: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// The file system of `path`.
#[cfg(unix)]
async fn device(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    tokio::fs::metadata(path).await.ok().map(|m| m.dev())
}

/// Removes the files of the staging directory `dir` older than
/// [`STALE`].
async fn sweep(dir: PathBuf) {
    let Ok(mut entries) = tokio::fs::read_dir(&dir).await else {
        return;
    };
    let now = SystemTime::now();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let Ok(metadata) = entry.metadata().await else {
            continue;
        };
        let old = metadata
            .modified()
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age > STALE);
        if metadata.is_file() && old {
            let _ = tokio::fs::remove_file(entry.path()).await;
        }
    }
}

/// A name for a temporary file next to `target`.
pub(super) fn temporary_name(target: &Path) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let unique = super::unique();
    target.with_file_name(format!("{TEMPORARY}{nanos:x}-{unique:x}"))
}

/// The answer to a `PUT` that prefers `return=representation` (RFC 8144
/// §3.1): 201 (Created) or 200 (OK) with the file as it is now, or `None`
/// if it cannot be read.
async fn representation(target: &Path, path: &DavPath, created: bool) -> Option<Response<Body>> {
    let file = tokio::fs::File::open(target).await.ok()?;
    let metadata = file.metadata().await.ok()?;
    if !metadata.is_file() {
        return None;
    }
    let code = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let body = stream(file).with_length(metadata.len());
    let mut response = Response::new(ResponseHead::new(code), body);
    let headers = response.headers_mut();
    headers.insert(HeaderName::CONTENT_LOCATION, header(path.href(false)));
    insert_validators(headers, &metadata);
    prefer::applied(&mut response, &[("return", Some("representation"))]);
    Some(response)
}

/// The refusal of a write beyond the quota.
pub(super) fn quota_exceeded() -> Response<Body> {
    #[cfg(feature = "webdav-quota")]
    return super::quota::exceeded();
    #[cfg(not(feature = "webdav-quota"))]
    status(StatusCode::INSUFFICIENT_STORAGE)
}

fn header(value: String) -> HeaderValue {
    HeaderValue::from_vec(value.into_bytes()).unwrap_or(HeaderValue::from_static(""))
}

/// Adds `ETag` and `Last-Modified`.
fn insert_validators(headers: &mut crate::HeaderMap, metadata: &Metadata) {
    headers.insert(ETAG_FIELD, header(etag(metadata)));
    if let Ok(modified) = metadata.modified() {
        headers.insert(
            LAST_MODIFIED,
            crate::clock::from_system_time(modified).to_header_value(),
        );
    }
}
