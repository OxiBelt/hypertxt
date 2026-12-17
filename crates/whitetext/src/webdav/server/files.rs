//! The methods that read and change files: `GET`, `HEAD`, `PUT`,
//! `DELETE` and `MKCOL` (RFC 9110 §9.3, RFC 4918 §9).

use std::fs::Metadata;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use whitetext_core::webdav::{IfHeader, Write};

use super::path::{self, DavPath, TEMPORARY};
use super::prefer::{self, Wanted};
use super::{
    CONTENT_RANGE, ETAG_FIELD, Exchange, Found, Inner, LAST_MODIFIED, etag, io_error, status,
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

    /// `PUT`: writes the body to a temporary file next to the target and
    /// renames it, so a failed transfer leaves the old content.
    pub(super) async fn put(&self, exchange: Exchange) -> Result<Response<Body>, Response<Body>> {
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
        let created = match found {
            Found::Collection(_) => return Err(status(StatusCode::METHOD_NOT_ALLOWED)),
            Found::Orphan => return Err(status(StatusCode::CONFLICT)),
            Found::Missing => true,
            Found::File(_) => false,
        };
        let replaced = found.metadata().map_or(0, Metadata::len);
        if exchange.path.is_root() {
            return Err(status(StatusCode::METHOD_NOT_ALLOWED));
        }
        let wanted = Wanted::of(&exchange.head, None);
        let conditions = self.check_if(&exchange).await?;
        let write = if created {
            Write::Create
        } else {
            Write::Content
        };
        self.check_locks(conditions.as_ref(), &[(&exchange.path, write)])?;
        let allowance = self.allowance_for(replaced, declared).await?;
        self.store(
            &exchange.path,
            exchange.body,
            conditions.as_ref(),
            write,
            allowance,
        )
        .await?;
        if created {
            // A new resource has no dead properties of an old one.
            self.dead().remove_tree(&exchange.path);
        }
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

    /// Writes `body` to a temporary file next to the file of `path` and
    /// renames it to that file, checking the locks of `write` again
    /// first, since a lock may have come while the body arrived.
    pub(super) async fn store(
        &self,
        path: &DavPath,
        body: Body,
        conditions: Option<&IfHeader>,
        write: Write,
        allowance: Option<u64>,
    ) -> Result<(), Response<Body>> {
        let target = path.file(&self.root);
        let file = temporary_name(&target);
        // A new file only, so that nothing planted at the name is followed.
        let out = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file)
            .await
            .map_err(io_error)?;
        // Removed if the request fails or is dropped before the rename.
        let mut temporary = Temporary(Some(file.clone()));
        let written = match self.write(out, body, allowance).await {
            Ok(()) => match self.check_locks(conditions, &[(path, write)]) {
                Ok(()) => tokio::fs::rename(&file, &target).await.map_err(io_error),
                Err(response) => Err(response),
            },
            Err(response) => Err(response),
        };
        temporary.0 = None;
        if written.is_err() {
            let _ = tokio::fs::remove_file(&file).await;
        }
        written
    }

    /// Writes `body` to `out`: 413 (Content Too Large) beyond the largest
    /// `PUT`, 507 (Insufficient Storage) beyond `allowance`, the room the
    /// quota leaves.
    pub(super) async fn write(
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
        &self,
        exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        if exchange.path.is_root() {
            return Err(status(StatusCode::FORBIDDEN));
        }
        let found = self.find(&exchange.path).await?;
        if !found.exists() {
            return Err(status(StatusCode::NOT_FOUND));
        }
        let conditions = self.check_if(&exchange).await?;
        self.check_locks(conditions.as_ref(), &[(&exchange.path, Write::Remove)])?;
        let removed = remove(&exchange.path.file(&self.root), &found).await;
        if let Err(error) = removed {
            // Properties of members that went stay until a new resource
            // takes the name, which drops them.
            if matches!(self.find(&exchange.path).await, Ok(Found::Missing)) {
                self.dead().remove_tree(&exchange.path);
                self.drop_locks(&exchange.path);
            }
            return Err(io_error(error));
        }
        self.dead().remove_tree(&exchange.path);
        self.drop_locks(&exchange.path);
        Ok(status(StatusCode::NO_CONTENT))
    }

    /// `MKCOL` (RFC 4918 §9.3): creates a collection.
    pub(super) async fn mkcol(&self, exchange: Exchange) -> Result<Response<Body>, Response<Body>> {
        let found = self.find(&exchange.path).await?;
        match found {
            Found::Missing => {}
            Found::Orphan => return Err(status(StatusCode::CONFLICT)),
            _ => return Err(status(StatusCode::METHOD_NOT_ALLOWED)),
        }
        let conditions = self.check_if(&exchange).await?;
        self.check_locks(conditions.as_ref(), &[(&exchange.path, Write::Create)])?;
        #[cfg(feature = "webdav-mkcol")]
        let request = self.extended_mkcol(&exchange.head, exchange.body).await?;
        // RFC 4918 defines no request body for MKCOL (§9.3.1).
        #[cfg(not(feature = "webdav-mkcol"))]
        {
            let body = exchange
                .body
                .collect_limited(0)
                .await
                .map_err(|_| status(StatusCode::UNSUPPORTED_MEDIA_TYPE))?;
            if !body.is_empty() {
                return Err(status(StatusCode::UNSUPPORTED_MEDIA_TYPE));
            }
        }
        tokio::fs::create_dir(exchange.path.file(&self.root))
            .await
            .map_err(io_error)?;
        #[cfg(feature = "webdav-mkcol")]
        if let Some(request) = request {
            return self.set_mkcol_properties(&exchange.path, request).await;
        }
        self.dead().remove_tree(&exchange.path);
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

/// The members of a collection.
pub(super) struct Members {
    pub(super) members: Vec<Member>,
    /// Whether entries the server does not serve were left out.
    pub(super) skipped: bool,
}

/// A member of a collection.
pub(super) struct Member {
    pub(super) name: String,
    pub(super) metadata: Metadata,
}

/// A temporary file, removed when dropped unless taken.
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
fn quota_exceeded() -> Response<Body> {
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
