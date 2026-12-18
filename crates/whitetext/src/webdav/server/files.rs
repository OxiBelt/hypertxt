//! The methods that read and change files: `GET`, `HEAD`, `PUT`,
//! `DELETE` and `MKCOL` (RFC 9110 §9.3, RFC 4918 §9).

use std::fs::Metadata;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use whitetext_core::webdav::{IfHeader, Write};

use super::path::{self, DavPath, TEMPORARY};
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
        if exchange.path.is_root() {
            return Err(status(StatusCode::METHOD_NOT_ALLOWED));
        }
        let conditions = self.check_if(&exchange).await?;
        let write = if created {
            Write::Create
        } else {
            Write::Content
        };
        self.check_locks(conditions.as_ref(), &[(&exchange.path, write)])?;
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if let Some(collection) = self.parent_collection(&exchange.path).await? {
            return self.put_object(exchange, collection, conditions).await;
        }
        self.replace_file(
            &exchange.path,
            exchange.body,
            conditions.as_ref(),
            write,
            Place::Plain,
        )
        .await?;
        if created {
            // A new resource has no dead properties of an old one.
            self.dead().remove_tree(&exchange.path);
        }
        self.record_changed(&exchange.path);
        let code = if created {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        };
        let mut response = status(code);
        if let Ok(metadata) = tokio::fs::metadata(exchange.path.file(&self.root)).await {
            response
                .headers_mut()
                .insert(ETAG_FIELD, header(etag(&metadata)));
        }
        Ok(response)
    }

    /// Writes `body` to a temporary file next to `path` and renames it
    /// over `path` if the locks still let the request make the `write`
    /// and, for a file going into a plain collection, if it is still plain.
    pub(super) async fn replace_file(
        &self,
        path: &DavPath,
        body: Body,
        conditions: Option<&IfHeader>,
        write: Write,
        place: Place,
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
        let written = match self.write(out, body).await {
            // Checked again, since a lock may have come while the body
            // arrived.
            Ok(()) => self.commit(&file, path, conditions, write, place).await,
            Err(response) => Err(response),
        };
        temporary.0 = None;
        if let Err(response) = written {
            let _ = tokio::fs::remove_file(&file).await;
            return Err(response);
        }
        Ok(())
    }

    /// Renames the temporary `file` over `path` once the checks of
    /// [`replace_file`](Self::replace_file) hold.
    async fn commit(
        &self,
        file: &Path,
        path: &DavPath,
        conditions: Option<&IfHeader>,
        write: Write,
        place: Place,
    ) -> Result<(), Response<Body>> {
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
        tokio::fs::rename(file, path.file(&self.root))
            .await
            .map_err(io_error)
    }

    async fn write(&self, mut out: tokio::fs::File, mut body: Body) -> Result<(), Response<Body>> {
        let mut written: u64 = 0;
        while let Some(data) = body.data().await {
            let data = data.map_err(|_| status(StatusCode::BAD_REQUEST))?;
            written = written.saturating_add(data.len() as u64);
            if written > self.max_put {
                return Err(status(StatusCode::CONTENT_TOO_LARGE));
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
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        self.check_object_match(&exchange, &found).await?;
        let collection = matches!(found, Found::Collection(_));
        // A collection goes with the typed collections below it, which no
        // other write may change or take as the place of an object
        // meanwhile.
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        let _writing = match collection {
            true => self.hold_writes().await,
            false => None,
        };
        let removed = remove(&exchange.path.file(&self.root), &found).await;
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if collection {
            self.uids().forget_tree(&exchange.path);
        }
        if removed.is_ok() || collection {
            self.record_removed(&exchange.path, collection);
        }
        if removed.is_err()
            && collection
            && self.find(&exchange.path).await.is_ok_and(|f| f.exists())
        {
            // Some members may have gone: the collection that stays is
            // another one for synchronization, which starts over.
            self.record_changed(&exchange.path);
        }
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
        // An extended MKCOL (RFC 5689) has a body; plain WebDAV defines
        // none (§9.3.1).
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if self.typed_collections() {
            let body = self.xml_body(exchange.body).await?;
            if !super::create::is_blank(&body) {
                return self.extended_mkcol(&exchange.path, &body).await;
            }
            return self.make_collection(&exchange.path).await;
        }
        let body = exchange
            .body
            .collect_limited(0)
            .await
            .map_err(|_| status(StatusCode::UNSUPPORTED_MEDIA_TYPE))?;
        if !body.is_empty() {
            return Err(status(StatusCode::UNSUPPORTED_MEDIA_TYPE));
        }
        self.make_collection(&exchange.path).await
    }

    /// Creates the collection `path`, without properties.
    pub(super) async fn make_collection(
        &self,
        path: &DavPath,
    ) -> Result<Response<Body>, Response<Body>> {
        // Held so that a typed collection made under a temporary name
        // and renamed here finds the name free.
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        let _writing = self.hold_writes().await;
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

/// A temporary file, removed when dropped unless taken.
struct Temporary(Option<PathBuf>);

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
