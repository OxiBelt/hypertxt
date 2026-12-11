//! The methods that read and change files: `GET`, `HEAD`, `PUT`,
//! `DELETE`, `MKCOL`, `COPY` and `MOVE` (RFC 9110 §9.3, RFC 4918 §9).

use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use hypertxt_core::webdav::{
    Depth, MultiStatus, Response as DavResponse, parse_destination, parse_overwrite,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::path::{self, DavPath, TEMPORARY};
use super::{
    CONTENT_RANGE, ETAG_FIELD, Exchange, Found, Inner, LAST_MODIFIED, etag, io_error, status, xml,
};
use crate::{Body, HeaderName, HeaderValue, Method, Response, ResponseHead, StatusCode};

impl Inner {
    /// `GET` and `HEAD`: a file's content, or a collection's member names
    /// as text, one a line.
    pub(super) async fn get(
        &self,
        exchange: Exchange,
        with_body: bool,
    ) -> Result<Response<Body>, Response<Body>> {
        let found = self.find(&exchange.path).await?;
        let (body, length, metadata) = match &found {
            Found::File(metadata) => {
                let body = if with_body {
                    let file = tokio::fs::File::open(exchange.path.file(&self.root))
                        .await
                        .map_err(io_error)?;
                    stream(file).with_length(metadata.len())
                } else {
                    Body::empty()
                };
                (body, metadata.len(), metadata)
            }
            Found::Collection(metadata) => {
                let mut listing = String::new();
                for (name, is_dir) in self.members(&exchange.path).await? {
                    listing.push_str(&name);
                    if is_dir {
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
        let mut response = Response::new(ResponseHead::new(StatusCode::OK), body);
        let headers = response.headers_mut();
        if !with_body {
            headers.insert(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(length));
        }
        if matches!(found, Found::Collection(_)) {
            headers.insert(
                HeaderName::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
        }
        insert_validators(headers, metadata);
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
        self.check_if(&exchange).await?;
        let target = exchange.path.file(&self.root);
        let temporary = temporary_name(&target);
        let written = self.write(&temporary, exchange.body).await;
        let renamed = match written {
            Ok(()) => tokio::fs::rename(&temporary, &target)
                .await
                .map_err(io_error),
            Err(response) => Err(response),
        };
        if let Err(response) = renamed {
            let _ = tokio::fs::remove_file(&temporary).await;
            return Err(response);
        }
        if created {
            // A new resource has no dead properties of an old one.
            self.dead().remove_tree(&exchange.path);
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
        Ok(response)
    }

    async fn write(&self, file: &Path, mut body: Body) -> Result<(), Response<Body>> {
        let mut out = tokio::fs::File::create(file).await.map_err(io_error)?;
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
        self.check_if(&exchange).await?;
        remove(&exchange.path.file(&self.root), &found)
            .await
            .map_err(io_error)?;
        self.dead().remove_tree(&exchange.path);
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
        self.check_if(&exchange).await?;
        // No request body is defined for MKCOL (§9.3.1).
        let body = exchange
            .body
            .collect_limited(0)
            .await
            .map_err(|_| status(StatusCode::UNSUPPORTED_MEDIA_TYPE))?;
        if !body.is_empty() {
            return Err(status(StatusCode::UNSUPPORTED_MEDIA_TYPE));
        }
        tokio::fs::create_dir(exchange.path.file(&self.root))
            .await
            .map_err(io_error)?;
        self.dead().remove_tree(&exchange.path);
        Ok(status(StatusCode::CREATED))
    }

    /// `COPY` and `MOVE` (RFC 4918 §9.8, §9.9).
    pub(super) async fn transfer(
        &self,
        exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        let moving = exchange.method == Method::MOVE;
        let destination = exchange
            .single(HeaderName::DESTINATION)?
            .and_then(|value| parse_destination(value.as_bytes()).ok())
            .ok_or_else(|| status(StatusCode::BAD_REQUEST))?;
        // A resource of another server, or a path this one refuses.
        let to = path::local(&destination, exchange.authority().as_deref())
            .ok_or_else(|| status(StatusCode::BAD_GATEWAY))?;
        let overwrite = match exchange.single(HeaderName::OVERWRITE)? {
            Some(value) => {
                parse_overwrite(value.as_bytes()).map_err(|_| status(StatusCode::BAD_REQUEST))?
            }
            None => true,
        };
        let depth = match exchange.single(HeaderName::DEPTH)? {
            Some(value) => {
                Depth::parse(value.as_bytes()).map_err(|_| status(StatusCode::BAD_REQUEST))?
            }
            None => Depth::Infinity,
        };
        // MOVE takes all members; COPY all or none (§9.8.3, §9.9.2).
        if depth == Depth::One || (moving && depth != Depth::Infinity) {
            return Err(status(StatusCode::BAD_REQUEST));
        }
        let from = exchange.path.clone();
        let source = self.find(&from).await?;
        if !source.exists() {
            return Err(status(StatusCode::NOT_FOUND));
        }
        // Onto itself, or into itself.
        if from.is_root()
            || to.is_root()
            || to.starts_with(&from)
            || (moving && from.starts_with(&to))
        {
            return Err(status(StatusCode::FORBIDDEN));
        }
        let target = self.find(&to).await?;
        let replaced = match target {
            Found::Orphan => return Err(status(StatusCode::CONFLICT)),
            Found::Missing => false,
            _ if !overwrite => return Err(status(StatusCode::PRECONDITION_FAILED)),
            _ => true,
        };
        self.check_if(&exchange).await?;
        let to_file = to.file(&self.root);
        if replaced {
            // The destination is deleted first (§9.8.4, §9.9.3).
            remove(&to_file, &target).await.map_err(io_error)?;
            self.dead().remove_tree(&to);
        }
        let from_file = from.file(&self.root);
        let failures = if moving {
            match tokio::fs::rename(&from_file, &to_file).await {
                Ok(()) => Vec::new(),
                // Another file system: copy, then delete.
                Err(_) => {
                    let failures = self.copy_tree(&from, &to, true).await;
                    if failures.is_empty() {
                        remove(&from_file, &source).await.map_err(io_error)?;
                    }
                    failures
                }
            }
        } else {
            self.copy_tree(&from, &to, depth == Depth::Infinity).await
        };
        {
            let mut dead = self.dead();
            if moving && failures.is_empty() {
                dead.move_tree(&from, &to);
            } else {
                dead.copy_tree(&from, &to, depth == Depth::Infinity);
            }
        }
        if !failures.is_empty() {
            let responses = failures
                .into_iter()
                .map(|(path, code)| DavResponse::status(vec![path.href(false)], code))
                .collect();
            let answer = MultiStatus {
                responses,
                description: None,
            };
            return match answer.to_element() {
                Ok(element) => Ok(xml(StatusCode::MULTI_STATUS, &element)),
                Err(_) => Err(status(StatusCode::INTERNAL_SERVER_ERROR)),
            };
        }
        Ok(status(if replaced {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::CREATED
        }))
    }

    /// Copies `from` to `to`, which does not exist, with the members of
    /// a collection if `deep`. Returns the resources that failed.
    async fn copy_tree(
        &self,
        from: &DavPath,
        to: &DavPath,
        deep: bool,
    ) -> Vec<(DavPath, StatusCode)> {
        let mut failures = Vec::new();
        let mut pending = vec![(from.clone(), to.clone())];
        while let Some((source, target)) = pending.pop() {
            let found = match self.find(&source).await {
                Ok(found) => found,
                Err(response) => {
                    failures.push((target, response.status()));
                    continue;
                }
            };
            let to_file = target.file(&self.root);
            let result = match &found {
                Found::File(_) => tokio::fs::copy(source.file(&self.root), &to_file)
                    .await
                    .map(drop),
                Found::Collection(_) => tokio::fs::create_dir(&to_file).await,
                _ => Err(io::Error::from(io::ErrorKind::NotFound)),
            };
            if let Err(error) = result {
                failures.push((target, io_error(error).status()));
                continue;
            }
            if matches!(found, Found::Collection(_)) && deep {
                match self.members(&source).await {
                    Ok(members) => {
                        for (name, _) in members {
                            pending.push((source.join(&name), target.join(&name)));
                        }
                    }
                    Err(response) => failures.push((target, response.status())),
                }
            }
        }
        failures
    }

    /// The members of the collection `path` that the server serves: names
    /// that are valid and not symbolic links, sorted, with whether each is
    /// a collection.
    pub(super) async fn members(
        &self,
        path: &DavPath,
    ) -> Result<Vec<(String, bool)>, Response<Body>> {
        let mut entries = tokio::fs::read_dir(path.file(&self.root))
            .await
            .map_err(io_error)?;
        let mut members = Vec::new();
        while let Some(entry) = entries.next_entry().await.map_err(io_error)? {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Ok(kind) = entry.file_type().await else {
                continue;
            };
            if !path::is_name(&name) || kind.is_symlink() || name.starts_with(TEMPORARY) {
                continue;
            }
            if kind.is_dir() || kind.is_file() {
                members.push((name, kind.is_dir()));
            }
        }
        members.sort();
        Ok(members)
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
async fn remove(file: &Path, found: &Found) -> io::Result<()> {
    match found {
        Found::Collection(_) => tokio::fs::remove_dir_all(file).await,
        _ => tokio::fs::remove_file(file).await,
    }
}

/// A name for a temporary file next to `target`.
fn temporary_name(target: &Path) -> std::path::PathBuf {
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
fn insert_validators(headers: &mut crate::HeaderMap, metadata: &std::fs::Metadata) {
    headers.insert(ETAG_FIELD, header(etag(metadata)));
    if let Ok(modified) = metadata.modified() {
        headers.insert(LAST_MODIFIED, header(crate::date::imf_fixdate(modified)));
    }
}
