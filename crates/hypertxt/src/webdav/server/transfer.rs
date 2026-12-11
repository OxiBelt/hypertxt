//! `COPY` and `MOVE` (RFC 4918 §9.8, §9.9).

use std::io;

use hypertxt_core::webdav::{
    Depth, MultiStatus, Response as DavResponse, parse_destination, parse_overwrite,
};

use super::files::{remove, temporary_name};
use super::path::{self, DavPath};
use super::{Exchange, Found, Inner, io_error, status, xml};
use crate::{Body, HeaderName, Method, Response, StatusCode};

/// The resources that failed, with their status codes.
type Failures = Vec<(DavPath, StatusCode)>;

/// What [`Inner::copy_tree`] did.
struct Copied {
    failures: Failures,
    /// Whether members the server does not serve were left out.
    skipped: bool,
}

impl Inner {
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
        // Onto itself, into itself or onto one of its collections: the
        // destination would be deleted with the source in it.
        if from.is_root() || to.is_root() || from.starts_with(&to) || to.starts_with(&from) {
            return Err(status(StatusCode::FORBIDDEN));
        }
        let target = self.find(&to).await?;
        let replaced = match &target {
            Found::Orphan => return Err(status(StatusCode::CONFLICT)),
            Found::Missing => false,
            _ if !overwrite => return Err(status(StatusCode::PRECONDITION_FAILED)),
            _ => true,
        };
        if self.aliases(&from, &to, &source, &target).await? {
            return Err(status(StatusCode::FORBIDDEN));
        }
        self.check_if(&exchange).await?;
        let failures = if moving {
            self.relocate(&from, &to, &source, &target).await?
        } else {
            let deep = depth == Depth::Infinity;
            if !self.dead().copy_fits(&from, &to, deep) {
                return Err(status(StatusCode::INSUFFICIENT_STORAGE));
            }
            if replaced {
                // The destination is deleted first (§9.8.4).
                remove(&to.file(&self.root), &target)
                    .await
                    .map_err(io_error)?;
                self.dead().remove_tree(&to);
            }
            let copied = self.copy_tree(&from, &to, deep).await;
            failed_root(&copied.failures, &to)?;
            self.copy_properties(&from, &to, deep, copied.failures)
        };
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

    /// `MOVE` once checked. The destination, which is deleted first
    /// (§9.9.3), is set aside under a temporary name and put back if
    /// nothing took its place.
    async fn relocate(
        &self,
        from: &DavPath,
        to: &DavPath,
        source: &Found,
        target: &Found,
    ) -> Result<Failures, Response<Body>> {
        let to_file = to.file(&self.root);
        let aside = if target.exists() {
            let aside = temporary_name(&to_file);
            tokio::fs::rename(&to_file, &aside)
                .await
                .map_err(io_error)?;
            Some(aside)
        } else {
            None
        };
        let moved = match tokio::fs::rename(from.file(&self.root), &to_file).await {
            Ok(()) => {
                self.dead().move_tree(from, to);
                Ok(Vec::new())
            }
            Err(error) if error.kind() == io::ErrorKind::CrossesDevices => {
                self.move_across(from, to, source).await
            }
            Err(error) => Err(io_error(error)),
        };
        if let Some(aside) = aside {
            if tokio::fs::symlink_metadata(&to_file).await.is_ok() {
                let _ = remove(&aside, target).await;
            } else {
                let _ = tokio::fs::rename(&aside, &to_file).await;
            }
        }
        moved
    }

    /// `MOVE` to another file system: copies, then deletes the source if
    /// every member was copied. A source with members the server does not
    /// serve, which a copy would leave out, is refused with 403
    /// (Forbidden) and the partial copy deleted.
    async fn move_across(
        &self,
        from: &DavPath,
        to: &DavPath,
        source: &Found,
    ) -> Result<Failures, Response<Body>> {
        let copied = self.copy_tree(from, to, true).await;
        failed_root(&copied.failures, to)?;
        if !copied.failures.is_empty() {
            // The source stays.
            return Ok(self.copy_properties(from, to, true, copied.failures));
        }
        if copied.skipped {
            if let Ok(found) = self.find(to).await {
                let _ = remove(&to.file(&self.root), &found).await;
            }
            return Err(status(StatusCode::FORBIDDEN));
        }
        if let Err(error) = remove(&from.file(&self.root), source).await {
            // Both stay, each with the properties if they fit.
            self.copy_properties(from, to, true, Vec::new());
            return Err(io_error(error));
        }
        self.dead().move_tree(from, to);
        Ok(Vec::new())
    }

    /// Copies the dead properties of `from` to `to` (all or none, so a
    /// failure is reported for `to`), except for the resources in
    /// `failures`, which were not copied.
    fn copy_properties(
        &self,
        from: &DavPath,
        to: &DavPath,
        deep: bool,
        mut failures: Failures,
    ) -> Failures {
        let mut dead = self.dead();
        if dead.copy_tree(from, to, deep) {
            for (path, _) in &failures {
                dead.remove_tree(path);
            }
        } else {
            failures.push((to.clone(), StatusCode::INSUFFICIENT_STORAGE));
        }
        failures
    }

    /// Copies `from` to `to`, which does not exist, with the members of
    /// a collection if `deep`.
    async fn copy_tree(&self, from: &DavPath, to: &DavPath, deep: bool) -> Copied {
        let mut copied = Copied {
            failures: Vec::new(),
            skipped: false,
        };
        let mut pending = vec![(from.clone(), to.clone())];
        while let Some((source, target)) = pending.pop() {
            let found = match self.find(&source).await {
                Ok(found) => found,
                Err(response) => {
                    copied.failures.push((target, response.status()));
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
                copied.failures.push((target, io_error(error).status()));
                continue;
            }
            if matches!(found, Found::Collection(_)) && deep {
                match self.members(&source, false).await {
                    Ok(members) => {
                        copied.skipped |= members.skipped;
                        for member in members.members {
                            let name = &member.name;
                            pending.push((source.join(name), target.join(name)));
                        }
                    }
                    Err(response) => copied.failures.push((target, response.status())),
                }
            }
        }
        copied
    }

    /// Whether `to` names `from`, one of its collections or a resource
    /// below it under another name, so that deleting the destination
    /// would delete the source: a name that differs in case or Unicode
    /// normalization where the file system ignores them, a short name on
    /// Windows, or another mount of the same directory. Hard links to a
    /// file are separate names and allowed.
    #[cfg(unix)]
    async fn aliases(
        &self,
        from: &DavPath,
        to: &DavPath,
        source: &Found,
        target: &Found,
    ) -> Result<bool, Response<Body>> {
        use std::os::unix::fs::MetadataExt;
        let same =
            |a: &std::fs::Metadata, b: &std::fs::Metadata| a.dev() == b.dev() && a.ino() == b.ino();
        let Some(source) = source.metadata() else {
            return Ok(false);
        };
        // The destination at or below the source.
        let chain = self.chain(to).await?;
        for (i, metadata) in chain.iter().enumerate() {
            if same(source, metadata)
                && (source.is_dir() || i + 1 < to.segments().len() || !self.listed(to).await?)
            {
                return Ok(true);
            }
        }
        // The source below the destination.
        if let Some(target) = target.metadata() {
            for metadata in self.chain(from).await? {
                if same(target, &metadata) && (target.is_dir() || !self.listed(to).await?) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// See the Unix version: Windows resolves case and short names into
    /// the final path of a file.
    #[cfg(windows)]
    async fn aliases(
        &self,
        from: &DavPath,
        to: &DavPath,
        _source: &Found,
        target: &Found,
    ) -> Result<bool, Response<Body>> {
        let from = tokio::fs::canonicalize(from.file(&self.root))
            .await
            .map_err(io_error)?;
        let to = if target.exists() {
            tokio::fs::canonicalize(to.file(&self.root)).await
        } else {
            let (Some(parent), Some(name)) = (to.parent(), to.segments().last()) else {
                return Err(status(StatusCode::FORBIDDEN));
            };
            tokio::fs::canonicalize(parent.file(&self.root))
                .await
                .map(|parent| parent.join(name))
        }
        .map_err(io_error)?;
        Ok(from.starts_with(&to) || to.starts_with(&from))
    }

    /// Not known on other platforms.
    #[cfg(not(any(unix, windows)))]
    async fn aliases(
        &self,
        _from: &DavPath,
        _to: &DavPath,
        _source: &Found,
        _target: &Found,
    ) -> Result<bool, Response<Body>> {
        Ok(false)
    }

    /// The metadata of each resource from the root's first member to
    /// `path` that exists, without following links.
    #[cfg(unix)]
    async fn chain(&self, path: &DavPath) -> Result<Vec<std::fs::Metadata>, Response<Body>> {
        let mut file = self.root.clone();
        let mut chain = Vec::new();
        for segment in path.segments() {
            file.push(segment);
            match tokio::fs::symlink_metadata(&file).await {
                Ok(metadata) => chain.push(metadata),
                Err(error) if error.kind() == io::ErrorKind::NotFound => break,
                Err(error) => return Err(io_error(error)),
            }
        }
        Ok(chain)
    }

    /// Whether the parent collection of `path` lists its name as it is,
    /// rather than a name the file system takes for the same.
    #[cfg(unix)]
    async fn listed(&self, path: &DavPath) -> Result<bool, Response<Body>> {
        let (Some(parent), Some(name)) = (path.parent(), path.segments().last()) else {
            return Ok(true);
        };
        let members = self.members(&parent, false).await?;
        Ok(members.members.iter().any(|member| member.name == *name))
    }
}

/// `Err` with the status of the destination itself if it failed: then
/// nothing was copied, and the answer is that status (§9.8.5).
fn failed_root(failures: &Failures, to: &DavPath) -> Result<(), Response<Body>> {
    match failures.iter().find(|(path, _)| path == to) {
        Some((_, code)) => Err(status(*code)),
        None => Ok(()),
    }
}
