//! `COPY` and `MOVE` (RFC 4918 §9.8, §9.9).

use std::io;
use std::sync::Arc;

use whitetext_core::webdav::{
    Depth, MultiStatus, Response as DavResponse, Write, parse_destination, parse_overwrite,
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
        self: &Arc<Self>,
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
        // An Inbox or Outbox holds only what the server delivers.
        #[cfg(feature = "caldav-scheduling")]
        self.check_mailbox_write(&to, false)?;
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        let prepared = self.prepare_transfer(&from, &to).await;
        // Objects of calendars and address books are checked before they
        // move in, and collections kept out of typed ones, holding the
        // writes for the whole transfer, from before the checks of the
        // tree and of the locks.
        let writing = self.hold_writes().await;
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
        // With scheduling, a collection that goes into, out of or over a
        // calendar home, or a resource that replaces a collection there,
        // would bring or take objects that no one schedules, or whose
        // `UID`s repeat in a user's calendars.
        let collections = [&source, &target]
            .iter()
            .any(|found| matches!(found, Found::Collection(_)));
        let leaving = moving && matches!(source, Found::Collection(_)) && self.near_home(&from);
        if (collections && self.near_home(&to)) || leaving {
            return Err(status(StatusCode::FORBIDDEN));
        }
        let replaced = match &target {
            Found::Orphan => return Err(status(StatusCode::CONFLICT)),
            Found::Missing => false,
            _ if !overwrite => return Err(status(StatusCode::PRECONDITION_FAILED)),
            _ => true,
        };
        if self.aliases(&from, &to, &source, &target).await? {
            return Err(status(StatusCode::FORBIDDEN));
        }
        let conditions = self.check_if(&exchange).await?;
        let at_destination = if replaced {
            Write::Remove
        } else {
            Write::Create
        };
        let mut writes = vec![(&to, at_destination)];
        if moving {
            writes.push((&from, Write::Remove));
        }
        self.check_locks(conditions.as_ref(), &writes)?;
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        self.check_transfer(&from, &to, &source, moving, prepared)
            .await?;
        #[cfg(feature = "caldav-scheduling")]
        if let Some(scheduled) = self
            .schedule_transfer(&exchange, (&from, &to), &source, &target, moving)
            .await?
        {
            // Transferred and delivered to the end, even if the request
            // goes.
            let inner = Arc::clone(self);
            return super::implicit::detached(async move {
                let _writing = writing;
                let result = inner
                    .transfer_checked(&from, &to, &source, &target, moving, depth, replaced)
                    .await;
                let result = inner.finish_transfer(result, scheduled).await;
                inner
                    .after_transfer(&from, &to, &source, &target, moving)
                    .await;
                result
            })
            .await;
        }
        let result = self
            .transfer_checked(&from, &to, &source, &target, moving, depth, replaced)
            .await;
        self.after_transfer(&from, &to, &source, &target, moving)
            .await;
        drop(writing);
        result
    }

    /// What follows a `COPY` or `MOVE`, whether it succeeded or not: the
    /// `UID` indexes of the collections it changed are dropped, and the
    /// changes recorded.
    async fn after_transfer(
        &self,
        from: &DavPath,
        to: &DavPath,
        source: &Found,
        target: &Found,
        moving: bool,
    ) {
        #[cfg(any(feature = "caldav", feature = "carddav"))]
        if self.typed_collections() && matches!(source, Found::Collection(_)) {
            let mut uids = self.uids();
            uids.forget_tree(to);
            uids.forget_tree(from);
        }
        self.record_transfer(from, to, source, target, moving).await;
    }

    /// `COPY` or `MOVE` once checked.
    #[allow(clippy::too_many_arguments)]
    async fn transfer_checked(
        &self,
        from: &DavPath,
        to: &DavPath,
        source: &Found,
        target: &Found,
        moving: bool,
        depth: Depth,
        replaced: bool,
    ) -> Result<Response<Body>, Response<Body>> {
        let (from, to) = (from.clone(), to.clone());
        let failures = if moving {
            self.relocate(&from, &to, source, target).await?
        } else {
            let deep = depth == Depth::Infinity;
            if !self.dead().copy_fits(&from, &to, deep) {
                return Err(status(StatusCode::INSUFFICIENT_STORAGE));
            }
            #[cfg(feature = "webdav-quota")]
            self.check_copy_quota(&from, &to, source, replaced, deep)
                .await?;
            if replaced {
                // The destination is deleted first (§9.8.4).
                let removed = remove(&to.file(&self.root), target).await;
                // Locks go with the path they were on (§6, rule 8),
                // also when the removal stopped partway.
                self.drop_locks(&to);
                removed.map_err(io_error)?;
                self.dead().remove_tree(&to);
            }
            let copied = self.copy_tree(&from, &to, deep).await;
            failed_root(&copied.failures, &to)?;
            self.copy_properties(&from, &to, deep, copied.failures)
        };
        // Locks stay with paths: those of a moved source go (§9.9); a
        // moved resource is covered by the depth infinity locks above
        // its new path.
        if moving && failures.is_empty() {
            self.drop_locks(&from);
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

    /// Records a `COPY` or `MOVE` for synchronization, whether it
    /// succeeded or not: the source if it went, the destination it
    /// replaced, and what is at the destination now.
    async fn record_transfer(
        &self,
        from: &DavPath,
        to: &DavPath,
        source: &Found,
        target: &Found,
        moving: bool,
    ) {
        if !self.synchronizes() {
            return;
        }
        if moving && matches!(self.find(from).await, Ok(Found::Missing)) {
            self.record_removed(from, matches!(source, Found::Collection(_)));
        }
        let now = self.find(to).await.ok();
        let unchanged = match (now.as_ref().and_then(Found::metadata), target.metadata()) {
            (Some(after), Some(before)) => same(after, before),
            (None, None) => true,
            _ => false,
        };
        if unchanged {
            return;
        }
        if target.exists() {
            self.record_removed(to, matches!(target, Found::Collection(_)));
        }
        if now.is_some_and(|now| now.exists()) {
            self.record_tree(to).await;
        }
    }

    /// Records `path` and every member below it as changed, as for a
    /// new collection. The walk stops after more paths than the sync log
    /// keeps: they push every older change out of it, so the tokens that
    /// could miss the rest are refused anyway.
    async fn record_tree(&self, path: &DavPath) {
        #[cfg(feature = "webdav-sync")]
        let most = self.ext.max_sync_changes.saturating_add(1);
        #[cfg(not(feature = "webdav-sync"))]
        let most = 0;
        let mut recorded = 0usize;
        let mut pending = vec![path.clone()];
        while let Some(path) = pending.pop() {
            if recorded >= most {
                return;
            }
            self.record_changed(&path);
            recorded += 1;
            if let Ok(members) = self.members(&path, false).await {
                for member in members.members {
                    let member_path = path.join(&member.name);
                    if member.metadata.is_dir() {
                        pending.push(member_path);
                    } else if recorded < most {
                        self.record_changed(&member_path);
                        recorded += 1;
                    }
                }
            }
        }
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
                // The destination was replaced, and its locks go with it
                // (§9.9.3). The old one has a hidden name nothing can
                // reach; a failure to remove it only costs space.
                self.drop_locks(to);
                let _ = remove(&aside, target).await;
            } else if tokio::fs::rename(&aside, &to_file).await.is_err() {
                // The destination is gone from its name, which the
                // answer must not hide.
                self.drop_locks(to);
                return Err(status(StatusCode::INTERNAL_SERVER_ERROR));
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
        // The collections created, so that one reached again through a
        // mount of the source below the destination is not copied into
        // itself without end.
        #[cfg(unix)]
        let mut created = std::collections::HashSet::new();
        let mut pending = vec![(from.clone(), to.clone())];
        while let Some((source, target)) = pending.pop() {
            let found = match self.find(&source).await {
                Ok(found) => found,
                Err(response) => {
                    copied.failures.push((target, response.status()));
                    continue;
                }
            };
            #[cfg(unix)]
            if let Found::Collection(metadata) = &found {
                use std::os::unix::fs::MetadataExt;
                if created.contains(&(metadata.dev(), metadata.ino())) {
                    copied.failures.push((target, StatusCode::LOOP_DETECTED));
                    continue;
                }
            }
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
            #[cfg(any(feature = "caldav", feature = "carddav"))]
            if matches!(found, Found::Collection(_))
                && let Err(response) = self.copy_collection_type(&source, &target).await
            {
                copied.failures.push((target, response.status()));
                continue;
            }
            #[cfg(unix)]
            if matches!(found, Found::Collection(_)) {
                use std::os::unix::fs::MetadataExt;
                if let Ok(new) = tokio::fs::symlink_metadata(&to_file).await {
                    created.insert((new.dev(), new.ino()));
                }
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
    /// Windows, or another mount of the same directory on the request's
    /// paths. Hard links to a file are separate names and allowed.
    #[cfg(unix)]
    async fn aliases(
        &self,
        from: &DavPath,
        to: &DavPath,
        source: &Found,
        target: &Found,
    ) -> Result<bool, Response<Body>> {
        let Some(source) = source.metadata() else {
            return Ok(false);
        };
        let from_chain = self.chain(from).await?;
        let to_chain = self.chain(to).await?;
        // The destination at or below the source; the chain starts with
        // the root, so `to` itself is at the index of its length.
        for (i, metadata) in to_chain.iter().enumerate() {
            if same_file(source, metadata)
                && (source.is_dir()
                    || i < to.segments().len()
                    || self.same_entry(from, to, &from_chain, &to_chain).await?)
            {
                return Ok(true);
            }
        }
        // The source at or below the destination.
        if let Some(target) = target.metadata() {
            for (i, metadata) in from_chain.iter().enumerate() {
                if same_file(target, metadata)
                    && (target.is_dir()
                        || i < from.segments().len()
                        || self.same_entry(from, to, &from_chain, &to_chain).await?)
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Whether the files `from` and `to`, known to be the same file, are
    /// one directory entry rather than hard links: the same parent
    /// directory with the same name, or a name the parent of `to` does not
    /// list as it is.
    #[cfg(unix)]
    async fn same_entry(
        &self,
        from: &DavPath,
        to: &DavPath,
        from_chain: &[std::fs::Metadata],
        to_chain: &[std::fs::Metadata],
    ) -> Result<bool, Response<Body>> {
        let (Some(to_parent), Some(name)) = (to.parent(), to.segments().last()) else {
            return Ok(true);
        };
        // Neither is the root; each chain starts with it.
        let parents = (
            from_chain.get(from.segments().len() - 1),
            to_chain.get(to.segments().len() - 1),
        );
        let same_parent = match parents {
            (Some(a), Some(b)) => same_file(a, b),
            _ => true,
        };
        if same_parent && from.segments().last() == Some(name) {
            return Ok(true);
        }
        let mut entries = tokio::fs::read_dir(to_parent.file(&self.root))
            .await
            .map_err(io_error)?;
        while let Some(entry) = entries.next_entry().await.map_err(io_error)? {
            if entry.file_name().to_str() == Some(name.as_str()) {
                return Ok(false);
            }
        }
        Ok(true)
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

    /// The metadata of the root and of each resource on the way to
    /// `path` that exists, without following links below the root.
    #[cfg(unix)]
    async fn chain(&self, path: &DavPath) -> Result<Vec<std::fs::Metadata>, Response<Body>> {
        let mut file = self.root.clone();
        let mut chain = vec![tokio::fs::metadata(&file).await.map_err(io_error)?];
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
}

/// Whether `a` and `b` are the same file, unchanged: the record of a
/// transfer compares the destination before and after. Without file
/// identities (other than Unix), a copy keeps the source's length and
/// modification time (Windows `CopyFile`), so a file replaced by an
/// equal one would look unchanged: there the destination counts as
/// changed, and a transfer that failed may record a change it did not
/// make, which only makes clients read the resource again.
fn same(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    return a.len() == b.len()
        && a.modified().ok() == b.modified().ok()
        && a.is_dir() == b.is_dir()
        && same_file(a, b);
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

/// Whether `a` and `b` are the same file.
#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// `Err` with the status of the destination itself if it failed: then
/// nothing was copied, and the answer is that status (§9.8.5).
fn failed_root(failures: &Failures, to: &DavPath) -> Result<(), Response<Body>> {
    match failures.iter().find(|(path, _)| path == to) {
        Some((_, code)) => Err(status(*code)),
        None => Ok(()),
    }
}
