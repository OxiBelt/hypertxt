//! Quotas (RFC 4331): a limit on the total size of the files of the
//! tree, `DAV:quota-used-bytes` and `DAV:quota-available-bytes` on its
//! collections, and 507 (Insufficient Storage) for writes beyond it.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use whitetext_core::webdav::xml::{Element, Name};
use whitetext_core::webdav::{Condition, PropFind};
use whitetext_core::webdav_quota::{
    QUOTA_AVAILABLE_BYTES, QUOTA_NOT_EXCEEDED, QUOTA_USED_BYTES, Quota,
};

use super::live::Live;
use super::path::DavPath;
use super::{Inner, error, status};
use crate::{Body, Response, StatusCode};

/// The most directory entries a walk of the tree reads; a larger tree has
/// no usage the server can report or check against a quota.
pub(super) const MAX_WALK: usize = 1_000_000;

/// Whether `name` is a quota property, which clients cannot change.
pub(super) fn is_quota_property(name: &Name) -> bool {
    *name == QUOTA_USED_BYTES || *name == QUOTA_AVAILABLE_BYTES
}

/// Whether `request` asks for the value of a quota property, by name or
/// by `DAV:include`; `DAV:propname` needs no value.
pub(super) fn asks_usage(request: &PropFind) -> bool {
    match request {
        PropFind::Prop(names) | PropFind::AllProp { include: names } => {
            names.iter().any(is_quota_property)
        }
        PropFind::PropName => false,
    }
}

impl Inner {
    /// The names of the quota properties of a collection: both with a
    /// quota, `DAV:quota-used-bytes` alone without one, since there is no
    /// limit to report (RFC 4331 §2). Files have none.
    pub(super) fn quota_names(&self) -> Vec<Name> {
        let mut names = Vec::new();
        if self.quota.is_some() {
            names.push(QUOTA_AVAILABLE_BYTES);
        }
        names.push(QUOTA_USED_BYTES);
        names
    }

    /// Adds the quota properties of a collection to `live`, which
    /// `DAV:allprop` leaves out: their names for `DAV:propname`, else
    /// their values if the tree's `usage` was counted. Every collection
    /// reports the usage of the whole tree, which counts against the one
    /// quota.
    pub(super) fn quota_properties(&self, usage: Option<u64>, request: &PropFind, live: &mut Live) {
        if matches!(request, PropFind::PropName) {
            live.named
                .extend(self.quota_names().into_iter().map(Element::new));
            return;
        }
        let Some(used) = usage else {
            return;
        };
        let quota = Quota {
            available: self.quota.map(|limit| limit.saturating_sub(used)),
            used,
        };
        if let Some(available) = quota.available_element() {
            live.named.push(available);
        }
        live.named.push(quota.used_element());
    }

    /// The total size of the files of the tree, walked off the runtime's
    /// threads; `None` for a tree of more than [`MAX_WALK`] entries. Unless
    /// `fresh`, a count less than [`USAGE_TTL`] old is used again. Walks
    /// run one at a time, so that clients cannot tie up the blocking
    /// threads with them.
    pub(super) async fn usage(&self, fresh: bool) -> Option<u64> {
        let mut last = self.walks.lock().await;
        let generation = self.writes.load(Ordering::Acquire);
        if !fresh
            && let Some(count) = *last
            && count.generation == generation
            && count.at.elapsed() < USAGE_TTL
        {
            return count.usage;
        }
        let usage = walk(self.root.clone()).await;
        *last = Some(Count {
            at: Instant::now(),
            generation,
            usage,
        });
        usage
    }

    /// Notes that the server changed the tree, so that the next count of
    /// its usage is a new one.
    pub(super) fn changed(&self) {
        self.writes.fetch_add(1, Ordering::AcqRel);
    }

    /// The total size of the files at or below `path`, as [`Inner::usage`]
    /// counts it, always counted anew.
    pub(super) async fn size_of(&self, path: &DavPath) -> Option<u64> {
        let _turn = self.walks.lock().await;
        walk(path.file(&self.root)).await
    }

    /// How many bytes a write may add to the tree when it replaces
    /// `replaced` bytes: `None` without a quota. A tree too large to walk
    /// gets 507 (Insufficient Storage), since the quota cannot be checked.
    pub(super) async fn allowance(&self, replaced: u64) -> Result<Option<u64>, Response<Body>> {
        let Some(limit) = self.quota else {
            return Ok(None);
        };
        let Some(used) = self.usage(true).await else {
            return Err(status(StatusCode::INSUFFICIENT_STORAGE));
        };
        Ok(Some(limit.saturating_sub(used.saturating_sub(replaced))))
    }
}

impl Inner {
    /// Refuses a `COPY` of `from` to `to` that would go beyond the quota:
    /// the copy adds the files of `from` (its members too if `deep`) and
    /// removes those of a `replaced` destination.
    pub(super) async fn check_copy_quota(
        &self,
        from: &DavPath,
        to: &DavPath,
        source: &super::Found,
        replaced: bool,
        deep: bool,
    ) -> Result<(), Response<Body>> {
        if self.quota.is_none() {
            return Ok(());
        }
        let too_large = || status(StatusCode::INSUFFICIENT_STORAGE);
        let added = match source {
            super::Found::File(metadata) => metadata.len(),
            _ if deep => self.size_of(from).await.ok_or_else(too_large)?,
            _ => 0,
        };
        let removed = if replaced {
            self.size_of(to).await.ok_or_else(too_large)?
        } else {
            0
        };
        match self.allowance(removed).await? {
            Some(allowance) if added > allowance => Err(exceeded()),
            _ => Ok(()),
        }
    }
}

/// How long a count of the tree's usage serves the quota properties,
/// unless the server changed the tree since. Writes count it anew.
pub(super) const USAGE_TTL: Duration = Duration::from_secs(1);

/// The last count of the tree's usage, behind a lock that walks of the
/// tree take in turn.
pub(super) type Walks = tokio::sync::Mutex<Option<Count>>;

/// A count of the tree's usage.
#[derive(Clone, Copy, Debug)]
pub(super) struct Count {
    /// When it was made.
    at: Instant,
    /// The number of writes of the server before it.
    generation: u64,
    /// The usage; `None` for a tree too large to count.
    usage: Option<u64>,
}

/// [`tree_size`] of `file` on a blocking thread.
async fn walk(file: PathBuf) -> Option<u64> {
    tokio::task::spawn_blocking(move || tree_size(file, MAX_WALK))
        .await
        .ok()
        .flatten()
}

/// The refusal of a write beyond the quota (RFC 4331 §6).
pub(super) fn exceeded() -> Response<Body> {
    error(
        StatusCode::INSUFFICIENT_STORAGE,
        &[Condition::new(QUOTA_NOT_EXCEEDED)],
    )
}

/// The total length of the regular files at or below `file`, without
/// following symbolic links, reading at most `max` directory entries;
/// `None` beyond them or when the tree cannot be read. The server's
/// temporary files and files it does not serve count too: they take up
/// the space.
fn tree_size(file: PathBuf, max: usize) -> Option<u64> {
    let metadata = std::fs::symlink_metadata(&file).ok()?;
    if metadata.is_file() {
        return Some(metadata.len());
    }
    if !metadata.is_dir() {
        return Some(0);
    }
    let mut total: u64 = 0;
    let mut entries = 0usize;
    let mut pending = vec![file];
    while let Some(dir) = pending.pop() {
        let Ok(listing) = std::fs::read_dir(&dir) else {
            // Removed meanwhile, or unreadable: it holds nothing served.
            continue;
        };
        for entry in listing {
            entries += 1;
            if entries > max {
                return None;
            }
            let Ok(entry) = entry else { continue };
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.is_dir() {
                pending.push(entry.path());
            } else if metadata.is_file() {
                total = total.saturating_add(metadata.len());
            }
        }
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::tree_size;

    #[test]
    fn sizes_trees_within_the_walk_limit() {
        let dir = std::env::temp_dir().join(format!("whitetext-quota-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        std::fs::write(dir.join("x"), b"12345").unwrap();
        std::fs::write(dir.join("a/b/y"), b"123").unwrap();
        assert_eq!(tree_size(dir.clone(), 10), Some(8));
        assert_eq!(tree_size(dir.join("x"), 10), Some(5));
        assert_eq!(tree_size(dir.clone(), 2), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
