//! The sync log of the server and an index of the current token of each
//! collection, so that a `DAV:sync-token` costs time in the depth of the
//! collection rather than in the changes the log keeps.
//!
//! `SyncLog::token` finds the latest change below a collection by
//! walking the log back from its newest change, which for a listing of
//! many collections that changed long ago is a walk of the whole log for
//! each. The index follows every change the server records, as the log
//! does, and answers the same tokens: for each collection, the revision
//! of the latest change strictly below it, which the log reports unless
//! it forgot that change (then the log's oldest kept state, its floor);
//! and, as the log keeps them, the revisions at which paths were removed
//! as collections. A test checks that both answer the same tokens.

use std::collections::{BTreeMap, HashMap};

use whitetext_core::webdav_sync::SyncLog;

/// The sync log and the index of its tokens.
#[derive(Debug)]
pub(super) struct SyncState {
    pub(super) log: SyncLog,
    index: TokenIndex,
    base: String,
}

impl SyncState {
    /// A log whose tokens start with `base`, of at most `max_changes`
    /// paths.
    pub(super) fn new(base: String, max_changes: usize) -> Self {
        Self {
            log: SyncLog::new(base.clone(), max_changes),
            index: TokenIndex::new(max_changes),
            base,
        }
    }

    /// The current token of `collection`, as `SyncLog::token` has it.
    pub(super) fn token(&self, collection: &str) -> String {
        format!("{}{}", self.base, self.index.last_revision(collection))
    }

    /// Records that `path` was mapped or changed.
    pub(super) fn changed(&mut self, path: &str) {
        self.log.changed(path);
        self.index.record(path, false);
    }

    /// Records that `path`, not a collection, was unmapped.
    pub(super) fn removed(&mut self, path: &str) {
        self.log.removed(path);
        self.index.record(path, false);
    }

    /// Records that the collection `path` was unmapped.
    pub(super) fn collection_removed(&mut self, path: &str) {
        self.log.collection_removed(path);
        self.index.record(path, true);
    }
}

/// What the index knows of a path the log keeps.
#[derive(Clone, Copy, Debug)]
struct Kept {
    revision: u64,
    /// The revision of its latest removal as a collection, kept while
    /// the log keeps the path.
    collection_removed: Option<u64>,
}

/// The revisions behind the tokens of a [`SyncLog`], mirrored.
#[derive(Debug)]
struct TokenIndex {
    revision: u64,
    floor: u64,
    max_changes: usize,
    /// The latest change of each path the log keeps.
    latest: HashMap<String, Kept>,
    /// The path of each entry of `latest`, by its revision.
    order: BTreeMap<u64, String>,
    /// For each collection, the revision of the latest change strictly
    /// below it; entries at or under the floor are dropped, since the
    /// floor stands in for them.
    below: HashMap<String, u64>,
}

impl TokenIndex {
    fn new(max_changes: usize) -> Self {
        Self {
            revision: 0,
            floor: 0,
            max_changes: max_changes.max(1),
            latest: HashMap::new(),
            order: BTreeMap::new(),
            below: HashMap::new(),
        }
    }

    fn record(&mut self, path: &str, collection: bool) {
        let path = normalize(path);
        self.revision = self.revision.saturating_add(1);
        let revision = self.revision;
        let mut kept = Kept {
            revision,
            collection_removed: collection.then_some(revision),
        };
        if let Some(old) = self.latest.get(path) {
            self.order.remove(&old.revision);
            if !collection {
                kept.collection_removed = old.collection_removed;
            }
        }
        self.latest.insert(path.to_owned(), kept);
        self.order.insert(revision, path.to_owned());
        for ancestor in ancestors(path) {
            self.below.insert(ancestor.to_owned(), revision);
        }
        while self.latest.len() > self.max_changes {
            let Some((revision, path)) = self.order.pop_first() else {
                break;
            };
            self.latest.remove(&path);
            self.floor = revision;
            for ancestor in ancestors(&path) {
                if self.below.get(ancestor).is_some_and(|r| *r <= revision) {
                    self.below.remove(ancestor);
                }
            }
        }
    }

    /// `SyncLog`'s revision for the token of `collection`.
    fn last_revision(&self, collection: &str) -> u64 {
        let collection = normalize(collection);
        let mut latest = self
            .below
            .get(collection)
            .copied()
            .unwrap_or(0)
            .max(self.floor);
        let mut current = collection;
        loop {
            if let Some(at) = self.latest.get(current).and_then(|k| k.collection_removed) {
                latest = latest.max(at);
            }
            if current == "/" {
                return latest;
            }
            current = parent(current);
        }
    }
}

/// `path` without a trailing `/`, the root being `/`.
fn normalize(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

/// The parent collection of `path`; the root is its own parent.
fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(at) => &path[..at],
    }
}

/// The collections strictly above `path`, the root last; none for the
/// root itself or a path that does not start with `/`.
fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    let mut current = (path != "/" && path.starts_with('/')).then_some(path);
    core::iter::from_fn(move || {
        let path = current?;
        let up = parent(path);
        current = (up != "/").then_some(up);
        Some(up)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_match_the_log() {
        let paths = [
            "/", "/a", "/a/", "/a/b", "/a/b/c", "/a/d", "/e", "/e/f", "/e/f/g",
        ];
        for max in [1, 2, 3, 5, 100] {
            let mut state = SyncState::new("t:".to_owned(), max);
            // A fixed pseudo-random walk over the operations.
            let mut seed = 0x2545_f491_4f6c_dd1du64;
            for _ in 0..2000 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let path = paths[(seed % paths.len() as u64) as usize];
                match (seed >> 8) % 3 {
                    0 => state.changed(path),
                    1 => state.removed(path),
                    _ => state.collection_removed(path),
                }
                for collection in paths {
                    assert_eq!(
                        state.token(collection),
                        state.log.token(collection),
                        "{collection} with {max}"
                    );
                }
            }
            assert!(state.index.below.len() <= max * 3 + 1);
        }
        assert_eq!(ancestors("/a/b/c").collect::<Vec<_>>(), ["/a/b", "/a", "/"]);
        assert_eq!(ancestors("/").count(), 0);
    }
}
