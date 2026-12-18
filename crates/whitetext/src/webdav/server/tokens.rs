//! The sync log of the server and an index of the current token of each
//! collection, so that a `DAV:sync-token` costs time in the length of
//! the collection's path rather than in the changes the log keeps.
//!
//! `SyncLog::token` finds the latest change below a collection by
//! walking the log back from its newest change, which for a listing of
//! many collections that changed long ago is a walk of the whole log for
//! each. The index follows every change the server records, as the log
//! does, and answers the same tokens: for each collection, the revision
//! of the latest change strictly below it, which the log reports unless
//! it forgot that change (then the log's oldest kept state, its floor);
//! and, as the log keeps them, the revisions at which paths were removed
//! as collections. It is a tree of path segments, the paths the log keeps
//! and the collections above them, so that a change or a token costs one
//! step a segment. A test checks that both answer the same tokens.

use std::collections::BTreeMap;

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

    /// The revision a token of this log names, without checking that
    /// the log still accepts it.
    pub(super) fn revision(&self, token: &str) -> Option<u64> {
        token.strip_prefix(self.base.as_str())?.parse().ok()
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

    /// Whether the latest change of `path` the log keeps is its removal
    /// as a collection, whose href then ends with `/`.
    pub(super) fn removed_as_collection(&self, path: &str) -> bool {
        self.index
            .node(normalize(path))
            .and_then(|node| node.kept)
            .is_some_and(|kept| kept.collection_removed == Some(kept.revision))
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

/// A path of the tree: one the log keeps, or a collection above one.
#[derive(Debug, Default)]
struct Node {
    children: BTreeMap<String, Node>,
    /// The latest change of the path, if the log keeps it.
    kept: Option<Kept>,
    /// The revision of the latest change strictly below the path; 0 for
    /// none above the floor, which stands in for those it forgot.
    below: u64,
    /// How many paths the log keeps at or below this one; a node of none
    /// is removed.
    paths: usize,
}

impl Drop for Node {
    /// Drops the children without recursion: paths may be deep.
    fn drop(&mut self) {
        let mut pending: Vec<Node> = Vec::new();
        pending.extend(core::mem::take(&mut self.children).into_values());
        while let Some(mut node) = pending.pop() {
            pending.extend(core::mem::take(&mut node.children).into_values());
        }
    }
}

/// The revisions behind the tokens of a [`SyncLog`], mirrored.
#[derive(Debug)]
struct TokenIndex {
    revision: u64,
    floor: u64,
    max_changes: usize,
    /// The root, `/`.
    root: Node,
    /// The path of each change kept, by its revision.
    order: BTreeMap<u64, String>,
}

impl TokenIndex {
    fn new(max_changes: usize) -> Self {
        Self {
            revision: 0,
            floor: 0,
            max_changes: max_changes.max(1),
            root: Node::default(),
            order: BTreeMap::new(),
        }
    }

    /// The node of `path`, normalized, if the tree has it.
    fn node(&self, path: &str) -> Option<&Node> {
        let mut node = &self.root;
        for segment in segments(path) {
            node = node.children.get(segment)?;
        }
        Some(node)
    }

    fn record(&mut self, path: &str, collection: bool) {
        let path = normalize(path);
        self.revision = self.revision.saturating_add(1);
        let revision = self.revision;
        let mut kept = Kept {
            revision,
            collection_removed: collection.then_some(revision),
        };
        // Down the tree, each collection above `path` getting the change
        // below it.
        let mut node = &mut self.root;
        for segment in segments(path) {
            node.below = revision;
            if !node.children.contains_key(segment) {
                node.children.insert(segment.to_owned(), Node::default());
            }
            let Some(child) = node.children.get_mut(segment) else {
                return;
            };
            node = child;
        }
        let new = match node.kept {
            Some(old) => {
                self.order.remove(&old.revision);
                if !collection {
                    kept.collection_removed = old.collection_removed;
                }
                false
            }
            None => true,
        };
        node.kept = Some(kept);
        if new {
            // One more path on the way to it.
            self.count(path);
        }
        self.order.insert(revision, path.to_owned());
        while self.order.len() > self.max_changes {
            let Some((revision, path)) = self.order.pop_first() else {
                break;
            };
            self.floor = revision;
            self.forget(&path, revision);
        }
    }

    /// Counts the new path `path`, whose nodes exist, on its way.
    fn count(&mut self, path: &str) {
        let mut node = &mut self.root;
        node.paths += 1;
        for segment in segments(path) {
            let Some(child) = node.children.get_mut(segment) else {
                return;
            };
            node = child;
            node.paths += 1;
        }
    }

    /// Forgets the change of `path` at `revision`, which the log let go:
    /// the collections above it no longer count it, and nodes of no path
    /// are removed.
    fn forget(&mut self, path: &str, revision: u64) {
        let mut node = &mut self.root;
        for segment in segments(path) {
            if node.below <= revision {
                node.below = 0;
            }
            node.paths = node.paths.saturating_sub(1);
            let last = node
                .children
                .get(segment)
                .is_none_or(|child| child.paths <= 1);
            if last {
                // The rest of the way holds no other path; dropped
                // without recursion.
                node.children.remove(segment);
                return;
            }
            let Some(child) = node.children.get_mut(segment) else {
                return;
            };
            node = child;
        }
        node.paths = node.paths.saturating_sub(1);
        node.kept = None;
    }

    /// `SyncLog`'s revision for the token of `collection`.
    fn last_revision(&self, collection: &str) -> u64 {
        let mut latest = self.floor;
        let mut node = &self.root;
        let mut segments = segments(normalize(collection));
        loop {
            if let Some(at) = node.kept.and_then(|k| k.collection_removed) {
                latest = latest.max(at);
            }
            match segments.next() {
                Some(segment) => match node.children.get(segment) {
                    Some(child) => node = child,
                    // Nothing kept at or below the rest of the way.
                    None => return latest,
                },
                None => return latest.max(node.below),
            }
        }
    }
}

/// `path` without a trailing `/`, the root being `/`.
fn normalize(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

/// The segments of a normalized path: none for the root.
fn segments(path: &str) -> impl Iterator<Item = &str> {
    path.strip_prefix('/')
        .unwrap_or(path)
        .split('/')
        .filter(|segment| !segment.is_empty())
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
            // Each kept path brings at most its three segments.
            assert!(nodes(&state.index.root) <= state.index.order.len() * 3 + 1);
            assert_eq!(state.index.root.paths, state.index.order.len());
        }
        assert_eq!(segments("/a/b/c").collect::<Vec<_>>(), ["a", "b", "c"]);
        assert_eq!(segments("/").count(), 0);
    }

    #[test]
    fn tokens_match_the_log_deeper() {
        let mut paths = vec!["/".to_owned()];
        let mut pending = vec![("/".to_owned(), 4)];
        while let Some((prefix, depth)) = pending.pop() {
            for segment in ["a", "b", "c"] {
                let path = format!("{}/{segment}", prefix.trim_end_matches('/'));
                paths.push(format!("{path}/"));
                if depth > 1 {
                    pending.push((path.clone(), depth - 1));
                }
                paths.push(path);
            }
        }
        let mut seed = 0x1234_5678_9abc_def1u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for max in [1, 2, 7, 50, 1000] {
            let mut state = SyncState::new("t:".to_owned(), max);
            for step in 0..3000 {
                let path = &paths[(next() % paths.len() as u64) as usize];
                match next() % 5 {
                    0 | 1 => state.changed(path),
                    2 => state.removed(path),
                    _ => state.collection_removed(path),
                }
                if step % 50 == 0 {
                    for collection in &paths {
                        let token = state.log.token(collection);
                        assert_eq!(state.token(collection), token, "{collection} {max}");
                    }
                }
            }
            assert_eq!(state.index.root.paths, state.index.order.len());
        }
    }

    #[test]
    fn removals_of_collections() {
        let mut state = SyncState::new("t:".to_owned(), 2);
        state.collection_removed("/a/");
        state.removed("/b");
        assert!(state.removed_as_collection("/a"));
        assert!(!state.removed_as_collection("/b"));
        // Mapped again, then forgotten by the log.
        state.changed("/a");
        assert!(!state.removed_as_collection("/a/"));
        state.collection_removed("/c");
        state.changed("/d");
        assert!(!state.removed_as_collection("/a"));
        assert!(state.removed_as_collection("/c/"));
        // The tree holds only what the log keeps.
        assert_eq!(nodes(&state.index.root), 3);
    }

    #[test]
    fn deep_trees_drop() {
        let mut state = SyncState::new("t:".to_owned(), 10);
        let deep = "/a".repeat(100_000);
        state.changed(&deep);
        assert_eq!(nodes(&state.index.root), 100_001);
        assert_eq!(state.token("/a/a"), state.log.token("/a/a"));
        drop(state);
    }

    /// The nodes of the tree below and at `node`.
    fn nodes(node: &Node) -> usize {
        let mut count = 0;
        let mut pending = vec![node];
        while let Some(node) = pending.pop() {
            count += 1;
            pending.extend(node.children.values());
        }
        count
    }
}
