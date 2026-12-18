//! A server's record of changes for `DAV:sync-collection` (RFC 6578 §3.2,
//! §3.5, §3.6).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::SyncLevel;

/// How a member changed since a token (RFC 6578 §3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Change {
    /// Newly mapped, or its resource changed: report its properties.
    Changed,
    /// No longer mapped: report 404 (Not Found).
    Removed,
}

/// A member that changed since a token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// The member's path, as it was recorded.
    pub path: String,
    /// How it changed.
    pub change: Change,
}

/// The changes below a collection since a token, as
/// [`SyncLog::since`] finds them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Changes {
    /// The members, oldest change first, each once with its latest change.
    pub members: Vec<Member>,
    /// The token of the state these changes bring the client to.
    pub sync_token: String,
    /// Whether more changes follow (RFC 6578 §3.6): the server answers
    /// 507 for the request URI, and the client asks again with
    /// [`sync_token`](Self::sync_token).
    pub truncated: bool,
}

/// A token that [`SyncLog::since`] refuses: not one of the log's, from
/// the future, or older than the changes the log keeps. The server fails
/// the report with the `DAV:valid-sync-token` precondition
/// ([`VALID_SYNC_TOKEN`](super::VALID_SYNC_TOKEN)), and the client
/// synchronizes again from scratch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidToken;

impl fmt::Display for InvalidToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid or expired sync token")
    }
}

impl core::error::Error for InvalidToken {}

#[derive(Clone, Copy, Debug)]
struct Entry {
    revision: u64,
    change: Change,
    /// The revision at which the path was last unmapped as a collection,
    /// if the log knows of it; it is kept when the path is mapped again.
    collection_removed: Option<u64>,
}

/// The latest change of each member path, numbered by a revision counter,
/// from which a server answers `DAV:sync-collection` reports and the
/// `DAV:sync-token` property (RFC 6578 §3.2, §4).
///
/// The server records every member URL it maps, changes or unmaps, in
/// every collection that supports synchronization: a `PUT` changes one
/// path; a `MOVE` removes the source and changes the destination and,
/// for a collection, every member below the destination, as a `COPY` or
/// `BIND` of a collection does (§3.5.1); a removed collection is recorded
/// with [`collection_removed`](Self::collection_removed) alone, its
/// members going with it (§3.5.2). Paths are strings of `/`-separated
/// segments that start with `/` (others are out of every collection's
/// scope, or inconsistently in it), the root being `/`; a trailing `/` is
/// ignored, so collections may be named as in their URLs. The server
/// spells each path the same way every time, as it does in hrefs.
///
/// A token is the `base` given to [`new`](Self::new) followed by a
/// revision number. Pick a base that makes the result a URI (RFC 6578 §4)
/// and that differs between runs of a server that forgets the log, such
/// as `http://example.com/sync/<random>/`, so that tokens of an earlier
/// run are refused. A collection's token is the revision of the latest
/// change at any depth below it, or of the latest removal of the
/// collection or one above it, if later; so it stays the same while
/// nothing below it changes, as an `If` state token needs (§5), unless
/// the log forgets changes (below).
///
/// The log keeps one entry per path, at most `max_changes`; when there
/// are more, it forgets the oldest and refuses tokens older than them
/// (the `DAV:valid-sync-token` precondition), as §3.2 permits. A
/// collection none of whose remaining changes are below it then gets the
/// token of the oldest kept state, so its earlier token stops matching,
/// even though nothing below it changed. Finding a token takes time
/// linear in the changes kept since the collection's last change, and a
/// report time linear in the changes kept since its token, whatever its
/// limit.
///
/// When a collection was removed after a token, the token is refused for
/// that collection and the collections below it, and for a level infinite
/// report on a collection above it that was mapped again since: the log
/// cannot list what the earlier collection held, so the client starts
/// over.
#[derive(Clone, Debug)]
pub struct SyncLog {
    base: String,
    revision: u64,
    /// Tokens below this revision are refused: changes after them were
    /// forgotten.
    floor: u64,
    max_changes: usize,
    latest: BTreeMap<String, Entry>,
    /// The path of each entry of `latest`, by its revision.
    order: BTreeMap<u64, String>,
}

impl SyncLog {
    /// An empty log whose tokens start with `base`, keeping at most
    /// `max_changes` paths (at least one).
    pub fn new(base: impl Into<String>, max_changes: usize) -> Self {
        Self {
            base: base.into(),
            revision: 0,
            floor: 0,
            max_changes: max_changes.max(1),
            latest: BTreeMap::new(),
            order: BTreeMap::new(),
        }
    }

    /// Records that `path`, which is not a collection, was unmapped.
    pub fn removed(&mut self, path: &str) {
        self.record(path, Change::Removed, false);
    }

    /// Records that the collection `path` was unmapped, with its members,
    /// which need no record of their own (RFC 6578 §3.5.2).
    pub fn collection_removed(&mut self, path: &str) {
        self.record(path, Change::Removed, true);
    }

    /// Records that `path` was mapped or its resource changed.
    pub fn changed(&mut self, path: &str) {
        self.record(path, Change::Changed, false);
    }

    fn record(&mut self, path: &str, change: Change, collection: bool) {
        let path = normalize(path);
        // 2^64 changes cannot happen; were the counter to stop, a revision
        // would name two states.
        self.revision = self.revision.saturating_add(1);
        let mut entry = Entry {
            revision: self.revision,
            change,
            collection_removed: collection.then_some(self.revision),
        };
        match self.latest.get_mut(path) {
            Some(old) => {
                self.order.remove(&old.revision);
                if !collection {
                    entry.collection_removed = old.collection_removed;
                }
                *old = entry;
            }
            None => {
                self.latest.insert(String::from(path), entry);
            }
        }
        self.order.insert(self.revision, String::from(path));
        while self.latest.len() > self.max_changes {
            let Some((revision, path)) = self.order.pop_first() else {
                break;
            };
            self.latest.remove(&path);
            self.floor = revision;
        }
    }

    /// The current token of `collection`: the `DAV:sync-token` property,
    /// and what a report on it brings the client to.
    pub fn token(&self, collection: &str) -> String {
        self.token_of(self.last_revision(normalize(collection)))
    }

    /// The revision of the latest change below `collection` (the floor
    /// when the log keeps none), or of the latest removal of the
    /// collection or one above it, if later: a collection mapped again
    /// is another one, with another token.
    fn last_revision(&self, collection: &str) -> u64 {
        let below = self
            .order
            .iter()
            .rev()
            .find(|(_, path)| is_descendant(path, collection))
            .map_or(self.floor, |(revision, _)| *revision);
        let mut latest = below;
        let mut current = collection;
        loop {
            if let Some(at) = self.latest.get(current).and_then(|e| e.collection_removed) {
                latest = latest.max(at);
            }
            if current == "/" {
                return latest;
            }
            current = parent(current);
        }
    }

    fn token_of(&self, revision: u64) -> String {
        format!("{}{revision}", self.base)
    }

    /// The revision a token of this log names, if it is still valid.
    fn revision_of(&self, token: &str) -> Result<u64, InvalidToken> {
        let digits = token.strip_prefix(self.base.as_str()).ok_or(InvalidToken)?;
        if digits.is_empty()
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || (digits.len() > 1 && digits.starts_with('0'))
        {
            return Err(InvalidToken);
        }
        let revision: u64 = digits.parse().map_err(|_| InvalidToken)?;
        if revision < self.floor || revision > self.revision {
            return Err(InvalidToken);
        }
        Ok(revision)
    }

    /// The members of `collection` that changed since `token`, at `level`
    /// (RFC 6578 §3.5), at most `limit` of them (§3.6); a limit of 0
    /// counts as 1, so that paging moves on.
    ///
    /// With level 1 these are the internal members; with level infinite
    /// all members, except those below a removed collection, whose
    /// removal goes without saying (§3.5.2). When more than `limit`
    /// members changed, the oldest `limit` are returned with a token for
    /// the state after them, and [`Changes::truncated`] is set.
    ///
    /// A member reported as changed may be gone when the server reads
    /// its properties (it changed again meanwhile, or the server recorded
    /// a collection's removal with [`removed`](Self::removed)): the
    /// server reports it as removed.
    ///
    /// An initial synchronization (an empty `DAV:sync-token`) needs no
    /// log: the server lists the members it has, with
    /// [`token`](Self::token) taken before it reads them.
    pub fn since(
        &self,
        collection: &str,
        token: &str,
        level: SyncLevel,
        limit: Option<usize>,
    ) -> Result<Changes, InvalidToken> {
        let collection = normalize(collection);
        let from = self.revision_of(token)?;
        if self.collection_gone(collection, from) {
            return Err(InvalidToken);
        }
        let in_scope = |path: &str| match level {
            SyncLevel::One => path != collection && parent(path) == collection,
            SyncLevel::Infinite => is_descendant(path, collection),
        };
        let limit = limit.unwrap_or(usize::MAX).max(1);
        let mut members = Vec::new();
        let mut last = from;
        let mut truncated = false;
        for (revision, path) in self.order.range(from.saturating_add(1)..) {
            if !in_scope(path) || self.below_removed(path, collection) {
                continue;
            }
            let change = self.latest.get(path).map_or(Change::Removed, |e| e.change);
            if level == SyncLevel::Infinite
                && change == Change::Changed
                && self.removed_after(path, from)
            {
                // A collection below was removed and mapped again: what
                // the earlier one held is unknown. Checked over every
                // change, not only those of this page.
                return Err(InvalidToken);
            }
            if members.len() == limit {
                // Keep looking for collections mapped again: a later page
                // would start after their removal and miss it.
                truncated = true;
                continue;
            }
            members.push(Member {
                path: path.clone(),
                change,
            });
            last = *revision;
        }
        let sync_token = if truncated {
            self.token_of(last)
        } else {
            self.token_of(self.last_revision(collection).max(from))
        };
        Ok(Changes {
            members,
            sync_token,
            truncated,
        })
    }

    /// Whether `path` was unmapped as a collection after `from`.
    fn removed_after(&self, path: &str, from: u64) -> bool {
        self.latest
            .get(path)
            .and_then(|e| e.collection_removed)
            .is_some_and(|at| at > from)
    }

    /// Whether `collection` or a collection above it was unmapped after
    /// `from`, so that a token from then names another collection.
    fn collection_gone(&self, collection: &str, from: u64) -> bool {
        let mut current = collection;
        loop {
            if self.removed_after(current, from) {
                return true;
            }
            if current == "/" {
                return false;
            }
            current = parent(current);
        }
    }

    /// Whether a collection between `collection` (exclusive) and `path`
    /// (exclusive) was removed and not mapped again since.
    fn below_removed(&self, path: &str, collection: &str) -> bool {
        let mut current = parent(path);
        while current != collection && is_descendant(current, collection) {
            if self
                .latest
                .get(current)
                .is_some_and(|e| e.change == Change::Removed)
            {
                return true;
            }
            current = parent(current);
        }
        false
    }
}

/// `path` without a trailing `/`, except for the root.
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

/// Whether `path` is strictly below `collection`.
fn is_descendant(path: &str, collection: &str) -> bool {
    if collection == "/" {
        return path != "/" && path.starts_with('/');
    }
    path.len() > collection.len()
        && path.starts_with(collection)
        && path.as_bytes()[collection.len()] == b'/'
}
