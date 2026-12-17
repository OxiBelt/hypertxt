//! Version histories and the checked-in/checked-out state (RFC 3253 §2–§9).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::bodies::{Checkin, LabelOp, LabelRequest};
use super::condition as c;
use super::props::Fork;
use crate::webdav::xml::Name;

/// A version in a [`VersionHistory`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionEntry {
    /// `DAV:version-name`: unique in the history, never reused.
    pub name: String,
    /// `DAV:predecessor-set`, by version name; empty for the root.
    pub predecessors: Vec<String>,
    /// `DAV:label-name-set`.
    pub labels: Vec<String>,
    /// `DAV:checkout-fork`.
    pub checkout_fork: Fork,
    /// `DAV:checkin-fork`.
    pub checkin_fork: Fork,
    /// How many checked-out resources have this version as
    /// `DAV:checked-out` (the size of `DAV:checkout-set`).
    pub checkouts: usize,
    /// How many versions have this one as a predecessor (the size of
    /// `DAV:successor-set`).
    successor_count: usize,
}

/// The fork policies a checked-out resource gives the version checked
/// in from it (RFC 3253 §4.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Forks {
    /// `DAV:checkout-fork`.
    pub checkout: Fork,
    /// `DAV:checkin-fork`.
    pub checkin: Fork,
}

/// A version history (RFC 3253 §5): versions named `1`, `2`, … in the
/// order they are created, each with its predecessors, labels, fork
/// policies and checkouts. Versions are addressed by name; mapping names
/// to URLs is the server's.
///
/// Every method that fails leaves the history unchanged and gives the
/// precondition for the `DAV:error` body (403 or 409). Versions are kept
/// in creation order, so a version is found by a binary search on its
/// number and the graph algorithms cost time linear in the history (times
/// a logarithm), however a client grows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionHistory {
    versions: Vec<VersionEntry>,
    root: String,
    created: u64,
}

impl Default for VersionHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl VersionHistory {
    /// A history with its root version `1`, as `VERSION-CONTROL` makes
    /// it (§3.5).
    pub fn new() -> Self {
        Self {
            versions: alloc::vec![entry(String::from("1"), Vec::new(), Forks::default())],
            root: String::from("1"),
            created: 1,
        }
    }

    /// `DAV:root-version`.
    pub fn root(&self) -> &str {
        &self.root
    }

    /// The versions, oldest first (`DAV:version-set`).
    pub fn versions(&self) -> &[VersionEntry] {
        &self.versions
    }

    /// The index of version `name` in `versions`: names are the decimal
    /// numbers of a counter, in increasing order.
    pub(super) fn position(&self, name: &str) -> Option<usize> {
        let number: u64 = name.parse().ok()?;
        let index = self
            .versions
            .binary_search_by_key(&number, |v| v.name.parse().unwrap_or(0))
            .ok()?;
        (self.versions[index].name == name).then_some(index)
    }

    /// The version `name`.
    pub fn get(&self, name: &str) -> Option<&VersionEntry> {
        self.position(name).map(|i| &self.versions[i])
    }

    /// Sets the fork policies of version `name` (`PROPPATCH`, §4.1);
    /// `false` when there is no such version.
    pub fn set_forks(&mut self, name: &str, forks: Forks) -> bool {
        match self.position(name) {
            Some(index) => {
                let version = &mut self.versions[index];
                version.checkout_fork = forks.checkout;
                version.checkin_fork = forks.checkin;
                true
            }
            None => false,
        }
    }

    /// `DAV:successor-set` of version `name`.
    pub fn successors(&self, name: &str) -> Vec<&str> {
        self.versions
            .iter()
            .filter(|v| v.predecessors.iter().any(|p| p == name))
            .map(|v| v.name.as_str())
            .collect()
    }

    /// Whether the version at `index` has a successor.
    fn has_successor(&self, index: usize) -> bool {
        self.versions[index].successor_count > 0
    }

    /// Marks `start` (an index) and every ancestor of it in `seen`.
    pub(super) fn mark_ancestors(&self, start: usize, seen: &mut [bool]) {
        let mut pending = alloc::vec![start];
        while let Some(index) = pending.pop() {
            if core::mem::replace(&mut seen[index], true) {
                continue;
            }
            pending.extend(
                self.versions[index]
                    .predecessors
                    .iter()
                    .filter_map(|p| self.position(p))
                    .filter(|&p| !seen[p]),
            );
        }
    }

    /// Whether `ancestor` is `version` or one of its ancestors; `false`
    /// when either is not in the history.
    pub fn is_ancestor(&self, ancestor: &str, version: &str) -> bool {
        let (Some(ancestor), Some(version)) = (self.position(ancestor), self.position(version))
        else {
            return false;
        };
        // Ancestors are created before their descendants.
        if ancestor > version {
            return false;
        }
        let mut seen = alloc::vec![false; self.versions.len()];
        self.mark_ancestors(version, &mut seen);
        seen[ancestor]
    }

    /// The version `label` selects (§8.3).
    pub fn select(&self, label: &str) -> Option<&str> {
        self.versions
            .iter()
            .find(|v| v.labels.iter().any(|l| l == label))
            .map(|v| v.name.as_str())
    }

    /// Records a checkout of version `name` (§4.3, §9.3), after checking
    /// its `DAV:checkout-fork` against its successors and checkouts.
    pub fn checkout(&mut self, name: &str, fork_ok: bool) -> Result<(), Name> {
        let index = self
            .position(name)
            .ok_or(c::MUST_SELECT_VERSION_IN_HISTORY)?;
        let has_successor = self.has_successor(index);
        let version = &mut self.versions[index];
        if let Some(forbidden) = version.checkout_fork.refuses(fork_ok) {
            if has_successor {
                return Err(if forbidden {
                    c::CHECKOUT_OF_VERSION_WITH_DESCENDANT_IS_FORBIDDEN
                } else {
                    c::CHECKOUT_OF_VERSION_WITH_DESCENDANT_IS_DISCOURAGED
                });
            }
            if version.checkouts > 0 {
                return Err(if forbidden {
                    c::CHECKOUT_OF_CHECKED_OUT_VERSION_IS_FORBIDDEN
                } else {
                    c::CHECKOUT_OF_CHECKED_OUT_VERSION_IS_DISCOURAGED
                });
            }
        }
        version.checkouts += 1;
        Ok(())
    }

    /// Ends a checkout of version `name` without a new version
    /// (`UNCHECKOUT`, or deleting a working resource). A release without
    /// a checkout means the server's states and this history disagree:
    /// it is ignored, and a debug build panics.
    pub fn release(&mut self, name: &str) {
        if let Some(index) = self.position(name) {
            let version = &mut self.versions[index];
            debug_assert!(version.checkouts > 0, "release without a checkout");
            version.checkouts = version.checkouts.saturating_sub(1);
        }
    }

    /// Checks in a resource checked out from `checked_out`, creating a
    /// version with `predecessors` and `forks` (§4.4, §9.4), and returns
    /// its name. With `keep_checked_out` the checkout moves to the new
    /// version; otherwise it ends.
    pub fn checkin(
        &mut self,
        checked_out: &str,
        predecessors: &[String],
        fork_ok: bool,
        forks: Forks,
        keep_checked_out: bool,
    ) -> Result<String, Name> {
        if self.get(checked_out).is_none_or(|v| v.checkouts == 0) {
            return Err(c::MUST_BE_CHECKED_OUT);
        }
        // Each predecessor must exist; then duplicates are dropped, the
        // first occurrence kept.
        let mut indices = Vec::with_capacity(predecessors.len());
        for name in predecessors {
            indices.push(self.position(name).ok_or(c::VERSION_HISTORY_IS_TREE)?);
        }
        let mut seen = BTreeSet::new();
        indices.retain(|&i| seen.insert(i));
        if indices.is_empty() {
            return Err(c::VERSION_HISTORY_IS_TREE);
        }
        for &i in &indices {
            if !self.has_successor(i) {
                continue;
            }
            match self.versions[i].checkin_fork.refuses(fork_ok) {
                Some(true) => return Err(c::CHECKIN_FORK_FORBIDDEN),
                Some(false) => return Err(c::CHECKIN_FORK_DISCOURAGED),
                None => {}
            }
        }
        let unique: Vec<String> = indices
            .iter()
            .map(|&i| self.versions[i].name.clone())
            .collect();
        for &i in &indices {
            self.versions[i].successor_count += 1;
        }
        self.created += 1;
        let name = format!("{}", self.created);
        let mut version = entry(name.clone(), unique, forks);
        self.release(checked_out);
        if keep_checked_out {
            version.checkouts = 1;
        }
        self.versions.push(version);
        Ok(name)
    }

    /// Applies a `LABEL` request to version `name` (§8.2).
    pub fn label(&mut self, name: &str, request: &LabelRequest) -> Result<(), Name> {
        let index = self
            .position(name)
            .ok_or(c::MUST_SELECT_VERSION_IN_HISTORY)?;
        let label = &request.label;
        match request.op {
            LabelOp::Add if self.select(label).is_some() => return Err(c::ADD_MUST_BE_NEW_LABEL),
            LabelOp::Remove if !self.versions[index].labels.contains(label) => {
                return Err(c::LABEL_MUST_EXIST);
            }
            _ => {}
        }
        for version in &mut self.versions {
            version.labels.retain(|l| l != label);
        }
        if request.op != LabelOp::Remove {
            self.versions[index].labels.push(label.clone());
        }
        Ok(())
    }

    /// Deletes version `name` (§3.13, §5.6): references to it in the
    /// predecessor sets of versions are replaced by its own predecessors,
    /// and a deleted root is replaced by its only successor. Refused with
    /// `DAV:no-version-delete` for the last version, a checked-out
    /// version, and a root with several successors.
    ///
    /// Returns the deleted version's predecessors. The server applies the
    /// same replacement to the predecessor sets of checked-out resources
    /// ([`CheckState::version_deleted`]), and refuses to delete, or
    /// updates, a version that a resource has as `DAV:checked-in`: the
    /// history does not know those resources.
    pub fn delete(&mut self, name: &str) -> Result<Vec<String>, Name> {
        let index = self
            .position(name)
            .ok_or(c::MUST_SELECT_VERSION_IN_HISTORY)?;
        if self.versions.len() == 1 || self.versions[index].checkouts > 0 {
            return Err(c::NO_VERSION_DELETE);
        }
        let new_root = if self.root == name {
            match self.successors(name).as_slice() {
                [only] => Some(String::from(*only)),
                _ => return Err(c::NO_VERSION_DELETE),
            }
        } else {
            None
        };
        let removed = self.versions.remove(index);
        // Only later versions can name it. Its predecessors lose it as a
        // successor and gain the versions that now name them instead.
        let mut gained = Vec::new();
        for version in &mut self.versions[index..] {
            gained.extend(replace_predecessor(
                &mut version.predecessors,
                &removed.name,
                &removed.predecessors,
            ));
        }
        for predecessor in &removed.predecessors {
            if let Some(i) = self.position(predecessor) {
                self.versions[i].successor_count -= 1;
            }
        }
        for predecessor in gained {
            if let Some(i) = self.position(&predecessor) {
                self.versions[i].successor_count += 1;
            }
        }
        if let Some(root) = new_root {
            self.root = root;
        }
        Ok(removed.predecessors)
    }
}

/// How a merge source relates to the version of a merge target (RFC
/// 3253 §11.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeKind {
    /// The source is the target's version or one of its ancestors: the
    /// target stays as it is (`DAV:ancestor-version`).
    Ancestor,
    /// The source descends from the target's version: a checked-in target
    /// is updated to it (`DAV:descendant-version`).
    Descendant,
    /// Neither: the target is checked out and the source goes into its
    /// `DAV:merge-set` or `DAV:auto-merge-set`
    /// (`DAV:checked-out-for-merge`, `DAV:update-merge-set`), with this
    /// nearest common ancestor for `DAV:conflict-preview`. Every version
    /// descends from the root, so two versions of a history always have
    /// one.
    Conflict(String),
}

impl VersionHistory {
    /// How merging `source` into a target at `target` goes. Fails with
    /// `DAV:must-select-version-in-history` when either is not a version
    /// of this history. The work is linear in the history.
    pub fn merge_kind(&self, target: &str, source: &str) -> Result<MergeKind, Name> {
        let target = self
            .position(target)
            .ok_or(c::MUST_SELECT_VERSION_IN_HISTORY)?;
        let source = self
            .position(source)
            .ok_or(c::MUST_SELECT_VERSION_IN_HISTORY)?;
        let mut of_target = alloc::vec![false; self.versions.len()];
        self.mark_ancestors(target, &mut of_target);
        if of_target[source] {
            return Ok(MergeKind::Ancestor);
        }
        let mut of_source = alloc::vec![false; self.versions.len()];
        self.mark_ancestors(source, &mut of_source);
        if of_source[target] {
            return Ok(MergeKind::Descendant);
        }
        let common = latest_common(&of_target, &of_source)
            .map_or_else(|| self.root.clone(), |i| self.versions[i].name.clone());
        Ok(MergeKind::Conflict(common))
    }

    /// A nearest common ancestor of `a` and `b`: the most recently
    /// created version that is an ancestor of both (or one of them), or
    /// `None` when either is not in the history. The work is linear in
    /// the history.
    pub fn common_ancestor(&self, a: &str, b: &str) -> Option<&str> {
        let (a, b) = (self.position(a)?, self.position(b)?);
        let mut of_a = alloc::vec![false; self.versions.len()];
        let mut of_b = alloc::vec![false; self.versions.len()];
        self.mark_ancestors(a, &mut of_a);
        self.mark_ancestors(b, &mut of_b);
        latest_common(&of_a, &of_b).map(|i| self.versions[i].name.as_str())
    }

    /// The versions of `selected` that have no descendant in `selected`:
    /// the latest versions an activity selects (§13.6, §13.12), in
    /// creation order. Names not in the history are ignored. One walk
    /// over the history: descendants are created after their ancestors.
    pub fn latest_in<'h>(&'h self, selected: &[String]) -> Vec<&'h str> {
        let len = self.versions.len();
        let mut is_selected = alloc::vec![false; len];
        for name in selected {
            if let Some(i) = self.position(name) {
                is_selected[i] = true;
            }
        }
        // `below[i]`: a selected version descends from version `i`.
        let mut below = alloc::vec![false; len];
        for i in (0..len).rev() {
            if is_selected[i] || below[i] {
                for predecessor in &self.versions[i].predecessors {
                    if let Some(p) = self.position(predecessor) {
                        below[p] = true;
                    }
                }
            }
        }
        (0..len)
            .filter(|&i| is_selected[i] && !below[i])
            .map(|i| self.versions[i].name.as_str())
            .collect()
    }
}

/// The most recently created version marked in both sets.
fn latest_common(a: &[bool], b: &[bool]) -> Option<usize> {
    (0..a.len()).rev().find(|&i| a[i] && b[i])
}

/// Replaces `removed` in `predecessors` by `replacement`, keeping each
/// name once (RFC 3253 §3.13, `DAV:update-predecessor-set`). Returns the
/// names added.
fn replace_predecessor(
    predecessors: &mut Vec<String>,
    removed: &str,
    replacement: &[String],
) -> Vec<String> {
    let before = predecessors.len();
    // Every occurrence: a resource's set may name a version twice.
    predecessors.retain(|p| p != removed);
    if predecessors.len() == before {
        return Vec::new();
    }
    let mut seen: BTreeSet<String> = predecessors.iter().cloned().collect();
    let mut added = Vec::new();
    for predecessor in replacement {
        if seen.insert(predecessor.clone()) {
            predecessors.push(predecessor.clone());
            added.push(predecessor.clone());
        }
    }
    added
}

fn entry(name: String, predecessors: Vec<String>, forks: Forks) -> VersionEntry {
    VersionEntry {
        name,
        predecessors,
        labels: Vec::new(),
        checkout_fork: forks.checkout,
        checkin_fork: forks.checkin,
        checkouts: 0,
        successor_count: 0,
    }
}

/// Whether a version-controlled resource is checked in or out (RFC 3253
/// §3.2, §3.3), with versions by name in a [`VersionHistory`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckState {
    /// `DAV:checked-in`: the content is that of the version.
    CheckedIn(String),
    /// `DAV:checked-out`.
    CheckedOut {
        /// `DAV:checked-out`: the version checked out.
        version: String,
        /// `DAV:predecessor-set` of the version a checkin will create.
        predecessors: Vec<String>,
        /// Checked out automatically under a write lock: removing the
        /// lock checks the resource in (§3.2.2, §3.16).
        lock_checkin: bool,
    },
}

impl CheckState {
    /// The `DAV:checked-in` or `DAV:checked-out` version.
    pub fn version(&self) -> &str {
        match self {
            Self::CheckedIn(version) | Self::CheckedOut { version, .. } => version,
        }
    }

    /// `CHECKOUT` of the resource (§4.3), also the automatic checkout of
    /// [`AutoVersion`](super::AutoVersion). The state has `lock_checkin`
    /// unset; for an automatic checkout of a locked resource whose plan
    /// checks it in on unlock (§3.2.2), the server sets it afterwards.
    pub fn checkout(&mut self, history: &mut VersionHistory, fork_ok: bool) -> Result<(), Name> {
        let Self::CheckedIn(version) = self else {
            return Err(c::MUST_BE_CHECKED_IN);
        };
        history.checkout(version, fork_ok)?;
        let version = core::mem::take(version);
        *self = Self::CheckedOut {
            predecessors: alloc::vec![version.clone()],
            version,
            lock_checkin: false,
        };
        Ok(())
    }

    /// `CHECKIN` of the resource (§4.4), also the automatic checkin of
    /// [`AutoVersion`](super::AutoVersion) and of an unlock (§3.16).
    /// Returns the name of the new version.
    pub fn checkin(
        &mut self,
        history: &mut VersionHistory,
        request: Checkin,
        forks: Forks,
    ) -> Result<String, Name> {
        let Self::CheckedOut {
            version,
            predecessors,
            ..
        } = self
        else {
            return Err(c::MUST_BE_CHECKED_OUT);
        };
        let new = history.checkin(
            version,
            predecessors,
            request.fork_ok,
            forks,
            request.keep_checked_out,
        )?;
        *self = if request.keep_checked_out {
            Self::CheckedOut {
                version: new.clone(),
                predecessors: alloc::vec![new.clone()],
                lock_checkin: false,
            }
        } else {
            Self::CheckedIn(new.clone())
        };
        Ok(new)
    }

    /// `UNCHECKOUT` (§4.5): back to the checked-out version, whose content
    /// and dead properties the server restores.
    pub fn uncheckout(&mut self, history: &mut VersionHistory) -> Result<(), Name> {
        let Self::CheckedOut { version, .. } = self else {
            return Err(c::MUST_BE_CHECKED_OUT_VERSION_CONTROLLED_RESOURCE);
        };
        history.release(version);
        *self = Self::CheckedIn(core::mem::take(version));
        Ok(())
    }

    /// Applies the deletion of version `deleted` (whose predecessors
    /// [`VersionHistory::delete`] returned) to a checked-out resource's
    /// `DAV:predecessor-set` (§3.13). A checked-in resource is left alone:
    /// the server must not delete its version.
    pub fn version_deleted(&mut self, deleted: &str, predecessors: &[String]) {
        if let Self::CheckedOut {
            predecessors: set, ..
        } = self
        {
            replace_predecessor(set, deleted, predecessors);
        }
    }

    /// `UPDATE` (§7.1) to version `name` of `history`, whose content and
    /// dead properties the server copies.
    pub fn update(&mut self, history: &VersionHistory, name: &str) -> Result<(), Name> {
        let Self::CheckedIn(version) = self else {
            return Err(c::MUST_BE_CHECKED_IN);
        };
        if history.get(name).is_none() {
            return Err(c::MUST_SELECT_VERSION_IN_HISTORY);
        }
        *version = String::from(name);
        Ok(())
    }
}
