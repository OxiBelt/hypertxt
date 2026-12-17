//! Version histories and the checked-in/checked-out state (RFC 3253 §2–§9).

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
/// precondition for the `DAV:error` body (403 or 409).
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

    /// The version `name`.
    pub fn get(&self, name: &str) -> Option<&VersionEntry> {
        self.versions.iter().find(|v| v.name == name)
    }

    /// Sets the fork policies of version `name` (`PROPPATCH`, §4.1);
    /// `false` when there is no such version.
    pub fn set_forks(&mut self, name: &str, forks: Forks) -> bool {
        match self.versions.iter_mut().find(|v| v.name == name) {
            Some(version) => {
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

    /// Whether `ancestor` is `version` or one of its ancestors.
    pub fn is_ancestor(&self, ancestor: &str, version: &str) -> bool {
        let mut pending = alloc::vec![version];
        let mut seen: Vec<&str> = Vec::new();
        while let Some(name) = pending.pop() {
            if name == ancestor {
                return true;
            }
            if seen.contains(&name) {
                continue;
            }
            seen.push(name);
            if let Some(entry) = self.get(name) {
                pending.extend(entry.predecessors.iter().map(String::as_str));
            }
        }
        false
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
        let has_successor = !self.successors(name).is_empty();
        let version = self
            .versions
            .iter_mut()
            .find(|v| v.name == name)
            .ok_or(c::MUST_SELECT_VERSION_IN_HISTORY)?;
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
    /// (`UNCHECKOUT`, or deleting a working resource).
    pub fn release(&mut self, name: &str) {
        if let Some(version) = self.versions.iter_mut().find(|v| v.name == name) {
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
        let mut unique: Vec<String> = Vec::with_capacity(predecessors.len());
        for name in predecessors {
            if !unique.contains(name) {
                unique.push(name.clone());
            }
        }
        if unique.is_empty() {
            return Err(c::VERSION_HISTORY_IS_TREE);
        }
        for name in &unique {
            let version = self.get(name).ok_or(c::VERSION_HISTORY_IS_TREE)?;
            if self.successors(name).is_empty() {
                continue;
            }
            match version.checkin_fork.refuses(fork_ok) {
                Some(true) => return Err(c::CHECKIN_FORK_FORBIDDEN),
                Some(false) => return Err(c::CHECKIN_FORK_DISCOURAGED),
                None => {}
            }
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
            .versions
            .iter()
            .position(|v| v.name == name)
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

    /// Deletes version `name` (§3.13, §5.6): references to it in
    /// predecessor sets are replaced by its own predecessors, and a
    /// deleted root is replaced by its only successor. Refused with
    /// `DAV:no-version-delete` for the last version, a checked-out
    /// version, and a root with several successors.
    pub fn delete(&mut self, name: &str) -> Result<(), Name> {
        let index = self
            .versions
            .iter()
            .position(|v| v.name == name)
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
        for version in &mut self.versions {
            if let Some(at) = version.predecessors.iter().position(|p| *p == removed.name) {
                version.predecessors.remove(at);
                for predecessor in &removed.predecessors {
                    if !version.predecessors.contains(predecessor) {
                        version.predecessors.push(predecessor.clone());
                    }
                }
            }
        }
        if let Some(root) = new_root {
            self.root = root;
        }
        Ok(())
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
    /// nearest common ancestor for `DAV:conflict-preview`.
    Conflict(Option<String>),
}

impl VersionHistory {
    /// How merging `source` into a target at `target` goes.
    pub fn merge_kind(&self, target: &str, source: &str) -> MergeKind {
        if self.is_ancestor(source, target) {
            MergeKind::Ancestor
        } else if self.is_ancestor(target, source) {
            MergeKind::Descendant
        } else {
            MergeKind::Conflict(self.common_ancestor(target, source).map(String::from))
        }
    }

    /// A nearest common ancestor of `a` and `b`: the most recently
    /// created version that is an ancestor of both (or one of them).
    pub fn common_ancestor(&self, a: &str, b: &str) -> Option<&str> {
        self.versions
            .iter()
            .rev()
            .map(|v| v.name.as_str())
            .find(|v| self.is_ancestor(v, a) && self.is_ancestor(v, b))
    }

    /// The versions of `selected` that have no descendant in `selected`:
    /// the latest versions an activity selects (§13.6, §13.12).
    pub fn latest_in<'h>(&'h self, selected: &[String]) -> Vec<&'h str> {
        self.versions
            .iter()
            .map(|v| v.name.as_str())
            .filter(|v| selected.iter().any(|s| s == v))
            .filter(|v| {
                !selected.iter().any(|other| {
                    other != v && self.get(other).is_some() && self.is_ancestor(v, other)
                })
            })
            .collect()
    }
}

fn entry(name: String, predecessors: Vec<String>, forks: Forks) -> VersionEntry {
    VersionEntry {
        name,
        predecessors,
        labels: Vec::new(),
        checkout_fork: forks.checkout,
        checkin_fork: forks.checkin,
        checkouts: 0,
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
    /// [`AutoVersion`](super::AutoVersion).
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
