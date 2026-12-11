//! The write locks of a WebDAV server (RFC 4918 §6, §7, §9.10, §9.11),
//! without I/O or a clock.
//!
//! A [`LockTable`] holds the locks a server granted, by the path of their
//! root, and answers the questions of its methods: whether a new lock
//! conflicts with others (§6.1, §9.10.3), which locks cover a resource
//! (`DAV:lockdiscovery`, the `If` header), and which lock tokens a write
//! must submit (§7). Times are seconds on a clock of the caller's choice
//! that only moves forward; a lock expires when its timeout has passed
//! (§6.6). Lock tokens are made by the caller, for example with
//! [`urn_uuid`] and random bytes (§6.5).
//!
//! Paths are absolute paths, such as `/a/b`, in one canonical form of the
//! caller's choice (for example percent-encoded with uppercase hex
//! digits, without dot segments or empty segments), since the table
//! compares them as text, segment by segment. A trailing `/` is ignored,
//! so a collection may be named with or without it. The root path of a
//! lock is reported as written in `DAV:lockroot`.
//!
//! ```
//! use hypertxt_core::webdav::{Depth, LockScope, LockTable, NewLock, Timeout, Write};
//!
//! let mut locks = LockTable::new(100);
//! let lock = NewLock {
//!     token: "urn:uuid:e71d4fae-5dec-22d6-fea5-00a0c91e6be4".into(),
//!     root: "/docs/".into(),
//!     scope: LockScope::Exclusive,
//!     depth: Depth::Infinity,
//!     owner: None,
//!     timeout: Timeout::Seconds(600),
//! };
//! locks.lock(lock, 0).unwrap();
//! // A write below the lock needs its token.
//! let missing = locks.check_write("/docs/a.txt", Write::Content, 10, |_| false);
//! assert_eq!(missing.unwrap_err().len(), 1);
//! assert!(locks.check_write("/docs/a.txt", Write::Content, 10, |_| true).is_ok());
//! // After its timeout, the lock is gone.
//! assert!(locks.check_write("/docs/a.txt", Write::Content, 600, |_| false).is_ok());
//! ```

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::header::is_absolute_uri;
use super::lock::{ActiveLock, LockScope};
use super::value::{Depth, Timeout};
use super::xml::Element;

/// A lock to create with [`LockTable::lock`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewLock {
    /// The lock token: a unique absolute URI, such as a `urn:uuid:` URI
    /// (RFC 4918 §6.5).
    pub token: String,
    /// The path of the locked resource.
    pub root: String,
    /// Exclusive or shared.
    pub scope: LockScope,
    /// `0` or `infinity`; a collection locked with `infinity` locks all
    /// its members, present and future (RFC 4918 §6.1, §7.4).
    pub depth: Depth,
    /// The `DAV:owner` the client gave.
    pub owner: Option<Element>,
    /// The timeout the server grants, which may differ from the one the
    /// client asked for (RFC 4918 §10.7).
    pub timeout: Timeout,
}

/// A lock in a [`LockTable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lock {
    /// The lock token.
    pub token: String,
    /// The path of the locked resource, as given when it was created.
    pub root: String,
    /// Exclusive or shared.
    pub scope: LockScope,
    /// `0` or `infinity`.
    pub depth: Depth,
    /// The `DAV:owner` the client gave.
    pub owner: Option<Element>,
    /// The timeout last granted.
    pub timeout: Timeout,
    /// When the lock expires, or `None` for an infinite timeout.
    pub expires: Option<u64>,
}

impl Lock {
    /// Whether the lock covers the resource at `path`: the root, or, with
    /// depth infinity, a resource below it.
    pub fn covers(&self, path: &str) -> bool {
        let (root, path) = (key(&self.root), key(path));
        root == path || (self.depth == Depth::Infinity && is_below(path, root))
    }

    /// The lock as `DAV:lockdiscovery` reports it at time `now`, with the
    /// time left as its timeout.
    pub fn to_active_lock(&self, now: u64) -> ActiveLock {
        let timeout = match self.expires {
            Some(expires) => {
                let left = expires.saturating_sub(now);
                Timeout::Seconds(u32::try_from(left).unwrap_or(u32::MAX))
            }
            None => Timeout::Infinite,
        };
        ActiveLock {
            scope: self.scope,
            depth: self.depth,
            owner: self.owner.clone(),
            timeout: Some(timeout),
            token: Some(self.token.clone()),
            root: Some(self.root.clone()),
        }
    }

    fn is_live(&self, now: u64) -> bool {
        self.expires.is_none_or(|expires| now < expires)
    }
}

/// What a write does to the resource at its path, which decides the locks
/// whose tokens it must submit (RFC 4918 §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Write {
    /// Changes the content or properties of a mapped resource, such as
    /// `PUT` to an existing resource or `PROPPATCH`: the locks covering
    /// the resource.
    Content,
    /// Adds a binding at an unmapped path, such as `PUT` of a new
    /// resource, `MKCOL`, `BIND`, or the destination of `COPY` or `MOVE`
    /// when nothing is there: the locks covering the path and the locks
    /// on the parent collection, whose membership changes (§7.4, §7.5).
    Create,
    /// Removes the binding at the path and with it everything below, such
    /// as `DELETE`, the source of `MOVE`, `UNBIND`, or a destination that
    /// `COPY` or `MOVE` overwrites: the locks covering the resource, the
    /// locks on resources below it, and the locks on the parent
    /// collection.
    Remove,
}

/// Why [`LockTable`] refused a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockError {
    /// The new lock conflicts with the locks whose roots are given: 423
    /// (Locked) with `DAV:no-conflicting-lock` (RFC 4918 §9.10.6).
    Conflict(Vec<String>),
    /// The table holds as many locks as it may.
    Full,
    /// The token is not an absolute URI, or is in use.
    InvalidToken,
    /// The path is not absolute.
    InvalidPath,
    /// Depth `1`, which locks do not have: 400 (Bad Request).
    InvalidDepth,
    /// No live lock has the token: 412 (Precondition Failed) for a
    /// refresh, 409 (Conflict) with `DAV:lock-token-matches-request-uri`
    /// for `UNLOCK` (§9.11.1).
    NoSuchLock,
    /// The lock does not cover the request target: as `NoSuchLock`.
    NotInScope,
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Conflict(_) => "conflicting lock",
            Self::Full => "too many locks",
            Self::InvalidToken => "invalid or duplicate lock token",
            Self::InvalidPath => "lock path is not absolute",
            Self::InvalidDepth => "lock depth must be 0 or infinity",
            Self::NoSuchLock => "no such lock",
            Self::NotInScope => "request target is not in the scope of the lock",
        })
    }
}

impl core::error::Error for LockError {}

/// The write locks a server granted.
#[derive(Clone, Debug, Default)]
pub struct LockTable {
    locks: BTreeMap<String, Lock>,
    /// Tokens by the key of their root.
    by_root: BTreeMap<String, Vec<String>>,
    /// Expiry times and tokens, earliest first.
    deadlines: BTreeSet<(u64, String)>,
    max_locks: usize,
}

impl LockTable {
    /// An empty table that holds at most `max_locks` locks.
    pub fn new(max_locks: usize) -> Self {
        Self {
            max_locks,
            ..Self::default()
        }
    }

    /// The number of locks, expired ones included until a method that
    /// takes the time removes them.
    pub fn len(&self) -> usize {
        self.locks.len()
    }

    /// Whether the table holds no locks.
    pub fn is_empty(&self) -> bool {
        self.locks.is_empty()
    }

    /// The live lock with `token`.
    pub fn get(&self, token: &str, now: u64) -> Option<&Lock> {
        self.locks.get(token).filter(|lock| lock.is_live(now))
    }

    /// Removes the locks that have expired by `now`.
    pub fn expire(&mut self, now: u64) {
        while let Some((expires, _)) = self.deadlines.first()
            && *expires <= now
        {
            if let Some((_, token)) = self.deadlines.pop_first() {
                self.remove(&token);
            }
        }
    }

    /// Creates a lock (RFC 4918 §9.10.3), unless it conflicts with
    /// another: an exclusive lock conflicts with any other lock on the
    /// resources it covers, a shared lock with exclusive ones. A lock
    /// with depth infinity also covers the resources below its root.
    pub fn lock(&mut self, new: NewLock, now: u64) -> Result<&Lock, LockError> {
        self.expire(now);
        if !is_absolute_uri(new.token.as_bytes()) || self.locks.contains_key(&new.token) {
            return Err(LockError::InvalidToken);
        }
        if !new.root.starts_with('/') {
            return Err(LockError::InvalidPath);
        }
        if new.depth == Depth::One {
            return Err(LockError::InvalidDepth);
        }
        let mut conflicts: Vec<&Lock> = self.covering(&new.root, now).collect();
        if new.depth == Depth::Infinity {
            conflicts.extend(self.below(&new.root, now));
        }
        conflicts
            .retain(|lock| new.scope == LockScope::Exclusive || lock.scope == LockScope::Exclusive);
        if !conflicts.is_empty() {
            let mut roots: Vec<String> = conflicts.iter().map(|l| l.root.clone()).collect();
            roots.sort();
            roots.dedup();
            return Err(LockError::Conflict(roots));
        }
        if self.locks.len() >= self.max_locks {
            return Err(LockError::Full);
        }
        let expires = expiry(new.timeout, now);
        let token = new.token.clone();
        self.by_root
            .entry(String::from(key(&new.root)))
            .or_default()
            .push(token.clone());
        if let Some(expires) = expires {
            self.deadlines.insert((expires, token.clone()));
        }
        let lock = Lock {
            token: new.token,
            root: new.root,
            scope: new.scope,
            depth: new.depth,
            owner: new.owner,
            timeout: new.timeout,
            expires,
        };
        Ok(self.locks.entry(token).or_insert(lock))
    }

    /// Refreshes the lock with `token`, which must cover `path`, the
    /// request target, with a new granted timeout (RFC 4918 §9.10.2).
    pub fn refresh(
        &mut self,
        token: &str,
        path: &str,
        timeout: Timeout,
        now: u64,
    ) -> Result<&Lock, LockError> {
        self.expire(now);
        let lock = self.locks.get_mut(token).ok_or(LockError::NoSuchLock)?;
        if !lock.covers(path) {
            return Err(LockError::NotInScope);
        }
        if let Some(old) = lock.expires {
            self.deadlines.remove(&(old, String::from(token)));
        }
        lock.timeout = timeout;
        lock.expires = expiry(timeout, now);
        if let Some(expires) = lock.expires {
            self.deadlines.insert((expires, String::from(token)));
        }
        Ok(lock)
    }

    /// Removes the lock with `token`, which must cover `path`, the request
    /// target (RFC 4918 §9.11), and returns it.
    pub fn unlock(&mut self, token: &str, path: &str, now: u64) -> Result<Lock, LockError> {
        self.expire(now);
        let lock = self.locks.get(token).ok_or(LockError::NoSuchLock)?;
        if !lock.covers(path) {
            return Err(LockError::NotInScope);
        }
        self.remove(token).ok_or(LockError::NoSuchLock)
    }

    /// Removes the locks whose roots are `path` or below it, as a server
    /// does once it deleted or moved away the resources there, and
    /// returns them. Locks on the parents are kept.
    pub fn remove_tree(&mut self, path: &str) -> Vec<Lock> {
        let mut tokens: Vec<String> = self
            .by_root
            .get(key(path))
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        tokens.extend(self.below_keys(path).flat_map(|(_, t)| t.iter().cloned()));
        tokens.into_iter().filter_map(|t| self.remove(&t)).collect()
    }

    /// The live locks that cover the resource at `path`, from the
    /// outermost root in: the locks `DAV:lockdiscovery` reports.
    pub fn covering<'a, 'p>(
        &'a self,
        path: &'p str,
        now: u64,
    ) -> impl Iterator<Item = &'a Lock> + use<'a, 'p> {
        let path_key = key(path);
        ancestors(path_key).flat_map(move |ancestor| {
            self.locks_at(ancestor).filter(move |lock| {
                lock.is_live(now) && (ancestor == path_key || lock.depth == Depth::Infinity)
            })
        })
    }

    /// Whether `token` is the token of a live lock that covers `path`: a
    /// state token of the resource for the `If` header (RFC 4918 §10.4.4).
    pub fn has_token(&self, path: &str, token: &str, now: u64) -> bool {
        self.get(token, now).is_some_and(|lock| lock.covers(path))
    }

    /// Checks that a write to `path` submits the tokens of the locks it
    /// needs (RFC 4918 §7): `submitted` says whether the request submitted
    /// a lock's token, for example in its `If` header, and may also check
    /// that the request comes from the lock's creator (§6.4). Returns the
    /// locks whose tokens are missing, which a server reports with 423
    /// (Locked) and `DAV:lock-token-submitted` listing their roots.
    pub fn check_write<'a>(
        &'a self,
        path: &str,
        write: Write,
        now: u64,
        mut submitted: impl FnMut(&Lock) -> bool,
    ) -> Result<(), Vec<&'a Lock>> {
        let mut needed: Vec<&Lock> = self.covering(path, now).collect();
        if write != Write::Content
            && let Some(parent) = parent(key(path))
        {
            needed.extend(self.covering(parent, now));
        }
        if write == Write::Remove {
            needed.extend(self.below(path, now));
        }
        needed.sort_by(|a, b| a.token.cmp(&b.token));
        needed.dedup_by(|a, b| a.token == b.token);
        needed.retain(|lock| !submitted(lock));
        if needed.is_empty() {
            Ok(())
        } else {
            Err(needed)
        }
    }

    fn locks_at<'a>(&'a self, root_key: &str) -> impl Iterator<Item = &'a Lock> {
        self.by_root
            .get(root_key)
            .into_iter()
            .flatten()
            .filter_map(|token| self.locks.get(token))
    }

    /// The entries of `by_root` strictly below `path`.
    fn below_keys<'a>(
        &'a self,
        path: &str,
    ) -> impl Iterator<Item = (&'a String, &'a Vec<String>)> + use<'a> {
        let prefix = alloc::format!("{}/", key(path));
        self.by_root
            .range(prefix.clone()..)
            .take_while(move |(k, _)| k.starts_with(&prefix))
    }

    /// The live locks whose roots are strictly below `path`.
    fn below<'a>(&'a self, path: &str, now: u64) -> impl Iterator<Item = &'a Lock> + use<'a> {
        self.below_keys(path)
            .flat_map(|(_, tokens)| tokens.iter().filter_map(|t| self.locks.get(t)))
            .filter(move |lock| lock.is_live(now))
    }

    fn remove(&mut self, token: &str) -> Option<Lock> {
        let lock = self.locks.remove(token)?;
        let root_key = key(&lock.root);
        if let Some(tokens) = self.by_root.get_mut(root_key) {
            tokens.retain(|t| t != token);
            if tokens.is_empty() {
                self.by_root.remove(root_key);
            }
        }
        if let Some(expires) = lock.expires {
            self.deadlines.remove(&(expires, String::from(token)));
        }
        Some(lock)
    }
}

fn expiry(timeout: Timeout, now: u64) -> Option<u64> {
    match timeout {
        Timeout::Seconds(seconds) => Some(now.saturating_add(u64::from(seconds))),
        Timeout::Infinite => None,
    }
}

/// `path` without trailing `/`, so that the root is `""`.
fn key(path: &str) -> &str {
    path.trim_end_matches('/')
}

/// Whether the key `path` is strictly below the key `root`.
fn is_below(path: &str, root: &str) -> bool {
    path.len() > root.len() && path.starts_with(root) && path.as_bytes()[root.len()] == b'/'
}

/// The key of the parent of the key `path`, if it has one.
fn parent(path: &str) -> Option<&str> {
    path.rfind('/').map(|slash| &path[..slash])
}

/// The keys from the root to `path`, `path` included.
fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    let slashes = path
        .match_indices('/')
        .map(|(i, _)| &path[..i])
        .filter(|ancestor| ancestor.is_empty() || !ancestor.ends_with('/'));
    // The root's key is `""`, which the first `/` gives for other paths.
    let own = path;
    slashes.chain(core::iter::once(own))
}

/// A `urn:uuid:` lock token (RFC 4918 §6.5, RFC 9562) from 16 random
/// bytes, which the caller takes from a cryptographically secure source:
/// a version 4 UUID, whose version and variant bits this sets.
pub fn urn_uuid(mut random: [u8; 16]) -> String {
    random[6] = (random[6] & 0x0f) | 0x40;
    random[8] = (random[8] & 0x3f) | 0x80;
    let mut out = String::from("urn:uuid:");
    for (i, byte) in random.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&alloc::format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests;
