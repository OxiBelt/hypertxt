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
//! lock is reported as written in `DAV:lockroot`. The table protects
//! paths, so it assumes one binding per resource: a server with several
//! bindings of a resource (RFC 5842 §9), or a file system with links,
//! checks the locks of each path that reaches the resource.
//!
//! ```
//! use whitetext_core::webdav::{Depth, LockScope, LockTable, NewLock, Timeout, Write};
//!
//! let mut locks = LockTable::new(100);
//! let lock = NewLock {
//!     token: "urn:uuid:e71d4fae-5dec-22d6-fea5-00a0c91e6be4".into(),
//!     root: "/docs/".into(),
//!     scope: LockScope::Exclusive,
//!     depth: Depth::Infinity,
//!     owner: None,
//!     principal: Some("alice".into()),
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
    /// The authenticated principal that creates the lock, in the server's
    /// own terms. Only the lock creator may use the lock token (RFC 4918
    /// §6.4): the server compares it with the principal of later
    /// requests, and may limit the locks of each principal with
    /// [`LockTable::count_of`].
    pub principal: Option<String>,
    /// The timeout the server grants, which may differ from the one the
    /// client asked for (RFC 4918 §10.7). `Second-0` gives a lock that
    /// has already expired.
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
    /// The principal that created the lock.
    pub principal: Option<String>,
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
/// it must submit a token of (RFC 4918 §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Write {
    /// Changes the content or properties of a mapped resource, such as
    /// `PUT` to an existing resource or `PROPPATCH`: the resource.
    Content,
    /// Adds a binding at an unmapped path, such as `PUT` of a new
    /// resource, `MKCOL`, `LOCK` of an unmapped URL (which creates an
    /// empty resource, §9.10.4), `BIND`, or the destination of `COPY` or
    /// `MOVE` when nothing is there: the path and the parent collection,
    /// whose membership changes (§7.4, §7.5).
    Create,
    /// Removes the binding at the path and with it everything below, such
    /// as `DELETE`, the source of `MOVE`, `UNBIND`, or a destination that
    /// `COPY` or `MOVE` overwrites: the resource, each locked resource
    /// below it, and the parent collection.
    Remove,
}

/// Why [`LockTable`] refused a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockError {
    /// The new lock conflicts with the locks whose roots are given, one
    /// for each locked resource: 423 (Locked) with
    /// `DAV:no-conflicting-lock` (RFC 4918 §9.10.6).
    Conflict(Vec<String>),
    /// The table holds as many locks as it may: 503 (Service
    /// Unavailable).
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

/// The tokens of the locks rooted at one path. Exclusive locks exclude
/// all others on the path, so there is at most one.
#[derive(Clone, Debug, Default)]
struct Root {
    exclusive: Option<String>,
    shared_zero: BTreeSet<String>,
    shared_infinity: BTreeSet<String>,
}

impl Root {
    fn tokens(&self) -> impl Iterator<Item = &String> + Clone {
        self.exclusive
            .iter()
            .chain(&self.shared_zero)
            .chain(&self.shared_infinity)
    }

    fn is_empty(&self) -> bool {
        self.exclusive.is_none() && self.shared_zero.is_empty() && self.shared_infinity.is_empty()
    }
}

/// The write locks a server granted.
///
/// Every operation costs time logarithmic in the number of locks for
/// each segment of its path and each lock it returns or asks about,
/// except where it looks at the resources below a path (a depth infinity
/// lock, a [`Write::Remove`], [`remove_tree`](Self::remove_tree)), which
/// also visits each locked path below once.
#[derive(Clone, Debug)]
pub struct LockTable {
    locks: BTreeMap<String, Lock>,
    /// Tokens by the key of their root.
    by_root: BTreeMap<String, Root>,
    /// Expiry times and tokens, earliest first.
    deadlines: BTreeSet<(u64, String)>,
    /// The number of locks of each principal.
    principals: BTreeMap<String, usize>,
    max_locks: usize,
}

impl LockTable {
    /// An empty table that holds at most `max_locks` locks.
    pub fn new(max_locks: usize) -> Self {
        Self {
            locks: BTreeMap::new(),
            by_root: BTreeMap::new(),
            deadlines: BTreeSet::new(),
            principals: BTreeMap::new(),
            max_locks,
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

    /// The number of locks of `principal`, expired ones included until
    /// they are removed.
    pub fn count_of(&self, principal: &str) -> usize {
        self.principals.get(principal).copied().unwrap_or(0)
    }

    /// The live lock with `token`.
    pub fn get(&self, token: &str, now: u64) -> Option<&Lock> {
        self.locks.get(token).filter(|lock| lock.is_live(now))
    }

    /// Removes the locks that have expired by `now` and returns them.
    /// [`lock`](Self::lock), [`refresh`](Self::refresh) and
    /// [`unlock`](Self::unlock) also remove expired locks.
    pub fn expire(&mut self, now: u64) -> Vec<Lock> {
        let mut expired = Vec::new();
        while let Some((expires, _)) = self.deadlines.first()
            && *expires <= now
        {
            if let Some((_, token)) = self.deadlines.pop_first()
                && let Some(lock) = self.remove(&token)
            {
                expired.push(lock);
            }
        }
        expired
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
        let conflicts = self.conflicts(&new);
        if !conflicts.is_empty() {
            return Err(LockError::Conflict(conflicts));
        }
        if self.locks.len() >= self.max_locks {
            return Err(LockError::Full);
        }
        let expires = expiry(new.timeout, now);
        let token = new.token.clone();
        let root = self
            .by_root
            .entry(String::from(key(&new.root)))
            .or_default();
        match (new.scope, new.depth) {
            (LockScope::Exclusive, _) => root.exclusive = Some(token.clone()),
            (LockScope::Shared, Depth::Infinity) => {
                root.shared_infinity.insert(token.clone());
            }
            (LockScope::Shared, _) => {
                root.shared_zero.insert(token.clone());
            }
        }
        if let Some(expires) = expires {
            self.deadlines.insert((expires, token.clone()));
        }
        if let Some(principal) = &new.principal {
            *self.principals.entry(principal.clone()).or_default() += 1;
        }
        let lock = Lock {
            token: new.token,
            root: new.root,
            scope: new.scope,
            depth: new.depth,
            owner: new.owner,
            principal: new.principal,
            timeout: new.timeout,
            expires,
        };
        Ok(self.locks.entry(token).or_insert(lock))
    }

    /// The roots of the live locks `new` conflicts with, one for each
    /// locked path.
    fn conflicts(&self, new: &NewLock) -> Vec<String> {
        let new_key = key(&new.root);
        let exclusive = new.scope == LockScope::Exclusive;
        // A path conflicts if it holds an exclusive lock, or any lock when
        // `new` is exclusive; `deep` says whether only locks of depth
        // infinity count, as for the paths above the new root.
        let conflicting = |root: &Root, deep: bool| -> Option<String> {
            let exclusive_lock = root
                .exclusive
                .iter()
                .filter_map(|t| self.locks.get(t))
                .find(|lock| !deep || lock.depth == Depth::Infinity);
            let shared = (!deep)
                .then(|| root.shared_zero.iter().next())
                .flatten()
                .into_iter()
                .chain(root.shared_infinity.iter().next())
                .filter(|_| exclusive);
            exclusive_lock.map(|lock| lock.root.clone()).or_else(|| {
                shared
                    .filter_map(|t| self.locks.get(t))
                    .map(|l| l.root.clone())
                    .next()
            })
        };
        let mut roots = Vec::new();
        for ancestor in ancestors(new_key) {
            if let Some(root) = self.by_root.get(ancestor)
                && let Some(conflict) = conflicting(root, ancestor != new_key)
            {
                roots.push(conflict);
            }
        }
        if new.depth == Depth::Infinity {
            for (_, root) in self.below_keys(&new.root) {
                if let Some(conflict) = conflicting(root, false) {
                    roots.push(conflict);
                }
            }
        }
        roots
    }

    /// Refreshes the lock with `token`, which must cover `path`, the
    /// request target, with a new granted timeout (RFC 4918 §9.10.2).
    /// The server checks first that the request comes from the lock's
    /// principal.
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
    /// target (RFC 4918 §9.11), and returns it. The server checks first
    /// that the request comes from the lock's principal, or from one
    /// allowed to remove others' locks.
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
    /// returns them, expired ones included. Locks on the parents are
    /// kept.
    pub fn remove_tree(&mut self, path: &str) -> Vec<Lock> {
        let mut tokens: Vec<String> = self
            .by_root
            .get(key(path))
            .into_iter()
            .flat_map(Root::tokens)
            .cloned()
            .collect();
        tokens.extend(self.below_keys(path).flat_map(|(_, r)| r.tokens().cloned()));
        tokens.into_iter().filter_map(|t| self.remove(&t)).collect()
    }

    /// The live locks that cover the resource at `path`, from the
    /// outermost root in: the locks `DAV:lockdiscovery` reports.
    pub fn covering<'a, 'p>(
        &'a self,
        path: &'p str,
        now: u64,
    ) -> impl Iterator<Item = &'a Lock> + Clone + use<'a, 'p> {
        let path_key = key(path);
        ancestors(path_key).flat_map(move |ancestor| {
            let root = self.by_root.get(ancestor);
            let own = ancestor == path_key;
            root.into_iter()
                .flat_map(move |root| {
                    let zero = own.then_some(&root.shared_zero).into_iter().flatten();
                    root.exclusive
                        .iter()
                        .chain(zero)
                        .chain(&root.shared_infinity)
                })
                .filter_map(|token| self.locks.get(token))
                .filter(move |lock| lock.is_live(now) && (own || lock.depth == Depth::Infinity))
        })
    }

    /// Whether `token` is the token of a live lock that covers `path`: a
    /// state token of the resource for the `If` header (RFC 4918 §10.4.4).
    pub fn has_token(&self, path: &str, token: &str, now: u64) -> bool {
        self.get(token, now).is_some_and(|lock| lock.covers(path))
    }

    /// Checks that a write to `path` submits a lock token for each locked
    /// resource it changes (RFC 4918 §7): `submitted` says whether the
    /// request submitted a lock's token, for example in its `If` header,
    /// from the lock's principal (§6.4). A resource covered by several
    /// shared locks needs one of their tokens.
    ///
    /// A [`Write::Remove`] also removes the members of the resource. The
    /// table does not know which members exist, so it takes the resource
    /// to have some: a lock of depth infinity on it or above it needs a
    /// token, as does each lock rooted below it (§7.4, §9.6.1).
    ///
    /// Returns the locks of the resources that lack a token, which a
    /// server reports with 423 (Locked) and `DAV:lock-token-submitted`
    /// listing their roots. The check stops looking at a resource's locks
    /// at the first submitted token.
    pub fn check_write<'a>(
        &'a self,
        path: &str,
        write: Write,
        now: u64,
        mut submitted: impl FnMut(&Lock) -> bool,
    ) -> Result<(), Vec<&'a Lock>> {
        let path_key = key(path);
        let mut missing = BTreeSet::new();
        require(self.covering(path_key, now), &mut submitted, &mut missing);
        if write != Write::Content
            && let Some(parent) = parent(path_key)
        {
            require(self.covering(parent, now), &mut submitted, &mut missing);
        }
        if write == Write::Remove {
            // The locks of depth infinity on the resource or above cover
            // every member; one token for them covers all members.
            let inherited = self
                .covering(path_key, now)
                .filter(|lock| lock.depth == Depth::Infinity);
            let inherited_submitted = inherited.clone().next().is_some()
                && require(inherited, &mut submitted, &mut missing);
            // Whether the depth infinity locks rooted at a path below have
            // a submitted token, by path, worked out once.
            let mut deep_submitted: BTreeMap<&str, bool> = BTreeMap::new();
            let mut deep = |at: &'a str, submitted: &mut dyn FnMut(&Lock) -> bool| {
                *deep_submitted.entry(at).or_insert_with(|| {
                    self.locks_at(at)
                        .filter(|lock| lock.is_live(now) && lock.depth == Depth::Infinity)
                        .any(&mut *submitted)
                })
            };
            for (below, _) in self.below_keys(path_key) {
                let own = self.locks_at(below).filter(|lock| lock.is_live(now));
                if inherited_submitted || own.clone().next().is_none() {
                    continue;
                }
                // A token of a depth infinity lock between the resource
                // and this path covers this path and its members.
                let covered = ancestors(below)
                    .filter(|ancestor| *ancestor != below && is_below(ancestor, path_key))
                    .any(|ancestor| deep(ancestor, &mut submitted));
                if covered {
                    continue;
                }
                // This path, then its members, which only its own depth
                // infinity locks cover besides those above.
                require(own, &mut submitted, &mut missing);
                let own_deep = self
                    .locks_at(below)
                    .filter(|lock| lock.is_live(now) && lock.depth == Depth::Infinity);
                if own_deep.clone().next().is_some() && !deep(below, &mut submitted) {
                    missing.extend(own_deep.map(|lock| lock.token.as_str()));
                }
            }
        }
        if missing.is_empty() {
            Ok(())
        } else {
            Err(missing
                .into_iter()
                .filter_map(|t| self.locks.get(t))
                .collect())
        }
    }

    fn locks_at<'a>(&'a self, root_key: &str) -> impl Iterator<Item = &'a Lock> + Clone + use<'a> {
        self.by_root
            .get(root_key)
            .into_iter()
            .flat_map(Root::tokens)
            .filter_map(|token| self.locks.get(token))
    }

    /// The entries of `by_root` strictly below `path`.
    fn below_keys<'a>(
        &'a self,
        path: &str,
    ) -> impl Iterator<Item = (&'a String, &'a Root)> + use<'a> {
        let prefix = alloc::format!("{}/", key(path));
        self.by_root
            .range(prefix.clone()..)
            .take_while(move |(k, _)| k.starts_with(&prefix))
    }

    fn remove(&mut self, token: &str) -> Option<Lock> {
        let lock = self.locks.remove(token)?;
        let root_key = key(&lock.root);
        if let Some(root) = self.by_root.get_mut(root_key) {
            if root.exclusive.as_deref() == Some(token) {
                root.exclusive = None;
            }
            root.shared_zero.remove(token);
            root.shared_infinity.remove(token);
            if root.is_empty() {
                self.by_root.remove(root_key);
            }
        }
        if let Some(expires) = lock.expires {
            self.deadlines.remove(&(expires, String::from(token)));
        }
        if let Some(principal) = &lock.principal
            && let Some(count) = self.principals.get_mut(principal)
        {
            *count -= 1;
            if *count == 0 {
                self.principals.remove(principal);
            }
        }
        Some(lock)
    }
}

/// Whether one of `locks` was submitted, or there are none; otherwise
/// adds their tokens to `missing`.
fn require<'a>(
    locks: impl Iterator<Item = &'a Lock> + Clone,
    submitted: &mut impl FnMut(&Lock) -> bool,
    missing: &mut BTreeSet<&'a str>,
) -> bool {
    let mut any = false;
    for lock in locks.clone() {
        if submitted(lock) {
            return true;
        }
        any = true;
    }
    missing.extend(locks.map(|lock| lock.token.as_str()));
    !any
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

/// Whether the key `path` is strictly below the key `root`. Every path
/// but the root is below the root, even one that does not start with
/// `/`, so that locks on the root also protect malformed paths.
fn is_below(path: &str, root: &str) -> bool {
    if root.is_empty() {
        return !path.is_empty();
    }
    path.len() > root.len() && path.starts_with(root) && path.as_bytes()[root.len()] == b'/'
}

/// The key of the parent of the key `path`, if it has one: the root for
/// a path without another `/`.
fn parent(path: &str) -> Option<&str> {
    match path.rfind('/') {
        Some(slash) => Some(&path[..slash]),
        None => (!path.is_empty()).then_some(""),
    }
}

/// The keys from the root to `path`, `path` included. The root comes
/// first even for a path that does not start with `/`.
fn ancestors(path: &str) -> impl Iterator<Item = &str> + Clone {
    let inner = path
        .match_indices('/')
        .map(|(i, _)| &path[..i])
        .filter(|ancestor| !ancestor.is_empty() && !ancestor.ends_with('/'));
    let own = (!path.is_empty()).then_some(path);
    core::iter::once("").chain(inner).chain(own)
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
