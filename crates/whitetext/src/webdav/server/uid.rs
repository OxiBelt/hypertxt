//! The `UID`s of the objects of calendar and address book collections,
//! which a write checks for the `no-uid-conflict` precondition (RFC 4791
//! §5.3.2.1, RFC 6352 §6.3.2.1).
//!
//! The index of a collection is built when a write first needs it, from
//! the objects themselves, and kept up to date from their length and
//! modification time, which each check compares with a listing of the
//! collection: an object changed by other means than the server is read
//! again. The whole index is bounded in bytes; collections are forgotten
//! to make room, and one that does not fit alone fails the write.

use std::collections::{BTreeMap, HashMap};
use std::time::SystemTime;

use super::files::Member;
use super::path::DavPath;

/// The overhead of an entry besides its texts, counted in its size.
const ENTRY: usize = 64;

/// What is known of an object.
#[derive(Clone, Debug)]
struct Entry {
    /// Its `UID`, `None` if it has none or cannot be read.
    uid: Option<String>,
    len: u64,
    modified: Option<SystemTime>,
}

impl Entry {
    fn size(&self, name: &str) -> usize {
        ENTRY + name.len() + self.uid.as_ref().map_or(0, String::len)
    }

    fn is_current(&self, member: &Member) -> bool {
        self.len == member.metadata.len() && self.modified == member.metadata.modified().ok()
    }
}

/// The `UID` index of every typed collection the server wrote into.
#[derive(Debug)]
pub(super) struct UidIndex {
    collections: HashMap<DavPath, BTreeMap<String, Entry>>,
    size: usize,
    max_size: usize,
}

/// An object read for the index: its name, `UID` and file state.
pub(super) struct Read {
    pub(super) name: String,
    pub(super) uid: Option<String>,
    pub(super) member: Member,
}

/// The index of a collection did not fit.
#[derive(Debug)]
pub(super) struct Full;

impl UidIndex {
    pub(super) fn new(max_size: usize) -> Self {
        Self {
            collections: HashMap::new(),
            size: 0,
            max_size,
        }
    }

    /// The members of `collection` whose `UID` must be read: those not
    /// known, or changed since.
    pub(super) fn stale<'m>(&self, collection: &DavPath, members: &'m [Member]) -> Vec<&'m Member> {
        let known = self.collections.get(collection);
        members
            .iter()
            .filter(|m| m.metadata.is_file())
            .filter(|m| {
                !known
                    .and_then(|entries| entries.get(&m.name))
                    .is_some_and(|entry| entry.is_current(m))
            })
            .collect()
    }

    /// Makes the index of `collection` that of `members`, with the
    /// objects in `read` read again; forgets other collections to make
    /// room.
    pub(super) fn refresh(
        &mut self,
        collection: &DavPath,
        members: &[Member],
        read: Vec<Read>,
    ) -> Result<(), Full> {
        let old = self.remove(collection).unwrap_or_default();
        let mut read: BTreeMap<String, Read> =
            read.into_iter().map(|r| (r.name.clone(), r)).collect();
        let mut entries = BTreeMap::new();
        for member in members.iter().filter(|m| m.metadata.is_file()) {
            let entry = match read.remove(&member.name) {
                Some(fresh) => Entry {
                    uid: fresh.uid,
                    len: fresh.member.metadata.len(),
                    modified: fresh.member.metadata.modified().ok(),
                },
                None => match old.get(&member.name) {
                    Some(entry) => entry.clone(),
                    None => continue,
                },
            };
            entries.insert(member.name.clone(), entry);
        }
        self.insert(collection, entries)
    }

    /// The object of `collection` other than those named in `except`
    /// that has `uid`, if any.
    pub(super) fn conflict(
        &self,
        collection: &DavPath,
        uid: &str,
        except: &[&str],
    ) -> Option<String> {
        self.collections
            .get(collection)?
            .iter()
            .find_map(|(name, entry)| {
                (entry.uid.as_deref() == Some(uid) && !except.contains(&name.as_str()))
                    .then(|| name.clone())
            })
    }

    /// Records the object `name` of `collection` as just written, if the
    /// collection's index is kept.
    pub(super) fn written(
        &mut self,
        collection: &DavPath,
        name: &str,
        uid: Option<String>,
        member: &Member,
    ) {
        let Some(mut entries) = self.remove(collection) else {
            return;
        };
        entries.insert(
            name.to_owned(),
            Entry {
                uid,
                len: member.metadata.len(),
                modified: member.metadata.modified().ok(),
            },
        );
        // Without room the collection is read again next time.
        let _ = self.insert(collection, entries);
    }

    fn remove(&mut self, collection: &DavPath) -> Option<BTreeMap<String, Entry>> {
        let entries = self.collections.remove(collection)?;
        self.size -= size_of(&entries);
        Some(entries)
    }

    fn insert(
        &mut self,
        collection: &DavPath,
        entries: BTreeMap<String, Entry>,
    ) -> Result<(), Full> {
        let size = size_of(&entries);
        if size > self.max_size {
            return Err(Full);
        }
        while self.size + size > self.max_size {
            let Some(other) = self.collections.keys().next().cloned() else {
                break;
            };
            self.remove(&other);
        }
        self.size += size;
        self.collections.insert(collection.clone(), entries);
        Ok(())
    }
}

fn size_of(entries: &BTreeMap<String, Entry>) -> usize {
    entries.iter().map(|(name, entry)| entry.size(name)).sum()
}
