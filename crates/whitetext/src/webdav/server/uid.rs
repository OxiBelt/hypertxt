//! The `UID`s of the objects of calendar and address book collections,
//! which a write checks for the `no-uid-conflict` precondition (RFC 4791
//! §5.3.2.1, RFC 6352 §6.3.2.1).
//!
//! The index of a collection is built when a write first needs it, from
//! the objects themselves, and kept up to date from their length,
//! modification time and, on Unix, inode number, which each check
//! compares with a listing of the collection: an object changed by other
//! means than the server is read again. Building it reads and parses
//! every object of the collection, which writes do before they hold the
//! other writes. A `UID` is at most [`MAX_UID`] bytes long; writes of
//! longer ones are refused. The whole index is bounded in bytes;
//! collections are forgotten to make room, and one that does not fit
//! alone fails the write.

use std::collections::{BTreeMap, HashMap};
use std::fs::Metadata;
use std::time::SystemTime;

use super::files::Member;
use super::path::DavPath;

/// The overhead of an entry besides its texts, counted in its size.
const ENTRY: usize = 64;

/// The longest `UID` the index holds, in bytes. RFC 4791 and RFC 6352 set
/// no limit; this one is far above the identifiers clients make.
pub(super) const MAX_UID: usize = 4096;

/// What is known of an object.
#[derive(Clone, Debug)]
struct Entry {
    /// Its `UID`, `None` if it has none or cannot be read.
    uid: Option<String>,
    len: u64,
    modified: Option<SystemTime>,
    /// The inode number, on Unix, which a new file of the same length
    /// and time does not share with the one it replaced.
    file: Option<u64>,
}

impl Entry {
    fn size(&self, name: &str) -> usize {
        ENTRY + name.len() + self.uid.as_ref().map_or(0, String::len)
    }

    fn new(uid: Option<String>, metadata: &Metadata) -> Self {
        Self {
            uid,
            len: metadata.len(),
            modified: metadata.modified().ok(),
            file: file_number(metadata),
        }
    }

    fn is_current(&self, member: &Member) -> bool {
        let metadata = &member.metadata;
        self.len == metadata.len()
            && self.modified == metadata.modified().ok()
            && self.file == file_number(metadata)
    }
}

/// The inode number of a file, on Unix.
fn file_number(metadata: &Metadata) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(metadata.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        None
    }
}

/// Whether `a` and `b` describe the same state of a file: its length,
/// modification time and, on Unix, inode number.
pub(super) fn same_state(a: &Metadata, b: &Metadata) -> bool {
    a.len() == b.len() && a.modified().ok() == b.modified().ok() && file_number(a) == file_number(b)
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
                Some(fresh) => Entry::new(fresh.uid, &fresh.member.metadata),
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
        entries.insert(name.to_owned(), Entry::new(uid, &member.metadata));
        // Without room the collection is read again next time.
        let _ = self.insert(collection, entries);
    }

    /// Forgets the indexes of `path` and the collections below it, whose
    /// objects a `COPY`, `MOVE` or `DELETE` of a collection replaced.
    pub(super) fn forget_tree(&mut self, path: &DavPath) {
        let below: Vec<DavPath> = self
            .collections
            .keys()
            .filter(|c| c.starts_with(path))
            .cloned()
            .collect();
        for collection in below {
            self.remove(&collection);
        }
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
