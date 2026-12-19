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
//! longer ones are refused. The whole index is bounded in bytes; the
//! collections least recently indexed or written are forgotten to make
//! room (never the one being indexed), and one that does not fit alone
//! fails the write.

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
    collections: HashMap<DavPath, Indexed>,
    /// The collections by when their index was last made or written,
    /// the least recently first, which make room for others.
    used: BTreeMap<u64, DavPath>,
    clock: u64,
    size: usize,
    max_size: usize,
}

/// The index of one collection.
#[derive(Debug)]
struct Indexed {
    entries: BTreeMap<String, Entry>,
    /// Its key in [`UidIndex::used`].
    used: u64,
    /// Its size, with that of the collection's path.
    size: usize,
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
            used: BTreeMap::new(),
            clock: 0,
            size: 0,
            max_size,
        }
    }

    /// The members of `collection` whose `UID` must be read: those not
    /// known, or changed since.
    pub(super) fn stale<'m>(&self, collection: &DavPath, members: &'m [Member]) -> Vec<&'m Member> {
        let known = self.collections.get(collection).map(|c| &c.entries);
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
            .entries
            .iter()
            .find_map(|(name, entry)| {
                (entry.uid.as_deref() == Some(uid) && !except.contains(&name.as_str()))
                    .then(|| name.clone())
            })
    }

    /// The objects of `collection` that have one of the `UID`s of
    /// `wanted`, by name: their `UID` and name.
    #[cfg(feature = "caldav-scheduling")]
    pub(super) fn named_uids<V>(
        &self,
        collection: &DavPath,
        wanted: &HashMap<String, V>,
    ) -> Vec<(String, String)> {
        let Some(indexed) = self.collections.get(collection) else {
            return Vec::new();
        };
        let entries = indexed.entries.iter();
        entries
            .filter_map(|(name, entry)| {
                let uid = entry.uid.as_ref().filter(|u| wanted.contains_key(*u))?;
                Some((uid.clone(), name.clone()))
            })
            .collect()
    }

    /// How many bytes the index may take.
    #[cfg(feature = "caldav-scheduling")]
    pub(super) fn max_size(&self) -> usize {
        self.max_size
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
        let indexed = self.collections.remove(collection)?;
        self.used.remove(&indexed.used);
        self.size -= indexed.size;
        Some(indexed.entries)
    }

    /// Keeps `entries` as the index of `collection`, which it does not
    /// hold, as the most recently used: the least recently used others
    /// make room, never this one.
    fn insert(
        &mut self,
        collection: &DavPath,
        entries: BTreeMap<String, Entry>,
    ) -> Result<(), Full> {
        let path: usize = collection.segments().iter().map(|s| s.len() + 1).sum();
        let size = size_of(&entries).saturating_add(ENTRY + path);
        if size > self.max_size {
            return Err(Full);
        }
        while self.size + size > self.max_size {
            let Some((_, other)) = self.used.pop_first() else {
                break;
            };
            if let Some(indexed) = self.collections.remove(&other) {
                self.size -= indexed.size;
            }
        }
        self.clock += 1;
        self.used.insert(self.clock, collection.clone());
        self.size += size;
        let indexed = Indexed {
            entries,
            used: self.clock,
            size,
        };
        self.collections.insert(collection.clone(), indexed);
        Ok(())
    }
}

fn size_of(entries: &BTreeMap<String, Entry>) -> usize {
    entries.iter().map(|(name, entry)| entry.size(name)).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_least_recently_used_make_room() {
        let metadata = std::fs::metadata(std::env::current_exe().unwrap()).unwrap();
        let member = |name: &str| Member {
            name: name.to_owned(),
            metadata: metadata.clone(),
        };
        let refresh = |index: &mut UidIndex, collection: &str| {
            let read = Read {
                name: "o".to_owned(),
                uid: Some(format!("uid-{collection}")),
                member: member("o"),
            };
            let collection = DavPath::parse(collection).unwrap();
            index.refresh(&collection, &[member("o")], vec![read])
        };
        let mut sizing = UidIndex::new(usize::MAX);
        refresh(&mut sizing, "/a/").unwrap();
        // Room for two collections of one object.
        let mut index = UidIndex::new(2 * sizing.size);
        refresh(&mut index, "/a/").unwrap();
        refresh(&mut index, "/b/").unwrap();
        // `/a/` used again, so `/b/` makes room for `/c/`.
        refresh(&mut index, "/a/").unwrap();
        refresh(&mut index, "/c/").unwrap();
        let kept = |index: &UidIndex, c: &str| {
            let path = DavPath::parse(c).unwrap();
            index.conflict(&path, &format!("uid-{c}"), &[]).is_some()
        };
        assert!(kept(&index, "/a/") && kept(&index, "/c/") && !kept(&index, "/b/"));
        assert_eq!(index.size, 2 * sizing.size);
        assert_eq!(index.used.len(), 2);
        // One that does not fit alone fails, leaving the others.
        let mut small = UidIndex::new(sizing.size - 1);
        assert!(refresh(&mut small, "/a/").is_err());
        assert_eq!(small.size, 0);
    }
}
