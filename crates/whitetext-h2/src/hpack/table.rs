//! The static and dynamic tables (RFC 7541 §2.3, §4, Appendix A).

use std::collections::VecDeque;

/// The overhead RFC 7541 §4.1 adds to the length of each entry.
pub(super) const ENTRY_OVERHEAD: usize = 32;

/// The static table of RFC 7541 Appendix A; index 1 is the first entry.
pub(super) const STATIC_TABLE: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

/// The size RFC 7541 §4.1 counts for an entry.
pub(super) fn entry_size(name: &[u8], value: &[u8]) -> usize {
    name.len()
        .saturating_add(value.len())
        .saturating_add(ENTRY_OVERHEAD)
}

/// A dynamic table: entries newest first, evicted from the oldest end to
/// keep their total size within the maximum size.
#[derive(Debug, Default)]
pub(super) struct DynamicTable {
    entries: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    max_size: usize,
}

impl DynamicTable {
    pub(super) fn new(max_size: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            max_size,
        }
    }

    pub(super) fn max_size(&self) -> usize {
        self.max_size
    }

    #[cfg(test)]
    pub(super) fn size(&self) -> usize {
        self.size
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Changes the maximum size, evicting entries as needed (RFC 7541
    /// §4.3).
    pub(super) fn set_max_size(&mut self, max_size: usize) {
        self.max_size = max_size;
        self.evict_to(max_size);
    }

    fn evict_to(&mut self, limit: usize) {
        while self.size > limit {
            match self.entries.pop_back() {
                Some((n, v)) => self.size -= entry_size(&n, &v),
                None => {
                    self.size = 0;
                    break;
                }
            }
        }
    }

    /// Adds an entry, evicting older ones. An entry larger than the
    /// maximum size empties the table and is not added (RFC 7541 §4.4).
    pub(super) fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let size = entry_size(&name, &value);
        if size > self.max_size {
            self.entries.clear();
            self.size = 0;
            return;
        }
        self.evict_to(self.max_size - size);
        self.size += size;
        self.entries.push_front((name, value));
    }

    /// The entry at a 0-based position, newest first.
    pub(super) fn get(&self, pos: usize) -> Option<(&[u8], &[u8])> {
        self.entries
            .get(pos)
            .map(|(n, v)| (n.as_slice(), v.as_slice()))
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.entries
            .iter()
            .map(|(n, v)| (n.as_slice(), v.as_slice()))
    }
}

/// What a table lookup found for a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Match {
    /// An entry with the same name and value.
    Full(usize),
    /// An entry with the same name.
    Name(usize),
    None,
}

/// Looks `name` and `value` up in the static table, then the dynamic one,
/// and returns the best HPACK index.
pub(super) fn lookup(dynamic: &DynamicTable, name: &[u8], value: &[u8]) -> Match {
    let mut name_match = None;
    for (i, (n, v)) in STATIC_TABLE.iter().enumerate() {
        if *n == name {
            if *v == value {
                return Match::Full(i + 1);
            }
            name_match.get_or_insert(i + 1);
        }
    }
    for (i, (n, v)) in dynamic.iter().enumerate() {
        if n == name {
            let index = STATIC_TABLE.len() + 1 + i;
            if v == value {
                return Match::Full(index);
            }
            name_match.get_or_insert(index);
        }
    }
    name_match.map_or(Match::None, Match::Name)
}

/// The entry of an HPACK index (1-based, static table first).
pub(super) fn get(dynamic: &DynamicTable, index: usize) -> Option<(&[u8], &[u8])> {
    match index {
        0 => None,
        1..=61 => STATIC_TABLE.get(index - 1).map(|&(n, v)| (n, v)),
        _ => dynamic.get(index - STATIC_TABLE.len() - 1),
    }
}
