//! The HPACK encoder (RFC 7541 §3, §6).

use super::FieldRef;
use super::primitive::{encode_int, encode_string};
use super::table::{self, DynamicTable, Match, entry_size};

/// Fields whose values change with nearly every message: indexing them
/// would only evict entries that could be reused.
const NOT_INDEXED: &[&[u8]] = &[
    b":path",
    b"age",
    b"content-length",
    b"content-range",
    b"date",
    b"etag",
    b"expires",
    b"if-modified-since",
    b"if-none-match",
    b"last-modified",
    b"location",
    b"range",
    b"retry-after",
];

/// Fields that are always sent as never-indexed literals (RFC 7541 §7.1.3):
/// credentials, which a compression oracle could otherwise guess.
const NEVER_INDEXED: &[&[u8]] = &[b"authorization", b"proxy-authorization"];

/// Cookies shorter than this are never indexed: RFC 7541 §7.1.3 notes that
/// short values are the easiest to guess.
const SHORT_COOKIE: usize = 20;

/// Encodes field blocks with one encoding context, the sending side of one
/// direction of a connection (RFC 7541 §2.2).
///
/// Every block encoded must be sent, in the order it was encoded: the
/// peer's decoder replays the same table changes. Check that a block can be
/// sent (stream state, frame encoding) before encoding it.
#[derive(Debug)]
pub struct Encoder {
    table: DynamicTable,
    /// The most this encoder lets its table use, whatever the peer allows.
    limit: usize,
    /// Size updates owed at the start of the next block: the smallest
    /// size since the last block, then the final one.
    pending: Option<(usize, usize)>,
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new(crate::frame::DEFAULT_HEADER_TABLE_SIZE as usize)
    }
}

impl Encoder {
    /// An encoder whose dynamic table uses at most `limit` octets, and
    /// starts at the protocol's initial size (4,096) or `limit` if smaller.
    /// The peer chooses the table size up to `limit`, so `limit` bounds the
    /// memory the table keeps and the cost of looking a field up in it; a
    /// few tens of kilobytes at most is reasonable.
    pub fn new(limit: usize) -> Self {
        let initial = crate::frame::DEFAULT_HEADER_TABLE_SIZE as usize;
        let mut encoder = Self {
            table: DynamicTable::new(initial),
            limit,
            pending: None,
        };
        if limit < initial {
            encoder.resize(limit);
        }
        encoder
    }

    /// Applies the peer's `SETTINGS_HEADER_TABLE_SIZE`. The table takes the
    /// smaller of it and this encoder's limit, and the next block starts
    /// with the size updates the change calls for (RFC 7541 §4.2).
    pub fn set_peer_max_table_size(&mut self, peer_max: usize) {
        self.resize(peer_max.min(self.limit));
    }

    fn resize(&mut self, size: usize) {
        if size == self.table.max_size() && self.pending.is_none() {
            return;
        }
        let min = self.pending.map_or(size, |(min, _)| min.min(size));
        self.pending = Some((min, size));
        self.table.set_max_size(size);
    }

    /// Appends the field block of `fields`, in order.
    ///
    /// The caller provides valid field names (lowercase for HTTP/2) and
    /// values; the encoder does not check them. Fields marked sensitive,
    /// `authorization`, `proxy-authorization` and short `cookie` values are
    /// never indexed (RFC 7541 §7.1.3).
    pub fn encode<'a, I>(&mut self, fields: I, out: &mut Vec<u8>)
    where
        I: IntoIterator<Item = FieldRef<'a>>,
    {
        if let Some((min, size)) = self.pending.take() {
            if min < size {
                encode_int(out, 0x20, 5, min);
            }
            encode_int(out, 0x20, 5, size);
        }
        for field in fields {
            self.encode_field(field, out);
        }
    }

    fn encode_field(&mut self, field: FieldRef<'_>, out: &mut Vec<u8>) {
        let FieldRef { name, value, .. } = field;
        let never = field.sensitive
            || NEVER_INDEXED.iter().any(|n| n.eq_ignore_ascii_case(name))
            || (name.eq_ignore_ascii_case(b"cookie") && value.len() < SHORT_COOKIE);
        let found = table::lookup(&self.table, name, value);
        if let (Match::Full(index), false) = (found, never) {
            encode_int(out, 0x80, 7, index);
            return;
        }
        let name_index = match found {
            Match::Full(i) | Match::Name(i) => i,
            Match::None => 0,
        };
        let index = !never
            && !NOT_INDEXED.contains(&name)
            && entry_size(name, value) <= self.table.max_size() / 4 * 3;
        let (flags, prefix) = if index {
            (0x40, 6)
        } else if never {
            (0x10, 4)
        } else {
            (0x00, 4)
        };
        encode_int(out, flags, prefix, name_index);
        if name_index == 0 {
            encode_string(out, name);
        }
        encode_string(out, value);
        if index {
            self.table.insert(name.to_vec(), value.to_vec());
        }
    }

    #[cfg(test)]
    pub(super) fn table(&self) -> &DynamicTable {
        &self.table
    }
}
