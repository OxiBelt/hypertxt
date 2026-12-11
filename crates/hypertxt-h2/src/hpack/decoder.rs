//! The HPACK decoder (RFC 7541 §3, §6).

use super::primitive::{decode_int, decode_string};
use super::table::{self, DynamicTable, entry_size};
use super::{DecodeError, HeaderField};

/// The most dynamic table size updates a field block may start with: RFC
/// 7541 §4.2 needs two (the smallest size since the last block, then the
/// final one).
const MAX_SIZE_UPDATES: usize = 2;

/// Decodes field blocks with one decoding context, the receiving side of
/// one direction of a connection (RFC 7541 §2.2).
///
/// Field blocks must be decoded in the order they arrive on the
/// connection, each one whole (its `HEADERS` or `PUSH_PROMISE` fragment
/// joined with its `CONTINUATION` fragments). After any error other than
/// [`DecodeError::HeaderListTooLarge`] the context is lost and the
/// connection must be closed with `COMPRESSION_ERROR` (RFC 9113 §4.3).
#[derive(Debug)]
pub struct Decoder {
    table: DynamicTable,
    /// The `SETTINGS_HEADER_TABLE_SIZE` in effect: the largest size a
    /// dynamic table size update may set.
    max_allowed: usize,
    /// Whether the next block must start with a size update, because the
    /// allowed size dropped below the table's maximum size.
    update_required: bool,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    /// A decoder at the protocol's initial table size (4,096 octets),
    /// which the peer's encoder uses until it acknowledges another
    /// `SETTINGS_HEADER_TABLE_SIZE`; apply that one with
    /// [`set_max_table_size`](Self::set_max_table_size) when the
    /// acknowledgement arrives.
    pub fn new() -> Self {
        let max_size = crate::frame::DEFAULT_HEADER_TABLE_SIZE as usize;
        Self {
            table: DynamicTable::new(max_size),
            max_allowed: max_size,
            update_required: false,
        }
    }

    /// Applies a new `SETTINGS_HEADER_TABLE_SIZE` of this endpoint, once
    /// the peer has acknowledged it (RFC 9113 §4.3.1). Each octet of a
    /// block can make the decoder copy up to a table entry, so the size
    /// also bounds the work per octet. If it is smaller than the current
    /// table maximum, the next field block must start with a dynamic table
    /// size update that brings the table within it (RFC 7541 §4.2).
    pub fn set_max_table_size(&mut self, max_size: usize) {
        self.max_allowed = max_size;
        if max_size < self.table.max_size() {
            self.update_required = true;
        }
    }

    /// The largest table size the peer may set.
    pub fn max_table_size(&self) -> usize {
        self.max_allowed
    }

    /// Decodes a whole field block.
    ///
    /// `max_header_list_size` bounds the decoded fields as
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` counts them (name and value lengths
    /// plus 32 octets per field). A block over it is still decoded to the
    /// end, keeping the context in step, but its fields are dropped as they
    /// pass the limit and the call returns
    /// [`DecodeError::HeaderListTooLarge`], after which the connection can
    /// go on. Pass a finite limit even if none was advertised to the peer:
    /// one-octet references to a large entry would otherwise expand a block
    /// about a hundredfold.
    ///
    /// The caller also bounds the size of `block` (the fragments of one
    /// `HEADERS` or `PUSH_PROMISE` and its `CONTINUATION` frames), since
    /// literals that are indexed must be copied into the table whatever
    /// the limit.
    pub fn decode(
        &mut self,
        block: &[u8],
        max_header_list_size: usize,
    ) -> Result<Vec<HeaderField>, DecodeError> {
        let mut fields = Vec::new();
        let mut list_size: usize = 0;
        let mut too_large = false;
        let mut size_updates = 0;
        let mut seen_field = false;
        let mut pos = 0;
        let mut name = Vec::new();
        let mut value = Vec::new();

        while let Some(rest) = block.get(pos..).filter(|r| !r.is_empty()) {
            let first = rest[0];
            if first & 0xe0 == 0x20 {
                // Dynamic table size update (§6.3): only before the first
                // field, at most twice.
                if seen_field {
                    return Err(DecodeError::LateSizeUpdate);
                }
                size_updates += 1;
                if size_updates > MAX_SIZE_UPDATES {
                    return Err(DecodeError::TooManySizeUpdates);
                }
                let (size, n) = decode_int(rest, 5)?;
                if size > self.max_allowed {
                    return Err(DecodeError::InvalidTableSize);
                }
                self.table.set_max_size(size);
                self.update_required = false;
                pos += n;
                continue;
            }
            if self.update_required {
                return Err(DecodeError::MissingSizeUpdate);
            }
            seen_field = true;

            if first & 0x80 != 0 {
                // Indexed field (§6.1).
                let (index, n) = decode_int(rest, 7)?;
                let (n_ref, v_ref) =
                    table::get(&self.table, index).ok_or(DecodeError::InvalidIndex)?;
                pos += n;
                // Once over the limit, references to large entries cost no
                // copy (an "HPACK bomb" of one-octet references).
                list_size = list_size.saturating_add(entry_size(n_ref, v_ref));
                too_large |= list_size > max_header_list_size;
                if !too_large {
                    fields.push(HeaderField {
                        name: n_ref.to_vec(),
                        value: v_ref.to_vec(),
                        sensitive: false,
                    });
                }
                continue;
            }
            // Literal field (§6.2): with incremental indexing (01),
            // never indexed (0001) or without indexing (0000).
            let (prefix, indexing) = if first & 0x40 != 0 {
                (6, true)
            } else {
                (4, false)
            };
            let sensitive = !indexing && first & 0x10 != 0;
            let (index, mut n) = decode_int(rest, prefix)?;
            let name_len = if index == 0 {
                n += decode_string(&rest[n..], &mut name)?;
                name.len()
            } else {
                let (n_ref, _) = table::get(&self.table, index).ok_or(DecodeError::InvalidIndex)?;
                // Past the limit, a name that is neither kept nor indexed
                // is not copied.
                if indexing || !too_large {
                    name.clear();
                    name.extend_from_slice(n_ref);
                }
                n_ref.len()
            };
            n += decode_string(&rest[n..], &mut value)?;
            pos += n;
            let size = name_len
                .saturating_add(value.len())
                .saturating_add(table::ENTRY_OVERHEAD);
            list_size = list_size.saturating_add(size);
            too_large |= list_size > max_header_list_size;
            if !too_large {
                let field = if indexing {
                    HeaderField {
                        name: name.clone(),
                        value: value.clone(),
                        sensitive,
                    }
                } else {
                    HeaderField {
                        name: core::mem::take(&mut name),
                        value: core::mem::take(&mut value),
                        sensitive,
                    }
                };
                fields.push(field);
            }
            if indexing {
                self.table
                    .insert(core::mem::take(&mut name), core::mem::take(&mut value));
            }
        }
        if self.update_required {
            // A block with no field at all still owes the update.
            return Err(DecodeError::MissingSizeUpdate);
        }
        if too_large {
            return Err(DecodeError::HeaderListTooLarge);
        }
        Ok(fields)
    }

    #[cfg(test)]
    pub(super) fn table(&self) -> &DynamicTable {
        &self.table
    }
}
