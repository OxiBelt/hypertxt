//! HPACK field compression (RFC 7541).
//!
//! A connection has two independent compression contexts, one per
//! direction: an endpoint encodes its field blocks with an [`Encoder`] and
//! decodes the peer's with a [`Decoder`]. Both keep a dynamic table whose
//! maximum size the decoding side sets with `SETTINGS_HEADER_TABLE_SIZE`.
//!
//! The decoder treats its input as untrusted: integers, string lengths,
//! table indexes, Huffman codes and dynamic table size updates are checked,
//! the decoded field list is bounded, and no input makes it panic.

mod decoder;
mod encoder;
mod huffman;
mod huffman_table;
mod primitive;
mod table;

#[cfg(test)]
mod rfc7541_examples;
#[cfg(test)]
mod tests;

use core::fmt;

pub use decoder::Decoder;
pub use encoder::Encoder;

/// A decoded field: a name and a value, as octets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderField {
    /// The field name.
    pub name: Vec<u8>,
    /// The field value.
    pub value: Vec<u8>,
    /// Whether the peer sent it as a never-indexed literal. An
    /// intermediary forwarding the field must keep it never indexed (RFC
    /// 7541 §6.2.3).
    pub sensitive: bool,
}

impl HeaderField {
    /// A field that is not sensitive.
    pub fn new(name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            sensitive: false,
        }
    }

    /// The field borrowed, for an [`Encoder`].
    pub fn as_ref(&self) -> FieldRef<'_> {
        FieldRef {
            name: &self.name,
            value: &self.value,
            sensitive: self.sensitive,
        }
    }
}

/// A field to encode, borrowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldRef<'a> {
    /// The field name.
    pub name: &'a [u8],
    /// The field value.
    pub value: &'a [u8],
    /// Whether to send it as a never-indexed literal, which keeps it out of
    /// every compression table on its way (RFC 7541 §7.1.3).
    pub sensitive: bool,
}

impl<'a> FieldRef<'a> {
    /// A field that is not sensitive.
    pub const fn new(name: &'a [u8], value: &'a [u8]) -> Self {
        Self {
            name,
            value,
            sensitive: false,
        }
    }
}

/// Why a field block could not be decoded.
///
/// Every error but [`HeaderListTooLarge`](Self::HeaderListTooLarge) leaves
/// the decoding context unusable: the connection must be closed with a
/// `COMPRESSION_ERROR` (RFC 9113 §4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// The block ends inside a representation.
    Truncated,
    /// An integer is larger than any value HPACK carries.
    IntegerOverflow,
    /// An index is 0 or beyond the end of the tables.
    InvalidIndex,
    /// A Huffman-encoded string is invalid (EOS, or bad padding).
    InvalidHuffman,
    /// A dynamic table size update is larger than
    /// `SETTINGS_HEADER_TABLE_SIZE`.
    InvalidTableSize,
    /// A dynamic table size update follows a field.
    LateSizeUpdate,
    /// More dynamic table size updates than RFC 7541 §4.2 needs.
    TooManySizeUpdates,
    /// The first block after `SETTINGS_HEADER_TABLE_SIZE` was reduced
    /// does not start with a dynamic table size update.
    MissingSizeUpdate,
    /// The decoded fields exceed the maximum field list size. The block was
    /// decoded to the end and the context is intact, so this is a stream
    /// error.
    HeaderListTooLarge,
}

impl DecodeError {
    /// Whether the decoding context is lost and the connection must be
    /// closed.
    pub const fn is_connection_error(&self) -> bool {
        !matches!(self, Self::HeaderListTooLarge)
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "HPACK block truncated",
            Self::IntegerOverflow => "HPACK integer overflow",
            Self::InvalidIndex => "HPACK index out of range",
            Self::InvalidHuffman => "invalid HPACK Huffman string",
            Self::InvalidTableSize => "HPACK table size update above the limit",
            Self::LateSizeUpdate => "HPACK table size update after a field",
            Self::TooManySizeUpdates => "too many HPACK table size updates",
            Self::MissingSizeUpdate => "missing HPACK table size update",
            Self::HeaderListTooLarge => "header list larger than the limit",
        })
    }
}

impl core::error::Error for DecodeError {}
