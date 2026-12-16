//! `hpack`: HPACK field compression of `whitetext-h2` (RFC 7541).
//!
//! Input: a mode byte, then a program for that mode.
//!
//! - Decoding (even mode byte): a table size, a list size limit, then
//!   field blocks. Two decoders read the same blocks, one without a list
//!   size limit and one with the fuzzed limit: they must agree on every
//!   error that loses the context, and the limited one must return exactly
//!   the fields of the other when they fit and `HeaderListTooLarge`
//!   otherwise, then go on in step.
//! - Round trip (odd mode byte): an encoder limit, then blocks of fuzzed
//!   fields and table size changes. Each block, encoded and decoded by a
//!   decoder that applies the same table sizes, must give back its fields;
//!   a field sent as sensitive must come back sensitive.

use whitetext_h2::hpack::{DecodeError, Decoder, Encoder, FieldRef, HeaderField};

use crate::input::{Input, put_short_field};

/// The most blocks one input runs.
const MAX_BLOCKS: usize = 64;
/// The most fields of one round-trip block.
const MAX_FIELDS: usize = 64;

/// The `hpack` fuzz target.
pub fn hpack(data: &[u8]) {
    let mut input = Input::new(data);
    if input.byte() & 1 == 0 {
        decode(input);
    } else {
        round_trip(input);
    }
}

/// The size `SETTINGS_MAX_HEADER_LIST_SIZE` counts for `fields`.
fn list_size(fields: &[HeaderField]) -> usize {
    fields
        .iter()
        .map(|f| f.name.len() + f.value.len() + 32)
        .sum()
}

fn decode(mut input: Input<'_>) {
    let table_size = usize::from(input.u16());
    let limit = usize::from(input.u16());
    let mut free = Decoder::new();
    let mut limited = Decoder::new();
    if table_size != 4096 {
        free.set_max_table_size(table_size);
        limited.set_max_table_size(table_size);
    }
    for _ in 0..MAX_BLOCKS {
        if input.is_empty() {
            break;
        }
        let block = input.field();
        let all = free.decode(block, usize::MAX);
        let some = limited.decode(block, limit);
        match all {
            Ok(fields) if list_size(&fields) <= limit => assert_eq!(some, Ok(fields)),
            Ok(_) => assert_eq!(some, Err(DecodeError::HeaderListTooLarge)),
            Err(error) => {
                assert!(error.is_connection_error());
                assert_eq!(some, Err(error));
                return;
            }
        }
        assert_eq!(free.max_table_size(), limited.max_table_size());
    }
}

fn round_trip(mut input: Input<'_>) {
    let mut encoder = Encoder::new(usize::from(input.u16()));
    let mut decoder = Decoder::new();
    for _ in 0..MAX_BLOCKS {
        if input.is_empty() {
            break;
        }
        let flags = input.byte();
        if flags & 1 != 0 {
            // The decoding side advertises a new table size; the encoder
            // applies it, and the decoder once acknowledged, before the
            // next block.
            let size = usize::from(input.u16());
            encoder.set_peer_max_table_size(size);
            decoder.set_max_table_size(size);
        }
        let count = usize::from(input.byte()) % (MAX_FIELDS + 1);
        let mut fields = Vec::with_capacity(count);
        for _ in 0..count {
            let field_flags = input.byte();
            let name = if field_flags & 2 != 0 {
                // A name the static table holds, to reach its references.
                *input.pick(&[
                    &b":method"[..],
                    b":path",
                    b"content-type",
                    b"cookie",
                    b"authorization",
                    b"date",
                ])
            } else {
                input.short_field()
            };
            let value = input.short_field();
            fields.push(FieldRef {
                name,
                value,
                sensitive: field_flags & 1 != 0,
            });
        }
        let mut block = Vec::new();
        encoder.encode(fields.iter().copied(), &mut block);
        let decoded = decoder
            .decode(&block, usize::MAX)
            .expect("an encoded block decodes");
        assert_eq!(decoded.len(), fields.len());
        for (sent, got) in fields.iter().zip(&decoded) {
            assert_eq!(sent.name, got.name.as_slice());
            assert_eq!(sent.value, got.value.as_slice());
            if sent.sensitive {
                assert!(got.sensitive, "a sensitive field was indexable");
            }
        }
    }
}

/// Seeds for `hpack`: the RFC 7541 Appendix C.3 request blocks for the
/// decoder, and round-trip programs.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    // RFC 7541 C.3.1 to C.3.3, without Huffman coding.
    const BLOCKS: [&[u8]; 3] = [
        b"\x82\x86\x84\x41\x0fwww.example.com",
        b"\x82\x86\x84\xbe\x58\x08no-cache",
        b"\x82\x87\x85\xbf\x40\x0acustom-key\x0ccustom-value",
    ];
    let mut decode = vec![0, 0x10, 0x00, 0xff, 0xff];
    for block in BLOCKS {
        crate::input::put_field(&mut decode, block);
    }
    let mut small_limit = decode.clone();
    small_limit[3..5].copy_from_slice(&[0, 80]);

    let mut trip = vec![1, 0x10, 0x00];
    for (flags, size) in [(0u8, None), (1, Some([0u8, 64])), (1, Some([0x10, 0]))] {
        trip.push(flags);
        if let Some(size) = size {
            trip.extend_from_slice(&size);
        }
        trip.push(4);
        for (field_flags, name, value) in [
            (0u8, &b"x-custom"[..], &b"value"[..]),
            (2, b"", b"/index.html"),
            (1, b"x-secret", b"token"),
            (2, b"", b"text/html"),
        ] {
            trip.push(field_flags);
            if field_flags & 2 != 0 {
                trip.push(1);
            } else {
                put_short_field(&mut trip, name);
            }
            put_short_field(&mut trip, value);
        }
    }
    vec![decode, small_limit, trip]
}
