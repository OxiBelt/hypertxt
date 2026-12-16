use super::primitive::{decode_int, encode_int};
use super::rfc7541_examples::{Example, REQUESTS, REQUESTS_HUFFMAN, RESPONSES, RESPONSES_HUFFMAN};
use super::*;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn fields(list: &[(&str, &str)]) -> Vec<HeaderField> {
    list.iter().map(|&(n, v)| HeaderField::new(n, v)).collect()
}

const NO_LIMIT: usize = usize::MAX;

/// A decoder whose table size `size` was advertised and acknowledged; the
/// examples and tests below start with the matching size update when it
/// is smaller than 4,096, except the RFC 7541 examples, which assume the
/// size from the start.
fn decoder_with(size: usize) -> Decoder {
    let mut d = Decoder::new();
    if size < 4096 {
        d.decode(&size_update(size), NO_LIMIT).unwrap();
    }
    d.set_max_table_size(size);
    d
}

fn size_update(size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    encode_int(&mut out, 0x20, 5, size);
    out
}

#[test]
fn integer_examples() {
    // RFC 7541 C.1.1, C.1.2 and C.1.3.
    let mut out = Vec::new();
    encode_int(&mut out, 0xe0, 5, 10);
    assert_eq!(out, [0xea]);
    out.clear();
    encode_int(&mut out, 0, 5, 1337);
    assert_eq!(out, [0x1f, 0x9a, 0x0a]);
    out.clear();
    encode_int(&mut out, 0, 8, 42);
    assert_eq!(out, [42]);
    assert_eq!(decode_int(&[0xea], 5), Ok((10, 1)));
    assert_eq!(decode_int(&[0x1f, 0x9a, 0x0a], 5), Ok((1337, 3)));
    assert_eq!(decode_int(&[42], 8), Ok((42, 1)));
}

#[test]
fn integer_bounds() {
    for n in 1..=8 {
        for value in [
            0,
            1,
            30,
            31,
            127,
            128,
            255,
            256,
            16_383,
            1 << 20,
            u32::MAX as usize,
        ] {
            let mut out = Vec::new();
            encode_int(&mut out, 0, n, value);
            assert_eq!(
                decode_int(&out, n),
                Ok((value, out.len())),
                "n={n} v={value}"
            );
        }
    }
    // One more than u32::MAX.
    let mut out = Vec::new();
    encode_int(&mut out, 0, 5, u32::MAX as usize + 1);
    assert_eq!(decode_int(&out, 5), Err(DecodeError::IntegerOverflow));
    // Endless zero continuation octets.
    assert_eq!(
        decode_int(&[0x1f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00], 5),
        Err(DecodeError::IntegerOverflow)
    );
    assert_eq!(decode_int(&[0x1f, 0x80], 5), Err(DecodeError::Truncated));
    assert_eq!(decode_int(&[], 5), Err(DecodeError::Truncated));
}

#[test]
fn field_representation_examples() {
    // RFC 7541 C.2.1 to C.2.4.
    let mut d = Decoder::default();
    let block = unhex("400a637573746f6d2d6b65790d637573746f6d2d686561646572");
    assert_eq!(
        d.decode(&block, NO_LIMIT).unwrap(),
        fields(&[("custom-key", "custom-header")])
    );
    assert_eq!(d.table().size(), 55);

    let mut d = Decoder::default();
    let block = unhex("040c2f73616d706c652f70617468");
    assert_eq!(
        d.decode(&block, NO_LIMIT).unwrap(),
        fields(&[(":path", "/sample/path")])
    );
    assert_eq!(d.table().len(), 0);

    let mut d = Decoder::default();
    let block = unhex("100870617373776f726406736563726574");
    let decoded = d.decode(&block, NO_LIMIT).unwrap();
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].name, b"password");
    assert_eq!(decoded[0].value, b"secret");
    assert!(decoded[0].sensitive);
    assert_eq!(d.table().len(), 0);

    let mut d = Decoder::default();
    assert_eq!(
        d.decode(&[0x82], NO_LIMIT).unwrap(),
        fields(&[(":method", "GET")])
    );
}

fn run_examples(examples: &[Example], table_max: usize) {
    let mut d = decoder_with(table_max);
    // The examples assume an encoder table of `table_max` octets; the
    // decoder side is set the same way.
    for (i, ex) in examples.iter().enumerate() {
        let decoded = d.decode(&unhex(&ex.block.concat()), NO_LIMIT).unwrap();
        assert_eq!(decoded, fields(ex.fields), "example {i}");
        assert_eq!(d.table().size(), ex.table_size, "example {i}");
    }
}

#[test]
fn request_examples() {
    run_examples(&REQUESTS, 4096);
    run_examples(&REQUESTS_HUFFMAN, 4096);
}

#[test]
fn response_examples_with_evictions() {
    // C.5 and C.6 use a 256-octet table, which evicts entries.
    run_examples(&RESPONSES, 256);
    run_examples(&RESPONSES_HUFFMAN, 256);
}

#[test]
fn huffman_examples() {
    // C.4.1: "www.example.com".
    let mut out = Vec::new();
    huffman::encode(b"www.example.com", &mut out);
    assert_eq!(out, unhex("f1e3c2e5f23a6ba0ab90f4ff"));
    assert_eq!(huffman::encoded_len(b"www.example.com"), 12);
    let mut back = Vec::new();
    huffman::decode(&out, &mut back).unwrap();
    assert_eq!(back, b"www.example.com");
    // C.6.1: a value with a 7-bit padding run.
    out.clear();
    huffman::encode(b"Mon, 21 Oct 2013 20:13:21 GMT", &mut out);
    assert_eq!(out, unhex("d07abe941054d444a8200595040b8166e082a62d1bff"));
}

#[test]
fn huffman_round_trips_every_symbol() {
    let all: Vec<u8> = (0..=255).collect();
    for len in [0, 1, 7, 255, 256] {
        let input: Vec<u8> = all
            .iter()
            .cycle()
            .skip(len * 3)
            .take(len)
            .copied()
            .collect();
        let mut enc = Vec::new();
        huffman::encode(&input, &mut enc);
        assert_eq!(enc.len(), huffman::encoded_len(&input));
        let mut dec = Vec::new();
        huffman::decode(&enc, &mut dec).unwrap();
        assert_eq!(dec, input);
    }
}

#[test]
fn huffman_rejects_bad_padding_and_eos() {
    let mut out = Vec::new();
    // "0" is 00000 (5 bits): padding of three ones is fine, zeros are not.
    assert!(huffman::decode(&[0x07], &mut out).is_ok());
    assert_eq!(
        huffman::decode(&[0x00], &mut out),
        Err(DecodeError::InvalidHuffman)
    );
    // A whole octet of ones is padding longer than 7 bits.
    assert_eq!(
        huffman::decode(&[0xff], &mut out),
        Err(DecodeError::InvalidHuffman)
    );
    // EOS (30 ones) inside the string.
    assert_eq!(
        huffman::decode(&[0xff, 0xff, 0xff, 0xfc], &mut out),
        Err(DecodeError::InvalidHuffman)
    );
    assert_eq!(
        huffman::decode(&[0xff, 0xff, 0xff, 0xff], &mut out),
        Err(DecodeError::InvalidHuffman)
    );
}

#[test]
fn decoder_errors() {
    let mut d = Decoder::default();
    assert_eq!(d.decode(&[0x80], NO_LIMIT), Err(DecodeError::InvalidIndex));
    assert_eq!(d.decode(&[0xbe], NO_LIMIT), Err(DecodeError::InvalidIndex));
    assert_eq!(
        d.decode(&[0x7f, 0x00], NO_LIMIT),
        Err(DecodeError::InvalidIndex)
    );
    assert_eq!(
        d.decode(&[0x40, 0x05, b'a'], NO_LIMIT),
        Err(DecodeError::Truncated)
    );
    assert_eq!(d.decode(&[0x41], NO_LIMIT), Err(DecodeError::Truncated));
    // Size update above the setting, after a field, or three in a row.
    assert_eq!(
        d.decode(&[0x3f, 0xe2, 0x1f], NO_LIMIT),
        Err(DecodeError::InvalidTableSize)
    );
    let mut d = Decoder::default();
    assert_eq!(
        d.decode(&[0x82, 0x20], NO_LIMIT),
        Err(DecodeError::LateSizeUpdate)
    );
    let mut d = Decoder::default();
    assert_eq!(
        d.decode(&[0x20, 0x20, 0x20], NO_LIMIT),
        Err(DecodeError::TooManySizeUpdates)
    );
    assert!(DecodeError::Truncated.is_connection_error());
    assert!(!DecodeError::HeaderListTooLarge.is_connection_error());
}

#[test]
fn reduced_table_size_requires_an_update() {
    let mut d = Decoder::default();
    d.decode(
        &unhex("400a637573746f6d2d6b65790d637573746f6d2d686561646572"),
        NO_LIMIT,
    )
    .unwrap();
    d.set_max_table_size(0);
    assert_eq!(
        d.decode(&[0x82], NO_LIMIT),
        Err(DecodeError::MissingSizeUpdate)
    );
    let mut d = Decoder::default();
    d.set_max_table_size(100);
    assert_eq!(d.decode(&[], NO_LIMIT), Err(DecodeError::MissingSizeUpdate));
    let mut d = Decoder::default();
    d.set_max_table_size(100);
    // Too large an update fails; a valid one evicts and clears the debt.
    assert_eq!(
        d.decode(&[0x3f, 0x46, 0x82], NO_LIMIT),
        Err(DecodeError::InvalidTableSize)
    );
    let mut d = Decoder::default();
    d.set_max_table_size(100);
    assert_eq!(
        d.decode(&[0x20, 0x3f, 0x45, 0x82], NO_LIMIT).unwrap().len(),
        1
    );
    assert_eq!(d.table().max_size(), 100);
    assert_eq!(d.decode(&[0x82], NO_LIMIT).unwrap().len(), 1);
    // Raising the setting needs no update.
    d.set_max_table_size(4096);
    assert_eq!(d.decode(&[0x82], NO_LIMIT).unwrap().len(), 1);
}

#[test]
fn header_list_limit_keeps_the_context() {
    let mut e = Encoder::default();
    let mut block = Vec::new();
    let big = vec![b'x'; 100];
    let list = [
        HeaderField::new("a", big.clone()),
        HeaderField::new("b", big.clone()),
        HeaderField::new("c", "d"),
    ];
    e.encode(list.iter().map(HeaderField::as_ref), &mut block);
    let mut d = Decoder::default();
    // Room for the first field only (1 + 100 + 32 = 133).
    assert_eq!(d.decode(&block, 140), Err(DecodeError::HeaderListTooLarge));
    // The table still got all three entries, so the next block, which
    // refers to them, decodes.
    let mut next = Vec::new();
    e.encode(list.iter().map(HeaderField::as_ref), &mut next);
    assert!(next.len() < 6);
    assert_eq!(d.decode(&next, NO_LIMIT).unwrap(), list);
}

#[test]
fn indexed_bomb_is_cheap_once_over_the_limit() {
    let mut d = Decoder::default();
    let mut block = Vec::new();
    let mut e = Encoder::default();
    e.encode([FieldRef::new(b"x", &[b'y'; 3000])], &mut block);
    // 10,000 one-octet references to the 3 kB entry.
    block.extend(core::iter::repeat_n(0xbe, 10_000));
    assert_eq!(
        d.decode(&block, 16_384),
        Err(DecodeError::HeaderListTooLarge)
    );
}

#[test]
fn encoder_round_trips_and_reuses_entries() {
    let mut e = Encoder::default();
    let mut d = Decoder::default();
    let mut lists = Vec::new();
    for i in 0..50 {
        let mut l = fields(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/a/very/long/path/that/changes"),
            (":authority", "example.org"),
            ("user-agent", "whitetext-test/1.0"),
            ("accept", "*/*"),
        ]);
        l.push(HeaderField::new("x-counter", i.to_string()));
        let mut token = HeaderField::new("authorization", "Bearer secret");
        if i % 2 == 0 {
            token = HeaderField::new("x-api-key", "secret");
            token.sensitive = true;
        }
        l.push(token);
        lists.push(l);
    }
    let mut sizes = Vec::new();
    for l in &lists {
        let mut block = Vec::new();
        e.encode(l.iter().map(HeaderField::as_ref), &mut block);
        sizes.push(block.len());
        let decoded = d.decode(&block, NO_LIMIT).unwrap();
        assert_eq!(decoded.len(), l.len());
        for (got, want) in decoded.iter().zip(l) {
            assert_eq!((&got.name, &got.value), (&want.name, &want.value));
        }
        // Credentials come out as never indexed.
        assert!(decoded.last().unwrap().sensitive);
    }
    // Later blocks reuse the dynamic table.
    assert!(sizes[10] * 3 < sizes[0] * 2, "{sizes:?}");
    // Neither credential is in either table.
    for (n, _) in e.table().iter() {
        assert!(n != b"authorization" && n != b"x-api-key");
    }
    assert_eq!(e.table().size(), d.table().size());
}

#[test]
fn encoder_signals_table_size_changes() {
    let mut e = Encoder::default();
    let mut d = Decoder::default();
    let list = fields(&[("custom-key", "custom-value")]);
    let mut block = Vec::new();
    e.encode(list.iter().map(HeaderField::as_ref), &mut block);
    d.decode(&block, NO_LIMIT).unwrap();
    // The peer (our decoder) lowers its table to 0, then raises it to 64.
    e.set_peer_max_table_size(0);
    e.set_peer_max_table_size(64);
    d.set_max_table_size(64);
    block.clear();
    e.encode(list.iter().map(HeaderField::as_ref), &mut block);
    // Two updates (0, then 64) precede the field.
    assert_eq!(&block[..2], &[0x20, 0x3f]);
    assert_eq!(d.decode(&block, NO_LIMIT).unwrap(), list);
    assert_eq!(e.table().size(), d.table().size());
    // A limit below the peer's size wins, and is signalled from the start.
    let mut small = Encoder::new(0);
    block.clear();
    small.encode(list.iter().map(HeaderField::as_ref), &mut block);
    assert_eq!(block[0], 0x20);
    let mut d = Decoder::default();
    assert_eq!(d.decode(&block, NO_LIMIT).unwrap(), list);
    assert_eq!(d.table().len(), 0);
}

#[test]
fn oversized_entry_empties_the_table() {
    let mut e = Encoder::default();
    let mut d = Decoder::default();
    let mut block = Vec::new();
    e.encode([FieldRef::new(b"a", b"b")], &mut block);
    // An entry larger than the table, sent with indexing by hand.
    block.extend_from_slice(&[0x40, 0x01, b'z', 0x7f, 0x81, 0x20]);
    block.extend(core::iter::repeat_n(b'v', 4_224));
    assert_eq!(d.decode(&block, NO_LIMIT).unwrap().len(), 2);
    assert_eq!(d.table().len(), 0);
    assert_eq!(d.table().size(), 0);
}

/// Pseudo-random blocks must never panic the decoder.
#[test]
fn random_blocks_do_not_panic() {
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut d = decoder_with(256);
    for _ in 0..50_000 {
        let len = (next() % 40) as usize;
        let block: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if d.decode(&block, 4096).is_err() {
            d = decoder_with(256);
        }
    }
}

#[test]
fn initial_table_size_until_acknowledged() {
    // The peer's encoder uses 4,096 octets until it acknowledges a smaller
    // setting, so a large entry it adds must still be found.
    let mut d = Decoder::new();
    let mut e = Encoder::default();
    let mut block = Vec::new();
    e.encode([FieldRef::new(b"big", &[b'v'; 1500])], &mut block);
    d.decode(&block, NO_LIMIT).unwrap();
    assert_eq!(d.decode(&[0xbe], NO_LIMIT).unwrap()[0].name, b"big");
    // The acknowledgement then requires an update before the next field.
    d.set_max_table_size(1024);
    e.set_peer_max_table_size(1024);
    block.clear();
    e.encode([FieldRef::new(b"big", b"x")], &mut block);
    assert_eq!(d.decode(&block, NO_LIMIT).unwrap()[0].value, b"x");
    assert_eq!(e.table().size(), d.table().size());
}

#[test]
fn literal_name_references_are_cheap_once_over_the_limit() {
    let mut d = Decoder::new();
    let mut block = Vec::new();
    let mut e = Encoder::default();
    e.encode([FieldRef::new(&[b'n'; 3000], b"v")], &mut block);
    // 10,000 literals without indexing that reuse the 3 kB name.
    for _ in 0..10_000 {
        block.extend_from_slice(&[0x0f, 0x2f, 0x00]);
    }
    assert_eq!(
        d.decode(&block, 16_384),
        Err(DecodeError::HeaderListTooLarge)
    );
    // The context survives: the entry is still there.
    assert_eq!(d.decode(&[0xbe], NO_LIMIT).unwrap()[0].value, b"v");
}

#[test]
fn integer_prefix_boundaries() {
    for n in [4, 6] {
        let max = (1usize << n) - 1;
        for value in [max - 1, max, max + 1, max + 127, max + 128] {
            let mut out = Vec::new();
            encode_int(&mut out, 0, n, value);
            assert_eq!(
                out.len(),
                1 + usize::from(value >= max) + usize::from(value >= max + 128)
            );
            assert_eq!(decode_int(&out, n), Ok((value, out.len())));
        }
    }
}

#[test]
fn never_indexed_name_reference_is_reported() {
    // Never indexed, name from static index 23 (authorization).
    let mut d = Decoder::new();
    let block = [0x1f, 0x08, 0x03, b'a', b'b', b'c'];
    let f = d.decode(&block, NO_LIMIT).unwrap();
    assert_eq!(f[0].name, b"authorization");
    assert!(f[0].sensitive);
    // The encoder keeps credentials out of the table whatever their case.
    let mut e = Encoder::default();
    let mut out = Vec::new();
    e.encode([FieldRef::new(b"Authorization", b"Basic xyz")], &mut out);
    assert_eq!(e.table().len(), 0);
    assert_eq!(out[0] & 0xf0, 0x10);
}
