//! Tests of the `aes128gcm` content coding with the RustCrypto provider:
//! the examples of RFC 8188 §3, round trips and every rejection.

#![cfg(feature = "rustcrypto")]

use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::crypto::rustcrypto::provider;

/// Decodes base64url without padding (RFC 4648 §5), as RFC 8188 §3
/// shows its values.
fn b64(s: &str) -> Vec<u8> {
    let (mut acc, mut bits, mut out) = (0u32, 0, Vec::new());
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace()) {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("not base64url: {c}"),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

const BODY_3_1: &str = "I1BsxtFttlv3u_Oo94xnmwAAEAAA-NAVub2qFgBEuQKRapoZu-IxkIva3MEB1PD-
    ly8Thjg";
const IKM_3_1: &str = "yqdlZ-tYemfogSmv7Ws5PQ";
const BODY_3_2: &str = "uNCkWiNYzKTnBN9ji3-qWAAAABkCYTHOG8chz_gnvgOqdGYovxyjuqRyJFjEDyoF
    1Fvkj6hQPdPHI51OEUKEpgz3SsLWIqS_uA";
const IKM_3_2: &str = "BO3ZVPxUlnLORbVGMpbT1Q";
const WALRUS: &[u8] = b"I am the walrus";

fn salt_of(body: &[u8]) -> [u8; SALT_LEN] {
    body[..SALT_LEN].try_into().unwrap()
}

/// Decodes `body` in pieces of `chunk` octets with `ikm`.
fn decode_chunked(ikm: &[u8], body: &[u8], chunk: usize) -> Result<Vec<u8>, Error> {
    let mut decoder = Decoder::new(provider(), |_| Some(ikm));
    let mut out = Vec::new();
    for piece in body.chunks(chunk.max(1)) {
        decoder.push(piece, &mut out)?;
    }
    decoder.finish(&mut out)?;
    Ok(out)
}

/// Encodes `data` in pieces of `chunk` octets.
fn encode_chunked(
    ikm: &[u8],
    salt: &[u8; SALT_LEN],
    rs: u32,
    key_id: &[u8],
    padding: usize,
    data: &[u8],
    chunk: usize,
) -> Vec<u8> {
    let mut encoder = Encoder::with_salt(provider(), ikm, salt, rs, key_id).unwrap();
    encoder.set_padding(padding).unwrap();
    let mut out = Vec::new();
    for piece in data.chunks(chunk.max(1)) {
        encoder.push(piece, &mut out).unwrap();
    }
    encoder.finish(&mut out).unwrap();
    out
}

/// Builds a body whose records have exactly the given plaintexts, valid
/// or not.
fn build(rs: u32, key_id: &[u8], records: &[&[u8]]) -> Vec<u8> {
    let salt = [9; SALT_LEN];
    let header = Header {
        salt,
        record_size: rs,
        key_id: key_id.to_vec(),
    };
    let mut out = Vec::new();
    header.encode(&mut out);
    let mut keys = RecordKey::derive(provider(), &salt, KEY).unwrap();
    for plaintext in records {
        let mut record = plaintext.to_vec();
        let nonce = keys.next_nonce().unwrap();
        let tag = keys.key.seal(&nonce, &[], &mut record).unwrap();
        out.extend_from_slice(&record);
        out.extend_from_slice(&tag);
    }
    out
}

const KEY: &[u8] = b"0123456789abcdef";

/// A full non-final record of `rs` octets for [`build`].
fn full(rs: usize, delimiter: u8) -> Vec<u8> {
    let mut plaintext = vec![b'x'; rs - RECORD_OVERHEAD];
    plaintext.push(delimiter);
    plaintext
}

#[test]
fn rfc_3_1_intermediate_values() {
    let body = b64(BODY_3_1);
    let ikm = b64(IKM_3_1);
    let salt = salt_of(&body);
    assert_eq!(salt[..], b64("I1BsxtFttlv3u_Oo94xnmw")[..]);
    let hash = provider().hash(HashAlgorithm::Sha256).unwrap();
    let prk = hkdf_extract(hash, &salt, &ikm);
    let expected = b64("zyeH5phsIsgUyd4oiSEIy35x-gIi4aM7y0hCF8mwn9g");
    assert_eq!(prk.as_bytes(), &expected[..]);
    let (cek, nonce) = derive_secrets(provider(), &salt, &ikm).unwrap();
    assert_eq!(cek[..], b64("_wniytB-ofscZDh4tbSjHw")[..]);
    assert_eq!(nonce[..], b64("Bcs8gkIRKLI8GeI8")[..]);
}

#[test]
fn rfc_3_1_decrypts_and_encrypts() {
    let body = b64(BODY_3_1);
    // RFC 8188 says 54 octets, but its 71 base64url characters, like the
    // header (21), data (15), delimiter (1) and tag (16), make 53.
    assert_eq!(body.len(), 53);
    let ikm = b64(IKM_3_1);
    assert_eq!(decrypt(provider(), &ikm, &body).unwrap(), WALRUS);
    // The plaintext of the only record is the data and delimiter 2.
    assert_eq!(b64("SSBhbSB0aGUgd2FscnVzAg"), [WALRUS, &[2]].concat());
    let encoded = encode_chunked(&ikm, &salt_of(&body), 4096, b"", 0, WALRUS, 100);
    assert_eq!(encoded, body);
    for chunk in [1, 2, 5, 54] {
        assert_eq!(decode_chunked(&ikm, &body, chunk).unwrap(), WALRUS);
    }
}

#[test]
fn rfc_3_2_decrypts_and_encrypts() {
    let body = b64(BODY_3_2);
    assert_eq!(body.len(), 73);
    let ikm = b64(IKM_3_2);
    let mut seen = None;
    let mut decoder = Decoder::new(provider(), |h: &Header| {
        seen = Some((h.record_size(), h.key_id().to_vec()));
        (h.key_id() == b"a1").then_some(&ikm[..])
    });
    let mut out = Vec::new();
    for byte in &body {
        decoder.push(core::slice::from_ref(byte), &mut out).unwrap();
    }
    assert_eq!(decoder.header().map(Header::key_id), Some(&b"a1"[..]));
    assert_eq!(decoder.header().map(|h| *h.salt()), Some(salt_of(&body)));
    decoder.finish(&mut out).unwrap();
    assert_eq!(out, WALRUS);
    assert_eq!(seen, Some((25, b"a1".to_vec())));
    // Two records of 25 octets: 7 octets of data and one of padding,
    // then 8 octets of data.
    for chunk in [1, 3, 25, 73] {
        let encoded = encode_chunked(&ikm, &salt_of(&body), 25, b"a1", 1, WALRUS, chunk);
        assert_eq!(encoded, body, "chunk {chunk}");
    }
}

/// The number of records and the length of the last one, as the encoder
/// lays out `len` octets of data.
fn layout(rs: usize, padding: usize, len: usize) -> (usize, usize) {
    let max_data = rs - RECORD_OVERHEAD;
    let (mut records, mut rest) = (1, len);
    while rest > max_data {
        rest -= max_data - padding;
        records += 1;
    }
    let last = rest + padding.min(max_data - rest) + RECORD_OVERHEAD;
    (records, last)
}

#[test]
fn round_trips_over_sizes_padding_and_chunks() {
    let data: Vec<u8> = (0..20_000u32).map(|i| (i * 31 % 251) as u8).collect();
    let salt = [3; SALT_LEN];
    for rs in [18u32, 19, 20, 25, 33, 100, 4096] {
        let r = rs as usize;
        let max_data = r - RECORD_OVERHEAD;
        for padding in [0, 1, max_data - 1].map(|p| p.min(max_data - 1)) {
            let lens = [0, 1, 2, max_data - 1, max_data, max_data + 1];
            let more = [2 * max_data + 1, 3 * r + 5, 700, 9_000];
            for len in lens.into_iter().chain(more) {
                let (records, last) = layout(r, padding, len);
                if records * r > 1 << 16 {
                    continue;
                }
                let data = &data[..len];
                let body = encode_chunked(KEY, &salt, rs, b"k", padding, data, len);
                let header_len = HEADER_FIXED_LEN + 1;
                assert_eq!(body.len(), header_len + (records - 1) * r + last);
                for chunk in [1, 7, r + 1] {
                    if chunk == 1 && len > 1000 {
                        continue;
                    }
                    let again = encode_chunked(KEY, &salt, rs, b"k", padding, data, chunk);
                    assert_eq!(again, body, "rs {rs} padding {padding} len {len}");
                    let out = decode_chunked(KEY, &body, chunk).unwrap();
                    assert_eq!(out, data, "rs {rs} padding {padding} len {len}");
                }
            }
        }
    }
}

#[test]
fn byte_by_byte_round_trip_of_many_records() {
    let data: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
    let body = encode_chunked(KEY, &[1; SALT_LEN], 40, b"", 2, &data, 1);
    assert_eq!(decode_chunked(KEY, &body, 1).unwrap(), data);
}

#[test]
fn random_salts_differ_and_round_trip() {
    let a = encrypt(provider(), KEY, 64, b"id", b"hello").unwrap();
    let b = encrypt(provider(), KEY, 64, b"id", b"hello").unwrap();
    assert_ne!(a[..SALT_LEN], b[..SALT_LEN]);
    assert_eq!(decrypt(provider(), KEY, &a).unwrap(), b"hello");
    assert_eq!(decrypt(provider(), KEY, &b).unwrap(), b"hello");
}

#[test]
fn empty_body_has_one_record() {
    let body = encode_chunked(KEY, &[0; SALT_LEN], 18, b"", 0, b"", 1);
    assert_eq!(body.len(), HEADER_FIXED_LEN + RECORD_OVERHEAD);
    assert_eq!(decrypt(provider(), KEY, &body).unwrap(), b"");
}

#[test]
fn delimiter_is_the_last_non_zero_octet() {
    // Data may end in 1 or 0 octets; the zeros after the delimiter are
    // padding.
    let body = build(30, b"", &[b"a\x01\x00\x02\x00\x00"]);
    assert_eq!(decrypt(provider(), KEY, &body).unwrap(), b"a\x01\x00");
}

#[test]
fn a_full_last_record_ends_the_body() {
    let body = build(20, b"", &[&full(20, 1), &full(20, 2)]);
    assert_eq!(decrypt(provider(), KEY, &body).unwrap(), b"xxxxxx");
    let mut longer = body.clone();
    longer.push(0);
    assert_eq!(decrypt(provider(), KEY, &longer), Err(Error::TrailingData));
    // A full record with delimiter 2 cannot be followed by another one.
    let body = build(20, b"", &[&full(20, 2), &full(20, 2)]);
    assert_eq!(decrypt(provider(), KEY, &body), Err(Error::TrailingData));
}

#[test]
fn rejects_bad_delimiters() {
    let cases: [(&[&[u8]], Error); 7] = [
        (&[b"\0\0\0"], Error::MissingDelimiter),
        (&[b""], Error::RecordTooShort),
        (&[b"ab\x03"], Error::InvalidDelimiter),
        (&[b"ab\x02\x00\x07"], Error::InvalidDelimiter),
        (&[b"ab\x01"], Error::Truncated),
        (&[b"ab\x01\x00"], Error::Truncated),
        (&[&[0; 4]], Error::MissingDelimiter),
    ];
    for (records, error) in cases {
        let body = build(30, b"", records);
        assert_eq!(decrypt(provider(), KEY, &body), Err(error), "{records:?}");
    }
    let mut zeros = full(20, 0);
    zeros.fill(0);
    let cases: [(&[&[u8]], Error); 3] = [
        (&[&zeros, b"a\x02"], Error::MissingDelimiter),
        (&[&full(20, 5), b"a\x02"], Error::InvalidDelimiter),
        (&[&full(20, 1), &full(20, 1)], Error::Truncated),
    ];
    for (records, error) in cases {
        let body = build(20, b"", records);
        assert_eq!(decrypt(provider(), KEY, &body), Err(error), "{records:?}");
    }
}

#[test]
fn rejects_truncation() {
    let body = b64(BODY_3_2);
    let ikm = b64(IKM_3_2);
    // Inside the header (23 octets), right after it, or after the first
    // record, whose delimiter is 1.
    for len in (0..=23).chain([48]) {
        assert_eq!(
            decrypt(provider(), &ikm, &body[..len]),
            Err(Error::Truncated),
            "{len}"
        );
    }
    // A last record shorter than a delimiter and a tag.
    for len in 49..65 {
        let result = decrypt(provider(), &ikm, &body[..len]);
        assert_eq!(result, Err(Error::RecordTooShort), "{len}");
    }
    // A cut last record fails authentication.
    for len in 65..73 {
        let result = decrypt(provider(), &ikm, &body[..len]);
        assert_eq!(result, Err(Error::Decrypt), "{len}");
    }
}

#[test]
fn rejects_tampering_and_wrong_keys() {
    let body = b64(BODY_3_2);
    let ikm = b64(IKM_3_2);
    for i in 23..body.len() {
        let mut bad = body.clone();
        bad[i] ^= 0x40;
        assert_eq!(decrypt(provider(), &ikm, &bad), Err(Error::Decrypt), "{i}");
    }
    // A changed salt changes the keys.
    let mut bad = body.clone();
    bad[0] ^= 1;
    assert_eq!(decrypt(provider(), &ikm, &bad), Err(Error::Decrypt));
    assert_eq!(decrypt(provider(), KEY, &body), Err(Error::Decrypt));
    // Swapped records fail: the nonce binds the sequence number.
    let mut swapped = body[..23].to_vec();
    swapped.extend_from_slice(&body[48..]);
    swapped.extend_from_slice(&body[23..48]);
    assert_eq!(decrypt(provider(), &ikm, &swapped), Err(Error::Decrypt));
}

#[test]
fn rejects_bad_record_sizes() {
    let mut body = b64(BODY_3_1);
    body[16..20].copy_from_slice(&17u32.to_be_bytes());
    let result = decrypt(provider(), &b64(IKM_3_1), &body);
    assert_eq!(result, Err(Error::RecordSizeTooSmall));
    body[16..20].copy_from_slice(&0u32.to_be_bytes());
    let result = decrypt(provider(), &b64(IKM_3_1), &body);
    assert_eq!(result, Err(Error::RecordSizeTooSmall));
    // Above the limit, which a decoder can lower.
    let mut decoder = Decoder::new(provider(), |_: &Header| Some(KEY)).with_max_record_size(4095);
    let mut out = Vec::new();
    let result = decoder.push(&b64(BODY_3_1), &mut out);
    assert_eq!(result, Err(Error::RecordSizeTooLarge));
}

#[test]
fn rejects_a_huge_record_size_before_allocating() {
    let mut body = build(u32::MAX, b"", &[]);
    body.extend_from_slice(&[0; 1000]);
    let mut decoder = Decoder::new(provider(), |_: &Header| Some(KEY));
    let mut out = Vec::new();
    assert_eq!(
        decoder.push(&body[..20], &mut out),
        Err(Error::RecordSizeTooLarge)
    );
    assert!(decoder.buffer_capacity() <= 64);
    // The error sticks.
    assert_eq!(
        decoder.push(&body[20..], &mut out),
        Err(Error::RecordSizeTooLarge)
    );
    assert!(decoder.buffer_capacity() <= 64);
    assert_eq!(decoder.finish(&mut out), Err(Error::RecordSizeTooLarge));
    assert!(out.is_empty());
    // A record size at the limit is buffered as it arrives.
    let max = DEFAULT_MAX_RECORD_SIZE;
    let body = encode_chunked(KEY, &[0; SALT_LEN], max, b"", 0, b"ab", 1);
    assert_eq!(decrypt(provider(), KEY, &body).unwrap(), b"ab");
    // A record sent in pieces never makes the buffer outgrow it.
    let rs = 100_000;
    let data = alloc::vec![7u8; 250_000];
    let body = encode_chunked(KEY, &[0; SALT_LEN], rs, b"", 0, &data, 1000);
    let mut decoder = Decoder::new(provider(), |_: &Header| Some(KEY));
    let mut out = Vec::new();
    for piece in body.chunks(1000) {
        decoder.push(piece, &mut out).unwrap();
        assert!(decoder.buffer_capacity() <= rs as usize);
    }
    decoder.finish(&mut out).unwrap();
    assert_eq!(out, data);
    let body = build(DEFAULT_MAX_RECORD_SIZE + 1, b"", &[b"\x02"]);
    assert_eq!(
        decrypt(provider(), KEY, &body),
        Err(Error::RecordSizeTooLarge)
    );
}

#[test]
fn looks_up_keys_by_key_id() {
    let body = build(64, b"other", &[b"hi\x02"]);
    let lookup = |h: &Header| (h.key_id() == b"mine").then_some(KEY);
    let mut decoder = Decoder::new(provider(), lookup);
    let mut out = Vec::new();
    assert_eq!(decoder.push(&body, &mut out), Err(Error::UnknownKey));
    assert_eq!(decoder.finish(&mut out), Err(Error::UnknownKey));
    let body = build(64, b"mine", &[b"hi\x02"]);
    let mut decoder = Decoder::new(provider(), lookup);
    decoder.push(&body, &mut out).unwrap();
    decoder.finish(&mut out).unwrap();
    assert_eq!(out, b"hi");
    // A key ID of 255 octets.
    let id = [b'i'; MAX_KEY_ID_LEN];
    let body = encode_chunked(KEY, &[0; SALT_LEN], 18, &id, 0, b"abc", 1);
    assert_eq!(decode_chunked(KEY, &body, 1).unwrap(), b"abc");
}

#[test]
fn encoder_checks_its_parameters() {
    let salt = [0; SALT_LEN];
    let new = |rs, id: &[u8]| Encoder::with_salt(provider(), KEY, &salt, rs, id).map(|_| ());
    assert_eq!(new(17, b""), Err(Error::RecordSizeTooSmall));
    assert_eq!(new(0, b""), Err(Error::RecordSizeTooSmall));
    assert_eq!(new(18, &[0; 256]), Err(Error::KeyIdTooLong));
    assert_eq!(new(u32::MAX, &[0; 255]), Ok(()));
    let mut encoder = Encoder::with_salt(provider(), KEY, &salt, 20, b"").unwrap();
    assert_eq!(encoder.record_size(), 20);
    assert_eq!(encoder.set_padding(3), Err(Error::InvalidPadding));
    assert_eq!(encoder.set_padding(2), Ok(()));
}

#[test]
fn sequence_numbers_do_not_wrap() {
    let mut keys = RecordKey::derive(provider(), &[0; SALT_LEN], KEY).unwrap();
    let base = *keys.nonce_base;
    assert_eq!(keys.next_nonce().unwrap(), base);
    let second = keys.next_nonce().unwrap();
    assert_eq!(second[11], base[11] ^ 1);
    assert_eq!(second[..11], base[..11]);
    keys.seq = u64::MAX - 1;
    let last = keys.next_nonce().unwrap();
    assert_eq!(last[..4], base[..4]);
    assert_eq!(last[11], base[11] ^ 0xfe);
    assert_eq!(keys.next_nonce(), Err(Error::SequenceOverflow));
    assert_eq!(keys.next_nonce(), Err(Error::SequenceOverflow));
}

#[test]
fn errors_stick_and_debug_hides_secrets() {
    let mut decoder = Decoder::new(provider(), |_: &Header| Some(KEY));
    let mut out = Vec::new();
    let mut body = build(20, b"", &[&full(20, 2)]);
    body[30] ^= 1;
    assert_eq!(decoder.push(&body, &mut out), Err(Error::Decrypt));
    assert_eq!(decoder.push(b"", &mut out), Err(Error::Decrypt));
    let debug = alloc::format!("{decoder:?}");
    assert!(debug.contains("Decrypt"), "{debug}");
    assert!(out.is_empty());
    let encoder = Encoder::with_salt(provider(), KEY, &[0; SALT_LEN], 20, b"").unwrap();
    let debug = alloc::format!("{encoder:?}");
    assert!(debug.starts_with("Encoder { record_size: 20"), "{debug}");
}

#[test]
fn needs_sha256_and_aes128gcm() {
    static EMPTY: CryptoProvider = CryptoProvider {
        hashes: &[],
        aeads: &[],
        signatures: &[],
        kam_groups: &[],
        random: &NoRandom,
    };
    #[derive(Debug)]
    struct NoRandom;
    impl crate::crypto::SecureRandom for NoRandom {
        fn fill(&self, _: &mut [u8]) -> Result<(), CryptoError> {
            Err(CryptoError::Random)
        }
    }
    let unsupported = Error::Crypto(CryptoError::Unsupported);
    let salt = [0; SALT_LEN];
    let result = Encoder::with_salt(&EMPTY, KEY, &salt, 20, b"").map(|_| ());
    assert_eq!(result, Err(unsupported));
    let result = Encoder::new(&EMPTY, KEY, 20, b"").map(|_| ());
    assert_eq!(result, Err(Error::Crypto(CryptoError::Random)));
    let body = build(20, b"", &[b"a\x02"]);
    assert_eq!(decrypt(&EMPTY, KEY, &body), Err(unsupported));
}

#[test]
fn errors_display_and_chain() {
    use core::error::Error as _;
    let e = Error::Crypto(CryptoError::Decrypt);
    assert_eq!(alloc::format!("{e}"), "aes128gcm: decryption failed");
    assert!(e.source().is_some());
    assert!(Error::Truncated.source().is_none());
    assert_eq!(
        alloc::format!("{}", Error::TrailingData),
        "aes128gcm: data after the last record"
    );
}
