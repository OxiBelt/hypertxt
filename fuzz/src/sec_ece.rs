//! `sec_ece`: the `aes128gcm` content coding of `whitetext_security::ece`
//! (RFC 8188).
//!
//! The first byte chooses the mode.
//!
//! - Decoding: a key, a record size limit, piece sizes, then a body. The
//!   body decoded whole and in the fuzzed pieces gives the same data or the
//!   same error; a decoder whose lookup finds no key never returns data; a
//!   header that is read matches the body's first octets; and no data is
//!   returned when the header's record size exceeds the limit.
//! - Round trip: a salt, a record size (taken modulo 512, at least 18), a
//!   key ID, a padding, piece sizes, a corruption selector, a key and data.
//!   The encoder writes the same body whole and in pieces, with the
//!   announced header; the body decodes whole and in pieces to the data;
//!   it fails with another key without giving data; and a fuzz-chosen
//!   strict prefix of the body fails, and so does the body with a
//!   fuzz-chosen octet of its records changed, each giving only a prefix
//!   of the data.

use crate::input::{Input, put_field, put_short_field};
use crate::split;
use whitetext_core::encoding::BASE64URL_NOPAD;
use whitetext_security::crypto::rustcrypto;
use whitetext_security::ece::{self, Decoder, Encoder, Error, Header, MIN_RECORD_SIZE, SALT_LEN};

/// The `sec_ece` fuzz target.
pub fn sec_ece(data: &[u8]) {
    let mut input = Input::new(data);
    if input.bool() {
        round_trip(&mut input);
    } else {
        decode(&mut input);
    }
}

/// Decodes `body` with `ikm`, in `pieces`, with record sizes up to
/// `max_record_size`: the data so far and the result.
fn run_decoder(
    ikm: Option<&[u8]>,
    max: u32,
    pieces: &[&[u8]],
) -> (Vec<u8>, Result<(), Error>, Option<Header>) {
    let mut decoder =
        Decoder::new(rustcrypto::provider(), |_: &Header| ikm).with_max_record_size(max);
    let mut out = Vec::new();
    for piece in pieces {
        if let Err(e) = decoder.push(piece, &mut out) {
            let header = decoder.header().cloned();
            // Every later call returns the same error.
            assert_eq!(decoder.push(b"x", &mut Vec::new()), Err(e));
            assert_eq!(decoder.finish(&mut Vec::new()), Err(e));
            return (out, Err(e), header);
        }
    }
    let header = decoder.header().cloned();
    let result = decoder.finish(&mut out);
    (out, result, header)
}

fn decode(input: &mut Input<'_>) {
    let ikm = input.short_field();
    let max = u32::from(input.u16()).max(MIN_RECORD_SIZE);
    let sizes = input.short_field();
    let body = input.rest();
    let whole = run_decoder(Some(ikm), max, &[body]);
    let pieces = run_decoder(Some(ikm), max, &split(body, sizes));
    assert_eq!(whole.0, pieces.0);
    assert_eq!(whole.1, pieces.1);
    assert_eq!(whole.2, pieces.2);
    if let Some(header) = &whole.2 {
        assert_eq!(&body[..SALT_LEN], header.salt());
        assert_eq!(
            body[SALT_LEN..SALT_LEN + 4],
            header.record_size().to_be_bytes()
        );
        let key_id = &body[SALT_LEN + 5..SALT_LEN + 5 + header.key_id().len()];
        assert_eq!(key_id, header.key_id());
        assert!(header.record_size() <= max);
    } else if let Some(rs) = body.get(SALT_LEN..SALT_LEN + 4) {
        let rs = u32::from_be_bytes(rs.try_into().unwrap());
        if rs > max {
            assert_eq!(whole.1, Err(Error::RecordSizeTooLarge));
            assert!(whole.0.is_empty());
        }
    }
    let unknown = run_decoder(None, max, &[body]);
    assert!(unknown.0.is_empty());
    assert!(unknown.1.is_err());
    if whole.1.is_ok() {
        // `decrypt` accepts records up to 1 MiB, more than `max`.
        let decrypted = ece::decrypt(rustcrypto::provider(), ikm, body);
        assert_eq!(decrypted.as_deref(), Ok(whole.0.as_slice()));
    }
}

fn round_trip(input: &mut Input<'_>) {
    let salt: [u8; SALT_LEN] = input.array();
    let record_size = u32::from(input.u16() % 512).max(MIN_RECORD_SIZE);
    let key_id = input.short_field();
    let padding = usize::from(input.byte());
    let sizes = input.short_field();
    let corrupt = input.u16();
    let ikm = input.short_field();
    let data = input.field();

    let encode = |pieces: &[&[u8]]| -> Result<Vec<u8>, Error> {
        let mut encoder =
            Encoder::with_salt(rustcrypto::provider(), ikm, &salt, record_size, key_id)?;
        if encoder.set_padding(padding).is_err() {
            assert!(padding + 18 > usize::try_from(record_size).unwrap());
        }
        assert_eq!(encoder.record_size(), record_size);
        let mut out = Vec::new();
        for piece in pieces {
            encoder.push(piece, &mut out)?;
        }
        encoder.finish(&mut out)?;
        Ok(out)
    };
    let body = encode(&[data]).unwrap();
    assert_eq!(encode(&split(data, sizes)).unwrap(), body);
    assert_eq!(&body[..SALT_LEN], salt);
    assert_eq!(body[SALT_LEN..SALT_LEN + 4], record_size.to_be_bytes());
    assert_eq!(usize::from(body[SALT_LEN + 4]), key_id.len());
    let header_len = SALT_LEN + 5 + key_id.len();
    assert_eq!(&body[SALT_LEN + 5..header_len], key_id);

    let max = record_size;
    let (out, result, header) = run_decoder(Some(ikm), max, &[&body]);
    assert_eq!(result, Ok(()));
    assert_eq!(out, data);
    assert_eq!(header.as_ref().map(Header::key_id), Some(key_id));
    let (out, result, _) = run_decoder(Some(ikm), max, &split(&body, sizes));
    assert_eq!(result, Ok(()));
    assert_eq!(out, data);
    assert_eq!(
        ece::decrypt(rustcrypto::provider(), ikm, &body).as_deref(),
        Ok(data)
    );

    // Another key fails on the first record.
    let mut other = ikm.to_vec();
    other.push(0);
    let (out, result, _) = run_decoder(Some(&other), max, &[&body]);
    assert_eq!(result, Err(Error::Decrypt));
    assert!(out.is_empty());

    let cut = usize::from(corrupt) % body.len();
    let (out, result, _) = run_decoder(Some(ikm), max, &[&body[..cut]]);
    assert!(result.is_err());
    assert!(data.starts_with(&out));
    let records = body.len() - header_len;
    let mut changed = body.clone();
    changed[header_len + usize::from(corrupt) % records] ^= 1 << (corrupt >> 13);
    let (out, result, _) = run_decoder(Some(ikm), max, &[&changed]);
    assert!(result.is_err());
    assert!(data.starts_with(&out));
}

/// Seeds: the bodies of RFC 8188 §3.1 and §3.2 to decode, and round trips with
/// small records, padding and key IDs.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    // The examples of RFC 8188 §3.1 and §3.2, whole and in pieces.
    for (ikm, body) in [
        (
            "yqdlZ-tYemfogSmv7Ws5PQ",
            "I1BsxtFttlv3u_Oo94xnmwAAEAAA-NAVub2qFgBEuQKRapoZu-IxkIva3MEB1PD-ly8Thjg",
        ),
        (
            "BO3ZVPxUlnLORbVGMpbT1Q",
            "uNCkWiNYzKTnBN9ji3-qWAAAABkCYTHOG8chz_gnvgOqdGYovxyjuqRyJFjEDyoF1Fvkj6hQPdPHI51OEUKEpgz3SsLWIqS_uA",
        ),
    ] {
        let mut seed = vec![0];
        put_short_field(&mut seed, &BASE64URL_NOPAD.decode(ikm.as_bytes()).unwrap());
        seed.extend_from_slice(&0x1000u16.to_be_bytes());
        put_short_field(&mut seed, &[7, 3, 20]);
        seed.extend_from_slice(&BASE64URL_NOPAD.decode(body.as_bytes()).unwrap());
        seeds.push(seed);
    }
    for (record_size, padding, key_id, data) in [
        (18u16, 0u8, &b""[..], &b"I am the walrus"[..]),
        (25, 3, b"a1", b"When I grow up, I want to be a watermelon"),
        (300, 0, b"key", b""),
        (40, 21, b"", b"padded"),
    ] {
        let mut seed = vec![1];
        seed.extend_from_slice(&[0x5a; SALT_LEN]);
        seed.extend_from_slice(&record_size.to_be_bytes());
        put_short_field(&mut seed, key_id);
        seed.push(padding);
        put_short_field(&mut seed, &[1, 5, 0]);
        seed.extend_from_slice(&0x2345u16.to_be_bytes());
        put_short_field(&mut seed, b"input keying material");
        put_field(&mut seed, data);
        seeds.push(seed);
    }
    seeds
}
