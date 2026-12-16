//! `h1_chunked`: the chunked transfer coding of `whitetext-h1`.
//!
//! Input: a limits selector byte, a short field of piece sizes, then a
//! chunked body.
//!
//! The body is decoded whole and again fed in the fuzzed pieces: both must
//! yield the same data, end (with the same trailers and bytes taken), need
//! more input, or fail. What was decoded, encoded again with
//! `encode_chunk` and `encode_end`, must decode to the same data and
//! trailers.

use whitetext_core::HeaderMap;
use whitetext_h1::Limits;
use whitetext_h1::chunked::{ChunkedDecoder, Decoded, encode_chunk, encode_end};

use crate::input::Input;
use crate::{h1_limits, split};

/// How a decoding run ended.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The body ended after this many bytes, with these trailers.
    End(usize, HeaderMap),
    NeedMore,
    Failed,
}

/// The `h1_chunked` fuzz target.
pub fn h1_chunked(data: &[u8]) {
    let mut input = Input::new(data);
    let limits = h1_limits(input.byte());
    let sizes = input.short_field();
    let body = input.rest();

    let (whole_data, whole) = decode(&[body], limits);
    let (split_data, split_outcome) = decode(&split(body, sizes), limits);
    assert_eq!(whole_data, split_data);
    assert_eq!(whole, split_outcome);

    let Outcome::End(_, trailers) = whole else {
        return;
    };
    let mut encoded = Vec::new();
    for piece in split(&whole_data, sizes) {
        encode_chunk(piece, &mut encoded);
    }
    if encode_end(&trailers, &mut encoded).is_err() {
        // Trailers that frame or route the message are not written.
        encode_end(&HeaderMap::new(), &mut encoded).unwrap();
        let (again, outcome) = decode(&[&encoded], relaxed(limits, &encoded));
        assert_eq!(again, whole_data);
        assert_eq!(outcome, Outcome::End(encoded.len(), HeaderMap::new()));
        return;
    }
    let (again, outcome) = decode(&[&encoded], relaxed(limits, &encoded));
    assert_eq!(again, whole_data);
    assert_eq!(outcome, Outcome::End(encoded.len(), trailers));
}

/// Limits that an encoded body fits: the encoder's chunk lines and
/// trailer section may be longer than the input's.
fn relaxed(limits: Limits, encoded: &[u8]) -> Limits {
    let mut relaxed = limits;
    relaxed.max_chunk_line = relaxed.max_chunk_line.max(32);
    relaxed.max_head_size = relaxed.max_head_size.max(encoded.len() + 1);
    relaxed.max_fields = usize::MAX;
    relaxed
}

/// Feeds `pieces` to a decoder one after another, as a connection does:
/// unconsumed bytes stay buffered in front of the next piece.
fn decode(pieces: &[&[u8]], limits: Limits) -> (Vec<u8>, Outcome) {
    let mut decoder = ChunkedDecoder::new(limits);
    let mut buffered = Vec::new();
    let mut taken = 0;
    let mut data = Vec::new();
    // An empty body is still offered to the decoder once.
    let pieces = if pieces.is_empty() {
        &[&[][..]][..]
    } else {
        pieces
    };
    for piece in pieces {
        buffered.extend_from_slice(piece);
        loop {
            let (n, decoded) = match decoder.decode(&buffered) {
                Ok(result) => result,
                Err(_) => return (data, Outcome::Failed),
            };
            assert!(n <= buffered.len());
            let need_more = match decoded {
                Decoded::Data(bytes) => {
                    assert!(!bytes.is_empty(), "empty data");
                    assert!(n >= bytes.len());
                    data.extend_from_slice(bytes);
                    false
                }
                Decoded::End(trailers) => {
                    assert!(decoder.is_done());
                    return (data, Outcome::End(taken + n, trailers));
                }
                Decoded::NeedMore => true,
            };
            buffered.drain(..n);
            taken += n;
            if need_more {
                break;
            }
        }
    }
    (data, Outcome::NeedMore)
}
