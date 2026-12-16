//! `core_encoding`: the RFC 4648 encodings of `whitetext_core::encoding`.
//!
//! The whole input is decoded with every encoding: a text that decodes must
//! be the canonical encoding of what it decodes to (base16 up to letter
//! case), so encoding the result gives the text back. The input is also
//! encoded with every encoding, and must decode back to itself. Lenient
//! decoding accepts everything strict decoding does, with the same result,
//! and what it accepts re-encodes to a text that decodes strictly to the
//! same bytes.

use whitetext_core::encoding::{
    BASE16, BASE32, BASE32_NOPAD, BASE32HEX, BASE32HEX_NOPAD, BASE64, BASE64_NOPAD, BASE64URL,
    BASE64URL_NOPAD, Encoding,
};

const ENCODINGS: [Encoding; 9] = [
    BASE64,
    BASE64_NOPAD,
    BASE64URL,
    BASE64URL_NOPAD,
    BASE32,
    BASE32_NOPAD,
    BASE32HEX,
    BASE32HEX_NOPAD,
    BASE16,
];

/// The `core_encoding` fuzz target.
pub fn core_encoding(data: &[u8]) {
    for encoding in ENCODINGS {
        let mut out = vec![0x5a];
        match encoding.decode_to(data, &mut out) {
            Ok(()) => {
                let decoded = &out[1..];
                assert_eq!(encoding.decoded_len(data), Ok(decoded.len()));
                let text = encoding.encode(decoded);
                if encoding == BASE16 {
                    assert!(text.as_bytes().eq_ignore_ascii_case(data));
                } else {
                    assert_eq!(text.as_bytes(), data, "{encoding:?}");
                }
            }
            Err(err) => {
                // A failed decoding leaves the output as it was.
                assert_eq!(out, [0x5a]);
                assert!(err.position() <= data.len());
            }
        }
        let strict = encoding.decode(data);
        match encoding.decode_lenient(data) {
            Ok(lenient) => {
                if let Ok(strict) = strict {
                    assert_eq!(strict, lenient);
                }
                let text = encoding.encode(&lenient);
                assert_eq!(encoding.decode(text.as_bytes()).unwrap(), lenient);
            }
            Err(_) => assert!(strict.is_err()),
        }
        let text = encoding.encode(data);
        assert_eq!(encoding.encoded_len(data.len()), Some(text.len()));
        assert!(text.is_ascii());
        assert_eq!(encoding.decode(text.as_bytes()).unwrap(), data);
    }
}
