use super::*;
use alloc::format;

/// The test vectors of RFC 4648 §10.
const VECTORS: [(&str, &str, &str, &str, &str); 7] = [
    // input, base64, base32, base32hex, base16
    ("", "", "", "", ""),
    ("f", "Zg==", "MY======", "CO======", "66"),
    ("fo", "Zm8=", "MZXQ====", "CPNG====", "666F"),
    ("foo", "Zm9v", "MZXW6===", "CPNMU===", "666F6F"),
    ("foob", "Zm9vYg==", "MZXW6YQ=", "CPNMUOG=", "666F6F62"),
    ("fooba", "Zm9vYmE=", "MZXW6YTB", "CPNMUOJ1", "666F6F6261"),
    (
        "foobar",
        "Zm9vYmFy",
        "MZXW6YTBOI======",
        "CPNMUOJ1E8======",
        "666F6F626172",
    ),
];

#[test]
fn rfc4648_vectors() {
    for (input, b64, b32, b32hex, b16) in VECTORS {
        let cases = [
            (BASE64, b64),
            (BASE32, b32),
            (BASE32HEX, b32hex),
            (BASE16, b16),
        ];
        for (encoding, text) in cases {
            assert_eq!(encoding.encode(input.as_bytes()), text, "{encoding:?}");
            assert_eq!(encoding.decode(text.as_bytes()).unwrap(), input.as_bytes());
            assert_eq!(encoding.encoded_len(input.len()), Some(text.len()));
            assert_eq!(encoding.decoded_len(text.as_bytes()), Ok(input.len()));
            // Without padding, the text loses its `=` and stays valid.
            let unpadded = text.trim_end_matches('=');
            let nopad = Encoding::new(encoding.alphabet, false);
            assert_eq!(nopad.encode(input.as_bytes()), unpadded);
            assert_eq!(nopad.decode(unpadded.as_bytes()).unwrap(), input.as_bytes());
            assert_eq!(nopad.encoded_len(input.len()), Some(unpadded.len()));
        }
    }
}

#[test]
fn url_safe_alphabet() {
    let bytes = [0xfb, 0xff, 0xbf];
    assert_eq!(BASE64.encode(&bytes), "+/+/");
    assert_eq!(BASE64URL.encode(&bytes), "-_-_");
    assert_eq!(BASE64URL.encode(&[0xfb]), "-w==");
    assert_eq!(BASE64URL_NOPAD.encode(&[0xfb]), "-w");
    assert_eq!(BASE64URL.decode(b"-_-_").unwrap(), bytes);
    // Each alphabet refuses the other's two characters.
    assert_eq!(
        BASE64.decode(b"-_-_").unwrap_err().kind(),
        DecodeErrorKind::Byte
    );
    assert_eq!(
        BASE64URL.decode(b"+/+/").unwrap_err().kind(),
        DecodeErrorKind::Byte
    );
}

#[test]
fn every_length_round_trips() {
    let data: Vec<u8> = (0..=255u8).rev().collect();
    let encodings = [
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
    for encoding in encodings {
        for len in 0..=data.len() {
            let text = encoding.encode(&data[..len]);
            assert_eq!(encoding.decode(text.as_bytes()).unwrap(), &data[..len]);
        }
    }
}

#[test]
fn base16_decodes_either_case() {
    assert_eq!(BASE16.decode(b"fFaA09").unwrap(), [0xff, 0xaa, 0x09]);
    assert_eq!(BASE16.encode(&[0xff, 0xaa]), "FFAA");
    assert_eq!(
        BASE16.decode(b"ABC").unwrap_err().kind(),
        DecodeErrorKind::Length
    );
    assert_eq!(
        BASE16.decode(b"AG").unwrap_err().kind(),
        DecodeErrorKind::Byte
    );
    // Base32 is case-sensitive.
    assert_eq!(
        BASE32.decode(b"my======").unwrap_err().kind(),
        DecodeErrorKind::Byte
    );
}

#[test]
fn refuses_non_alphabet_bytes() {
    for text in [&b"Zm9v\n"[..], b" Zm9v", b"Zm 9v", b"Zm9\0", b"Zm9\xc3"] {
        let err = BASE64_NOPAD.decode(text).unwrap_err();
        assert_eq!(err.kind(), DecodeErrorKind::Byte, "{text:?}");
    }
    // Padding inside the data is not data.
    let err = BASE64.decode(b"Zg==Zm8=").unwrap_err();
    assert_eq!((err.kind(), err.position()), (DecodeErrorKind::Byte, 2));
    assert_eq!(
        BASE64_NOPAD.decode(b"Zg==").unwrap_err().kind(),
        DecodeErrorKind::Byte
    );
}

#[test]
fn refuses_bad_lengths_and_padding() {
    use DecodeErrorKind::{Length, Padding};
    let cases: [(Encoding, &[u8], DecodeErrorKind); 12] = [
        (BASE64, b"Zg", Length),
        (BASE64, b"Zg=", Length),
        (BASE64, b"Z===", Padding),
        (BASE64, b"====", Padding),
        (BASE64, b"Zm9vY===", Padding),
        (BASE64_NOPAD, b"Z", Length),
        (BASE64_NOPAD, b"Zm9vY", Length),
        (BASE32, b"MY", Length),
        (BASE32, b"M=======", Padding),
        (BASE32, b"MZX=====", Padding),
        (BASE32, b"MZXW6Y==", Padding),
        (BASE32_NOPAD, b"MZXW6Y", Length),
    ];
    for (encoding, text, kind) in cases {
        let err = encoding.decode(text).unwrap_err();
        assert_eq!(err.kind(), kind, "{encoding:?} {text:?}");
        assert!(encoding.decoded_len(text).is_err());
    }
}

#[test]
fn refuses_non_canonical_trailing_bits() {
    // `Zh==` decodes to `f` with non-zero unused bits (§3.5).
    let err = BASE64.decode(b"Zh==").unwrap_err();
    assert_eq!(
        (err.kind(), err.position()),
        (DecodeErrorKind::NonCanonical, 1)
    );
    assert_eq!(
        BASE64.decode(b"Zm9=").unwrap_err().kind(),
        DecodeErrorKind::NonCanonical
    );
    assert_eq!(
        BASE64_NOPAD.decode(b"Zh").unwrap_err().kind(),
        DecodeErrorKind::NonCanonical
    );
    assert_eq!(
        BASE32.decode(b"MZ======").unwrap_err().kind(),
        DecodeErrorKind::NonCanonical
    );
}

#[test]
fn decode_to_appends_and_restores_on_error() {
    let mut out = b"x".to_vec();
    BASE64.decode_to(b"Zm8=", &mut out).unwrap();
    assert_eq!(out, b"xfo");
    assert!(BASE64.decode_to(b"Zm9vYmF!", &mut out).is_err());
    assert_eq!(out, b"xfo");
    let mut text = String::from("a:");
    BASE32.encode_to(b"f", &mut text);
    assert_eq!(text, "a:MY======");
}

#[test]
fn encoded_len_overflow() {
    assert_eq!(BASE64.encoded_len(usize::MAX), None);
    assert_eq!(BASE16.encoded_len(usize::MAX / 2), Some(usize::MAX - 1));
    assert_eq!(BASE16.encoded_len(usize::MAX / 2 + 1), None);
}

#[test]
fn errors_display() {
    let err = BASE64.decode(b"Zm9v!A==").unwrap_err();
    assert_eq!(format!("{err}"), "invalid byte at offset 4 of encoded data");
    assert_eq!(format!("{BASE64URL_NOPAD:?}"), "BASE64URL_NOPAD");
}

#[test]
fn lenient_decoding() {
    // Missing padding and non-zero unused bits are accepted.
    assert_eq!(BASE64.decode_lenient(b"Zg").unwrap(), b"f");
    assert_eq!(BASE64.decode_lenient(b"Zh==").unwrap(), b"f");
    assert_eq!(BASE64.decode_lenient(b"Zh").unwrap(), b"f");
    assert_eq!(BASE64.decode_lenient(b"Zm9vYmFy").unwrap(), b"foobar");
    assert_eq!(BASE32.decode_lenient(b"MZ").unwrap(), b"f");
    assert_eq!(BASE64_NOPAD.decode_lenient(b"Zh").unwrap(), b"f");
    // Padding that is present must still be right, and the alphabet holds.
    use DecodeErrorKind::{Byte, Length, Padding};
    let cases: [(Encoding, &[u8], DecodeErrorKind); 6] = [
        (BASE64, b"Zg=", Length),
        (BASE64, b"Z===", Padding),
        (BASE64, b"Z", Length),
        (BASE64, b"Zg==\n", Byte),
        (BASE64, b"Zm 9v", Byte),
        (BASE64_NOPAD, b"Zg==", Byte),
    ];
    for (encoding, text, kind) in cases {
        let err = encoding.decode_lenient(text).unwrap_err();
        assert_eq!(err.kind(), kind, "{encoding:?} {text:?}");
    }
    let mut out = b"x".to_vec();
    assert!(BASE64.decode_lenient_to(b"Z", &mut out).is_err());
    BASE64.decode_lenient_to(b"Zm8", &mut out).unwrap();
    assert_eq!(out, b"xfo");
}
