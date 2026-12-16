//! Base16, base32 and base64 data encodings (RFC 4648).
//!
//! HTTP carries binary data in text through these encodings: `Basic`
//! credentials and `token68` (RFC 9110 §11.2) use base64, byte sequences of
//! structured fields (RFC 9651) and digest fields (RFC 9530) use base64, and
//! some authentication schemes and URIs use the URL- and filename-safe
//! alphabet. Each [`Encoding`] is one alphabet with or without padding:
//!
//! | Constant | Alphabet | Padding |
//! |---|---|---|
//! | [`BASE64`] | base64 (§4) | `=` |
//! | [`BASE64_NOPAD`] | base64 (§4) | none (§3.2) |
//! | [`BASE64URL`] | base64url (§5) | `=` |
//! | [`BASE64URL_NOPAD`] | base64url (§5) | none (§3.2) |
//! | [`BASE32`] | base32 (§6) | `=` |
//! | [`BASE32_NOPAD`] | base32 (§6) | none |
//! | [`BASE32HEX`] | base32hex (§7) | `=` |
//! | [`BASE32HEX_NOPAD`] | base32hex (§7) | none |
//! | [`BASE16`] | base16 (§8) | not used |
//!
//! Decoding is strict: bytes outside the alphabet (line breaks and
//! whitespace included) are refused, as §3.3 asks unless a specification
//! that refers to RFC 4648 says otherwise; padding must be exactly what the
//! encoding produces (required with padding, refused without); and the
//! unused bits of the last character must be zero, which §3.5 allows a
//! decoder to require, so that every encoded text decodes to exactly one
//! sequence of bytes and back. Base16
//! decoding accepts both letter cases (§8); the other alphabets are
//! case-sensitive. A caller that must accept more (whitespace, missing
//! padding) normalizes the text before decoding, with the grammar of the
//! specification that allows it; [`Encoding::decode_lenient`] accepts
//! missing padding and non-zero unused bits, for the specifications that
//! ask for that.
//!
//! ```
//! use whitetext_core::encoding::{BASE64, BASE64URL_NOPAD};
//!
//! assert_eq!(BASE64.encode(b"whitetext!"), "d2hpdGV0ZXh0IQ==");
//! assert_eq!(BASE64URL_NOPAD.decode(b"-_8").unwrap(), [0xfb, 0xff]);
//! assert!(BASE64.decode(b"d2hpdGV0ZXh0IQ").is_err()); // padding missing
//! ```

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE32HEX_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
const BASE16_ALPHABET: &[u8; 16] = b"0123456789ABCDEF";

/// A table from bytes to their value in an alphabet, `INVALID` for bytes
/// outside it.
type Table = [u8; 256];

const INVALID: u8 = 0xff;

const fn table(alphabet: &[u8], fold_case: bool) -> Table {
    let mut table = [INVALID; 256];
    let mut i = 0;
    while i < alphabet.len() {
        let c = alphabet[i];
        table[c as usize] = i as u8;
        if fold_case {
            table[c.to_ascii_lowercase() as usize] = i as u8;
        }
        i += 1;
    }
    table
}

const BASE64_TABLE: Table = table(BASE64_ALPHABET, false);
const BASE64URL_TABLE: Table = table(BASE64URL_ALPHABET, false);
const BASE32_TABLE: Table = table(BASE32_ALPHABET, false);
const BASE32HEX_TABLE: Table = table(BASE32HEX_ALPHABET, false);
const BASE16_TABLE: Table = table(BASE16_ALPHABET, true);

/// The alphabets of RFC 4648.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Alphabet {
    Base64,
    Base64Url,
    Base32,
    Base32Hex,
    Base16,
}

impl Alphabet {
    /// Bits per character.
    const fn bits(self) -> u32 {
        match self {
            Self::Base64 | Self::Base64Url => 6,
            Self::Base32 | Self::Base32Hex => 5,
            Self::Base16 => 4,
        }
    }

    /// Characters per quantum: the shortest run of characters that holds a
    /// whole number of bytes (§4: 4, §6: 8, §8: 2).
    const fn quantum(self) -> usize {
        match self {
            Self::Base64 | Self::Base64Url => 4,
            Self::Base32 | Self::Base32Hex => 8,
            Self::Base16 => 2,
        }
    }

    const fn symbols(self) -> &'static [u8] {
        match self {
            Self::Base64 => BASE64_ALPHABET,
            Self::Base64Url => BASE64URL_ALPHABET,
            Self::Base32 => BASE32_ALPHABET,
            Self::Base32Hex => BASE32HEX_ALPHABET,
            Self::Base16 => BASE16_ALPHABET,
        }
    }

    const fn table(self) -> &'static Table {
        match self {
            Self::Base64 => &BASE64_TABLE,
            Self::Base64Url => &BASE64URL_TABLE,
            Self::Base32 => &BASE32_TABLE,
            Self::Base32Hex => &BASE32HEX_TABLE,
            Self::Base16 => &BASE16_TABLE,
        }
    }
}

/// One RFC 4648 encoding: an alphabet, with or without padding.
///
/// The encodings are the constants of this module; see the
/// [module documentation](self).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Encoding {
    alphabet: Alphabet,
    pad: bool,
}

/// The base64 encoding with padding (RFC 4648 §4).
pub const BASE64: Encoding = Encoding::new(Alphabet::Base64, true);
/// The base64 encoding without padding (RFC 4648 §3.2, §4).
pub const BASE64_NOPAD: Encoding = Encoding::new(Alphabet::Base64, false);
/// The URL- and filename-safe base64 encoding with padding (RFC 4648 §5).
pub const BASE64URL: Encoding = Encoding::new(Alphabet::Base64Url, true);
/// The URL- and filename-safe base64 encoding without padding
/// (RFC 4648 §3.2, §5).
pub const BASE64URL_NOPAD: Encoding = Encoding::new(Alphabet::Base64Url, false);
/// The base32 encoding with padding (RFC 4648 §6).
pub const BASE32: Encoding = Encoding::new(Alphabet::Base32, true);
/// The base32 encoding without padding (RFC 4648 §3.2, §6).
pub const BASE32_NOPAD: Encoding = Encoding::new(Alphabet::Base32, false);
/// The base32 encoding with the extended hex alphabet, with padding
/// (RFC 4648 §7).
pub const BASE32HEX: Encoding = Encoding::new(Alphabet::Base32Hex, true);
/// The base32 encoding with the extended hex alphabet, without padding
/// (RFC 4648 §3.2, §7).
pub const BASE32HEX_NOPAD: Encoding = Encoding::new(Alphabet::Base32Hex, false);
/// The base16 encoding (RFC 4648 §8), which encodes in uppercase and
/// decodes either case.
pub const BASE16: Encoding = Encoding::new(Alphabet::Base16, false);

impl Encoding {
    const fn new(alphabet: Alphabet, pad: bool) -> Self {
        Self { alphabet, pad }
    }

    /// Whether the encoding pads its output with `=` to a whole quantum.
    pub const fn is_padded(&self) -> bool {
        self.pad
    }

    /// The length of the encoding of `len` bytes, or `None` if it does not
    /// fit in a `usize`.
    pub const fn encoded_len(&self, len: usize) -> Option<usize> {
        let bits = self.alphabet.bits() as usize;
        let quantum = self.alphabet.quantum();
        // Whole quanta, then the characters of the partial one.
        let quantum_bytes = quantum * bits / 8;
        let rest = len % quantum_bytes;
        let rest_chars = if rest == 0 {
            0
        } else if self.pad {
            quantum
        } else {
            (rest * 8).div_ceil(bits)
        };
        match (len / quantum_bytes).checked_mul(quantum) {
            Some(full) => full.checked_add(rest_chars),
            None => None,
        }
    }

    /// Encodes `input`.
    ///
    /// # Panics
    ///
    /// Panics if the encoded length overflows `usize`, as a `String` of
    /// that length could not be allocated either.
    pub fn encode(&self, input: &[u8]) -> String {
        let mut out = String::new();
        self.encode_to(input, &mut out);
        out
    }

    /// Appends the encoding of `input` to `out`.
    ///
    /// # Panics
    ///
    /// Panics if the encoded length overflows `usize`.
    pub fn encode_to(&self, input: &[u8], out: &mut String) {
        #[allow(clippy::expect_used)]
        let len = self
            .encoded_len(input.len())
            .expect("encoded length overflows usize");
        out.reserve(len);
        let bits = self.alphabet.bits();
        let mask = (1u32 << bits) - 1;
        let symbols = self.alphabet.symbols();
        let start = out.len();
        let mut acc: u32 = 0;
        let mut held: u32 = 0;
        for &byte in input {
            acc = (acc << 8) | u32::from(byte);
            held += 8;
            while held >= bits {
                held -= bits;
                out.push(char::from(symbols[((acc >> held) & mask) as usize]));
            }
            // Keep only the bits not yet written, so `acc` never overflows.
            acc &= (1 << held) - 1;
        }
        if held > 0 {
            out.push(char::from(
                symbols[((acc << (bits - held)) & mask) as usize],
            ));
        }
        if self.pad {
            let quantum = self.alphabet.quantum();
            while !(out.len() - start).is_multiple_of(quantum) {
                out.push('=');
            }
        }
    }

    /// The length of the strict decoding of `input`, after checking its
    /// length, its padding and that every byte is in the alphabet or `=`.
    ///
    /// It does not check where `=` appears or the unused bits, so
    /// [`decode`](Self::decode) can still refuse a text this accepts; and
    /// it applies the strict padding rules, so it refuses texts that
    /// [`decode_lenient`](Self::decode_lenient) accepts.
    pub fn decoded_len(&self, input: &[u8]) -> Result<usize, DecodeError> {
        self.data_len(input, self.pad)
            .map(|chars| chars * self.alphabet.bits() as usize / 8)
    }

    /// Decodes `input`.
    pub fn decode(&self, input: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut out = Vec::new();
        self.decode_to(input, &mut out)?;
        Ok(out)
    }

    /// Appends the decoding of `input` to `out`. On error, `out` is left as
    /// it was.
    pub fn decode_to(&self, input: &[u8], out: &mut Vec<u8>) -> Result<(), DecodeError> {
        self.decode_with(input, out, false)
    }

    /// Decodes `input` as some specifications ask a recipient to: padding
    /// may be left out even if the encoding pads (where present, it must be
    /// right), and non-zero unused bits in the last character are ignored.
    /// Bytes outside the alphabet are still refused.
    ///
    /// For example, structured-field byte sequences (RFC 9651 §4.2.7) are
    /// parsed this way. Never use it where a value is compared or signed in
    /// its encoded form, since several texts decode to the same bytes.
    pub fn decode_lenient(&self, input: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut out = Vec::new();
        self.decode_with(input, &mut out, true)?;
        Ok(out)
    }

    /// Appends the lenient decoding of `input` to `out` (see
    /// [`decode_lenient`](Self::decode_lenient)). On error, `out` is left
    /// as it was.
    pub fn decode_lenient_to(&self, input: &[u8], out: &mut Vec<u8>) -> Result<(), DecodeError> {
        self.decode_with(input, out, true)
    }

    fn decode_with(
        &self,
        input: &[u8],
        out: &mut Vec<u8>,
        lenient: bool,
    ) -> Result<(), DecodeError> {
        // Without its padding, a text is checked as an unpadded one.
        let pad = self.pad && !(lenient && input.last() != Some(&b'='));
        let chars = self.data_len(input, pad)?;
        let start = out.len();
        out.reserve(chars * self.alphabet.bits() as usize / 8);
        let result = self.decode_data(&input[..chars], out, lenient);
        if result.is_err() {
            out.truncate(start);
        }
        result
    }

    /// The number of data characters at the front of `input`: checks the
    /// length and the padding, required if `pad` and refused otherwise.
    fn data_len(&self, input: &[u8], pad: bool) -> Result<usize, DecodeError> {
        // Bytes that cannot appear anywhere come first, so that a stray line
        // break is reported as such rather than as a bad length.
        let table = self.alphabet.table();
        if let Some(i) = input
            .iter()
            .position(|&b| table[usize::from(b)] == INVALID && !(pad && b == b'='))
        {
            return Err(DecodeError::new(DecodeErrorKind::Byte, i));
        }
        let quantum = self.alphabet.quantum();
        let data = if pad {
            if !input.len().is_multiple_of(quantum) {
                return Err(DecodeError::new(DecodeErrorKind::Length, input.len()));
            }
            let pad = input.iter().rev().take_while(|&&b| b == b'=').count();
            // A quantum is never all padding.
            if pad >= quantum {
                return Err(DecodeError::new(
                    DecodeErrorKind::Padding,
                    input.len() - pad,
                ));
            }
            input.len() - pad
        } else {
            input.len()
        };
        // The characters of the last quantum must hold a whole number of
        // bytes, with fewer unused bits than a character carries.
        let bits = self.alphabet.bits() as usize;
        let rest = data % quantum;
        if rest != 0 && rest * bits % 8 >= bits {
            let kind = if pad {
                DecodeErrorKind::Padding
            } else {
                DecodeErrorKind::Length
            };
            return Err(DecodeError::new(kind, data));
        }
        Ok(data)
    }

    fn decode_data(
        &self,
        data: &[u8],
        out: &mut Vec<u8>,
        lenient: bool,
    ) -> Result<(), DecodeError> {
        let bits = self.alphabet.bits();
        let table = self.alphabet.table();
        let mut acc: u32 = 0;
        let mut held: u32 = 0;
        for (i, &c) in data.iter().enumerate() {
            let value = table[usize::from(c)];
            if value == INVALID {
                return Err(DecodeError::new(DecodeErrorKind::Byte, i));
            }
            acc = (acc << bits) | u32::from(value);
            held += bits;
            if held >= 8 {
                held -= 8;
                out.push((acc >> held) as u8);
                acc &= (1 << held) - 1;
            }
        }
        // The unused low bits of the last character must be zero (§3.5).
        if acc != 0 && !lenient {
            return Err(DecodeError::new(
                DecodeErrorKind::NonCanonical,
                data.len().saturating_sub(1),
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for Encoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match (self.alphabet, self.pad) {
            (Alphabet::Base64, true) => "BASE64",
            (Alphabet::Base64, false) => "BASE64_NOPAD",
            (Alphabet::Base64Url, true) => "BASE64URL",
            (Alphabet::Base64Url, false) => "BASE64URL_NOPAD",
            (Alphabet::Base32, true) => "BASE32",
            (Alphabet::Base32, false) => "BASE32_NOPAD",
            (Alphabet::Base32Hex, true) => "BASE32HEX",
            (Alphabet::Base32Hex, false) => "BASE32HEX_NOPAD",
            (Alphabet::Base16, _) => "BASE16",
        };
        f.write_str(name)
    }
}

/// Why a text is not a valid encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecodeErrorKind {
    /// A byte outside the alphabet, padding included where it may not
    /// appear.
    Byte,
    /// A length no encoding produces.
    Length,
    /// Padding missing, in excess or of a length no encoding produces.
    Padding,
    /// The unused bits of the last character are not zero (§3.5), so the
    /// text is not the canonical encoding of any bytes.
    NonCanonical,
}

/// A text that is not a valid encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeError {
    kind: DecodeErrorKind,
    position: usize,
}

impl DecodeError {
    const fn new(kind: DecodeErrorKind, position: usize) -> Self {
        Self { kind, position }
    }

    /// What is wrong.
    pub fn kind(&self) -> DecodeErrorKind {
        self.kind
    }

    /// The offset in the input of the offending byte, or where the input
    /// stops being valid.
    pub fn position(&self) -> usize {
        self.position
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            DecodeErrorKind::Byte => "invalid byte",
            DecodeErrorKind::Length => "invalid length",
            DecodeErrorKind::Padding => "invalid padding",
            DecodeErrorKind::NonCanonical => "non-zero trailing bits",
        };
        write!(f, "{what} at offset {} of encoded data", self.position)
    }
}

impl core::error::Error for DecodeError {}

#[cfg(test)]
#[path = "encoding_tests.rs"]
mod tests;
