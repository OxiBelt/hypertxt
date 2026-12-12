//! Conformance of the Unicode algorithms: normalisation form C against
//! the Unicode conformance file, and every profile on every scalar value
//! against the generator's reference implementation.

use alloc::string::String;
use alloc::vec::Vec;

use sha2::Digest;

use super::{
    BidiClass, JoiningType, Property, Script, bidi_class, expected, joining_type, nfc,
    non_ascii_space, property, script, to_lowercase, width_map,
};
use crate::precis::{OpaqueString, UsernameCaseMapped, UsernameCasePreserved};

const FIXTURE: &str = include_str!("../../../tests/fixtures/precis/normalization.txt");

/// The digest of the generator's `digest`: each input's UTF-8, then 0xff
/// for an error, or the result's length (u32, big-endian) and UTF-8.
fn digest<E>(mut enforce: impl FnMut(&str) -> Result<String, E>) -> String {
    let mut hash = sha2::Sha256::new();
    let mut buf = [0u8; 4];
    for c in (0..=0x10_ffff).filter_map(char::from_u32) {
        let source = c.encode_utf8(&mut buf);
        hash.update(source.as_bytes());
        match enforce(source) {
            Ok(result) => {
                let len = u32::try_from(result.len()).unwrap();
                hash.update(len.to_be_bytes());
                hash.update(result.as_bytes());
            }
            Err(_) => hash.update([0xff]),
        }
    }
    hash.finalize()
        .iter()
        .map(|b| alloc::format!("{b:02x}"))
        .collect()
}

fn normalize(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    nfc(&chars).iter().collect()
}

fn decode(column: &str) -> String {
    column
        .split_whitespace()
        .map(|cp| char::from_u32(u32::from_str_radix(cp, 16).unwrap()).unwrap())
        .collect()
}

/// Parts 0 and 2 to 5 of NormalizationTest.txt.
#[test]
fn normalization_sequences() {
    let mut count = 0;
    for line in FIXTURE.lines().filter(|l| !l.starts_with('#')) {
        let columns: Vec<&str> = line.split(';').collect();
        let [source, expected] = columns.as_slice() else {
            panic!("bad line {line}");
        };
        let (source, expected) = (decode(source), decode(expected));
        assert_eq!(normalize(&source), expected, "{line}");
        // Normalising twice changes nothing.
        assert_eq!(normalize(&expected), expected, "{line}");
        count += 1;
    }
    assert!(count > 2500, "{count}");
}

/// Every scalar value alone, against Part 1 of NormalizationTest.txt
/// through the generator's digest.
#[test]
fn normalization_of_every_scalar_value() {
    assert_eq!(digest(|s| Ok::<_, ()>(normalize(s))), expected::NFC_ALL);
}

#[test]
fn hangul() {
    // U+D4DB = U+1111 U+1171 U+11B6 (UAX #15 §3.12 example).
    assert_eq!(normalize("\u{1111}\u{1171}\u{11b6}"), "\u{d4db}");
    assert_eq!(normalize("\u{d4db}"), "\u{d4db}");
    // An LV syllable takes a trailing jamo; an LVT one does not.
    assert_eq!(normalize("\u{ac00}\u{11a8}"), "\u{ac01}");
    assert_eq!(normalize("\u{ac01}\u{11a8}"), "\u{ac01}\u{11a8}");
    // U+11A7 is not a trailing consonant.
    assert_eq!(normalize("\u{ac00}\u{11a7}"), "\u{ac00}\u{11a7}");
}

#[test]
fn canonical_ordering_is_stable() {
    // A long run of non-starters with equal and different classes: the
    // classes are sorted and equal ones keep their order.
    let mut source = String::from("a");
    for _ in 0..100 {
        // COMBINING ACUTE ACCENT (230), COMBINING CEDILLA (202),
        // COMBINING GRAVE ACCENT (230).
        source.push_str("\u{0301}\u{0327}\u{0300}");
    }
    // The cedillas (202) move before the accents (230), which keep their
    // order; the first acute accent then composes with the 'a', since
    // only marks of a lower class stand between them, and nothing else
    // composes.
    let mut expected = String::from("\u{00e1}");
    expected.extend(core::iter::repeat_n('\u{0327}', 100));
    expected.push('\u{0300}');
    for _ in 1..100 {
        expected.push_str("\u{0301}\u{0300}");
    }
    assert_eq!(normalize(&source), expected);
}

/// The profiles on every scalar value, against the generator's reference
/// implementation of RFC 8265.
#[test]
fn profiles_of_every_scalar_value() {
    assert_eq!(
        digest(|s| UsernameCaseMapped.enforce(s)),
        expected::USERNAME_CASE_MAPPED_ALL
    );
    assert_eq!(
        digest(|s| UsernameCasePreserved.enforce(s)),
        expected::USERNAME_CASE_PRESERVED_ALL
    );
    assert_eq!(
        digest(|s| OpaqueString.enforce(s)),
        expected::OPAQUE_STRING_ALL
    );
}

#[test]
fn derived_property() {
    assert_eq!(property('a'), Property::Pvalid);
    assert_eq!(property('~'), Property::Pvalid);
    assert_eq!(property(' '), Property::FreePval);
    // HasCompat: ROMAN NUMERAL FOUR, FULLWIDTH LATIN CAPITAL LETTER A.
    assert_eq!(property('\u{2163}'), Property::FreePval);
    assert_eq!(property('\u{ff21}'), Property::FreePval);
    // Symbols and punctuation outside ASCII.
    assert_eq!(property('\u{221e}'), Property::FreePval);
    assert_eq!(property('\u{2666}'), Property::FreePval);
    // Exceptions (RFC 5892 §2.6).
    assert_eq!(property('\u{00df}'), Property::Pvalid);
    assert_eq!(property('\u{03c2}'), Property::Pvalid);
    assert_eq!(property('\u{0640}'), Property::Disallowed);
    assert_eq!(property('\u{00b7}'), Property::ContextO);
    assert_eq!(property('\u{0661}'), Property::ContextO);
    assert_eq!(property('\u{200c}'), Property::ContextJ);
    assert_eq!(property('\u{200d}'), Property::ContextJ);
    // Controls, ignorables, noncharacters, old Hangul jamo, private use,
    // unassigned.
    assert_eq!(property('\u{0007}'), Property::Disallowed);
    assert_eq!(property('\u{00ad}'), Property::Disallowed);
    assert_eq!(property('\u{fdd0}'), Property::Disallowed);
    assert_eq!(property('\u{1100}'), Property::Disallowed);
    assert_eq!(property('\u{e000}'), Property::Disallowed);
    assert_eq!(property('\u{0378}'), Property::Unassigned);
    assert_eq!(property('\u{10ffff}'), Property::Disallowed);
}

#[test]
fn mappings() {
    assert_eq!(width_map('\u{ff21}'), 'A');
    assert_eq!(width_map('\u{ff10}'), '0');
    // HALFWIDTH KATAKANA LETTER KA.
    assert_eq!(width_map('\u{ff76}'), '\u{30ab}');
    assert_eq!(width_map('a'), 'a');
    let lower = |s: &str| -> String {
        let chars: Vec<char> = s.chars().collect();
        to_lowercase(&chars).iter().collect()
    };
    assert_eq!(lower("ABC"), "abc");
    assert_eq!(lower("\u{03a3}"), "\u{03c3}");
    // LATIN CAPITAL LETTER I WITH DOT ABOVE, unconditionally.
    assert_eq!(lower("\u{0130}"), "i\u{0307}");
    // Titlecase DŽ (U+01C5) and uppercase DŽ (U+01C4).
    assert_eq!(lower("\u{01c5}\u{01c4}"), "\u{01c6}\u{01c6}");
    // No language-specific or final-sigma mapping.
    assert_eq!(lower("I\u{03a3}\u{03a3}"), "i\u{03c3}\u{03c3}");
    assert!(non_ascii_space('\u{3000}'));
    assert!(non_ascii_space('\u{00a0}'));
    assert!(!non_ascii_space(' '));
    assert!(!non_ascii_space('\u{200b}'));
}

#[test]
fn character_properties() {
    assert_eq!(bidi_class('a'), BidiClass::L);
    assert_eq!(bidi_class('\u{05d0}'), BidiClass::R);
    assert_eq!(bidi_class('\u{0627}'), BidiClass::Al);
    assert_eq!(bidi_class('\u{0661}'), BidiClass::An);
    assert_eq!(bidi_class('1'), BidiClass::En);
    assert_eq!(bidi_class('+'), BidiClass::Es);
    assert_eq!(bidi_class(','), BidiClass::Cs);
    assert_eq!(bidi_class('$'), BidiClass::Et);
    assert_eq!(bidi_class('!'), BidiClass::On);
    assert_eq!(bidi_class('\u{00ad}'), BidiClass::Bn);
    assert_eq!(bidi_class('\u{0300}'), BidiClass::Nsm);
    assert_eq!(bidi_class(' '), BidiClass::Other);
    assert_eq!(joining_type('\u{0628}'), Some(JoiningType::D));
    assert_eq!(joining_type('\u{0627}'), Some(JoiningType::R));
    assert_eq!(joining_type('\u{064e}'), Some(JoiningType::T));
    assert_eq!(joining_type('a'), None);
    assert_eq!(script('\u{03b1}'), Some(Script::Greek));
    assert_eq!(script('\u{05d0}'), Some(Script::Hebrew));
    assert_eq!(script('\u{3042}'), Some(Script::Hiragana));
    assert_eq!(script('\u{30ab}'), Some(Script::Katakana));
    assert_eq!(script('\u{4e00}'), Some(Script::Han));
    assert_eq!(script('a'), None);
}
