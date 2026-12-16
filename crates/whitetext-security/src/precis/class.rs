//! The string classes of PRECIS (RFC 8264 §4) and their behavioural rules:
//! the derived property (§8) and the context rules of the CONTEXTJ and
//! CONTEXTO code points (RFC 5892 Appendix A).
//!
//! The context rules are ported from browntls
//! (`crates/browntls-core/src/pwd/prep.rs` of OxiBelt/browntls,
//! Apache-2.0).

use super::Error;
use super::unicode::{self, JoiningType, Property, Script};

/// A PRECIS string class (RFC 8264 §4).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StringClass {
    /// The IdentifierClass (§4.2): letters, digits and printable ASCII,
    /// for usernames and other identifiers.
    Identifier,
    /// The FreeformClass (§4.3): also spaces, symbols, punctuation and
    /// code points with compatibility equivalents, for passwords and
    /// other free-form strings.
    Freeform,
}

/// The value of the PRECIS derived property of a code point in a string
/// class (RFC 8264 §8).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DerivedProperty {
    /// PVALID: valid in every string class.
    Pvalid,
    /// FREE_PVAL: valid in the FreeformClass (and ID_DIS in the
    /// IdentifierClass).
    FreePval,
    /// ID_DIS: disallowed in the IdentifierClass (and FREE_PVAL in the
    /// FreeformClass).
    IdDis,
    /// CONTEXTJ: a join control, valid where its context rule holds.
    ContextJ,
    /// CONTEXTO: valid where its context rule holds.
    ContextO,
    /// DISALLOWED in every string class.
    Disallowed,
    /// UNASSIGNED in the Unicode version of this crate, and so disallowed.
    Unassigned,
}

impl DerivedProperty {
    /// Whether the code point is valid in the string class, without a
    /// context rule (PVALID or the class's own `*_PVAL`).
    pub const fn is_valid(self) -> bool {
        matches!(self, Self::Pvalid | Self::FreePval)
    }
}

impl StringClass {
    /// The derived property of `c` in this string class (RFC 8264 §8),
    /// from the Unicode 18.0 tables of this crate.
    pub fn derived_property(self, c: char) -> DerivedProperty {
        match (unicode::property(c), self) {
            (Property::Pvalid, _) => DerivedProperty::Pvalid,
            (Property::FreePval, Self::Freeform) => DerivedProperty::FreePval,
            (Property::FreePval, Self::Identifier) => DerivedProperty::IdDis,
            (Property::ContextJ, _) => DerivedProperty::ContextJ,
            (Property::ContextO, _) => DerivedProperty::ContextO,
            (Property::Disallowed, _) => DerivedProperty::Disallowed,
            (Property::Unassigned, _) => DerivedProperty::Unassigned,
        }
    }

    /// Checks the behavioural rules of the string class (RFC 8264 §7, step
    /// 6) on `input`: every code point is valid, or is a CONTEXTJ or
    /// CONTEXTO code point whose context rule holds. The empty string
    /// passes; the profiles refuse it themselves.
    ///
    /// This applies no mapping or normalisation: a profile does that
    /// first (see the profiles of [`super`]).
    pub fn check(self, input: &str) -> Result<(), Error> {
        let chars: unicode::Chars = super::chars(input);
        self.check_chars(&chars)
    }

    /// The code point check of preparation: `c`, at `position`, is not
    /// disallowed or unassigned. The context rules need the final string
    /// and run in [`Self::check_chars`].
    pub(super) fn check_code_point(self, c: char, position: usize) -> Result<(), Error> {
        match self.derived_property(c) {
            DerivedProperty::Unassigned => Err(Error::Unassigned {
                code_point: c,
                position,
            }),
            DerivedProperty::Disallowed | DerivedProperty::IdDis => Err(Error::Disallowed {
                code_point: c,
                position,
            }),
            _ => Ok(()),
        }
    }

    pub(super) fn check_chars(self, chars: &[char]) -> Result<(), Error> {
        let whole = Whole::of(chars);
        for (position, &c) in chars.iter().enumerate() {
            let allowed = match self.derived_property(c) {
                DerivedProperty::ContextJ => context_j(chars, position),
                DerivedProperty::ContextO => context_o(chars, position, &whole),
                _ => {
                    self.check_code_point(c, position)?;
                    true
                }
            };
            if !allowed {
                return Err(Error::ContextRule {
                    code_point: c,
                    position,
                });
            }
        }
        Ok(())
    }
}

/// The canonical combining class of a virama.
const VIRAMA: u8 = 9;

/// RFC 5892 Appendix A.1 (ZERO WIDTH NON-JOINER) and A.2 (ZERO WIDTH
/// JOINER).
fn context_j(chars: &[char], at: usize) -> bool {
    let before = at.checked_sub(1).and_then(|i| chars.get(i)).copied();
    if before.is_some_and(|c| unicode::combining_class(u32::from(c)) == VIRAMA) {
        return true;
    }
    if chars.get(at) != Some(&'\u{200c}') {
        return false;
    }
    // (Joining_Type:{L,D})(Joining_Type:T)*‌
    // (Joining_Type:T)*(Joining_Type:{R,D})
    let transparent = |c: &&char| unicode::joining_type(**c) == Some(JoiningType::T);
    let left = chars
        .get(..at)
        .unwrap_or(&[])
        .iter()
        .rev()
        .find(|c| !transparent(c));
    let right = chars
        .get(at + 1..)
        .unwrap_or(&[])
        .iter()
        .find(|c| !transparent(c));
    let joins_left = left.is_some_and(|&c| {
        matches!(
            unicode::joining_type(c),
            Some(JoiningType::L | JoiningType::D)
        )
    });
    let joins_right = right.is_some_and(|&c| {
        matches!(
            unicode::joining_type(c),
            Some(JoiningType::R | JoiningType::D)
        )
    });
    joins_left && joins_right
}

/// What the CONTEXTO rules that look at the whole string need, found in
/// one pass so that a string of such code points costs linear time.
struct Whole {
    /// A Hiragana, Katakana or Han code point (A.7).
    kana_or_han: bool,
    /// An ARABIC-INDIC DIGIT (A.8, A.9).
    arabic_indic: bool,
    /// An EXTENDED ARABIC-INDIC DIGIT (A.8, A.9).
    extended_arabic_indic: bool,
}

impl Whole {
    fn of(chars: &[char]) -> Self {
        let mut whole = Self {
            kana_or_han: false,
            arabic_indic: false,
            extended_arabic_indic: false,
        };
        for &c in chars {
            match c {
                '\u{0660}'..='\u{0669}' => whole.arabic_indic = true,
                '\u{06f0}'..='\u{06f9}' => whole.extended_arabic_indic = true,
                _ => {}
            }
            whole.kana_or_han |= matches!(
                unicode::script(c),
                Some(Script::Hiragana | Script::Katakana | Script::Han)
            );
        }
        whole
    }
}

/// RFC 5892 Appendix A.3 to A.9.
fn context_o(chars: &[char], at: usize, whole: &Whole) -> bool {
    let before = at.checked_sub(1).and_then(|i| chars.get(i)).copied();
    let after = chars.get(at + 1).copied();
    let script_is = |c: Option<char>, script| c.and_then(unicode::script) == Some(script);
    match chars.get(at) {
        // MIDDLE DOT, between two 'l' (Catalan).
        Some('\u{00b7}') => before == Some('l') && after == Some('l'),
        // GREEK LOWER NUMERAL SIGN (KERAIA), before a Greek code point.
        Some('\u{0375}') => script_is(after, Script::Greek),
        // HEBREW PUNCTUATION GERESH and GERSHAYIM, after a Hebrew one.
        Some('\u{05f3}' | '\u{05f4}') => script_is(before, Script::Hebrew),
        // KATAKANA MIDDLE DOT, with a Hiragana, Katakana or Han code point.
        Some('\u{30fb}') => whole.kana_or_han,
        // ARABIC-INDIC and EXTENDED ARABIC-INDIC DIGITS do not mix.
        Some('\u{0660}'..='\u{0669}') => !whole.extended_arabic_indic,
        Some('\u{06f0}'..='\u{06f9}') => !whole.arabic_indic,
        // A CONTEXTO code point without a rule is invalid (RFC 8264 §8).
        _ => false,
    }
}
