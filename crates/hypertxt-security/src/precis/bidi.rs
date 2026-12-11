//! The Bidi Rule of RFC 5893 §2, the directionality rule of the username
//! profiles (RFC 8265 §3.3.1, §3.4.1).

use super::unicode::{BidiClass, bidi_class};

/// Whether `chars` satisfies the directionality rule of the username
/// profiles: a string without right-to-left code points needs nothing; a
/// string with one must meet the six conditions of the Bidi Rule.
///
/// A right-to-left code point is one of Bidi class R, AL or AN, the
/// classes that make a label an "RTL label" in RFC 5893 §1.4. A string
/// that holds one and starts with an L code point is an LTR label in the
/// terms of the rule and fails its condition 5.
pub(super) fn satisfies(chars: &[char]) -> bool {
    use BidiClass::{Al, An, Bn, Cs, En, Es, Et, L, Nsm, On, R};

    if !chars.iter().any(|&c| matches!(bidi_class(c), R | Al | An)) {
        return true;
    }
    // 1. The first code point has the Bidi property L, R or AL.
    let rtl = match chars.first().map(|&c| bidi_class(c)) {
        Some(L) => false,
        Some(R | Al) => true,
        _ => return false,
    };
    let (mut en, mut an) = (false, false);
    for &c in chars {
        let class = bidi_class(c);
        // 2. In an RTL label, only R, AL, AN, EN, ES, CS, ET, ON, BN and
        // NSM; 5. in an LTR label, only L, EN, ES, CS, ET, ON, BN and NSM.
        let allowed = if rtl {
            matches!(class, R | Al | An | En | Es | Cs | Et | On | Bn | Nsm)
        } else {
            matches!(class, L | En | Es | Cs | Et | On | Bn | Nsm)
        };
        if !allowed {
            return false;
        }
        en |= class == En;
        an |= class == An;
    }
    // 4. In an RTL label, EN and AN do not both occur.
    if rtl && en && an {
        return false;
    }
    // 3. An RTL label ends with R, AL, EN or AN, and 6. an LTR label with
    // L or EN, followed by zero or more NSM.
    let last = chars
        .iter()
        .map(|&c| bidi_class(c))
        .rfind(|&class| class != Nsm);
    if rtl {
        matches!(last, Some(R | Al | En | An))
    } else {
        matches!(last, Some(L | En))
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::satisfies;

    fn bidi(s: &str) -> bool {
        satisfies(&s.chars().collect::<Vec<_>>())
    }

    #[test]
    fn left_to_right_strings_need_nothing() {
        assert!(bidi(""));
        assert!(bidi("juliet"));
        // Without a right-to-left code point, even a leading digit or a
        // trailing punctuation mark passes.
        assert!(bidi("1abc!"));
        assert!(bidi("-"));
    }

    #[test]
    fn right_to_left_strings() {
        // HEBREW LETTER ALEF, BET (R).
        assert!(bidi("\u{05d0}\u{05d1}"));
        // ARABIC LETTER ALEF (AL) with a trailing digit (EN).
        assert!(bidi("\u{0627}1"));
        // An Arabic-Indic digit (AN) after an Arabic letter.
        assert!(bidi("\u{0628}\u{0661}"));
        // A trailing NSM after the last strong code point:
        // ARABIC FATHA (NSM).
        assert!(bidi("\u{0628}\u{064e}"));
        // Punctuation (ON) inside.
        assert!(bidi("\u{05d0}-\u{05d1}"));
    }

    #[test]
    fn right_to_left_failures() {
        // 1. A leading digit (EN) or Arabic-Indic digit (AN).
        assert!(!bidi("1\u{05d0}"));
        assert!(!bidi("\u{0661}"));
        // 2. An L code point in an RTL label.
        assert!(!bidi("\u{05d0}a"));
        // 3. Ending with ON.
        assert!(!bidi("\u{05d0}-"));
        // 4. EN and AN together.
        assert!(!bidi("\u{0627}1\u{0661}"));
        // 5. An R code point in an LTR label.
        assert!(!bidi("a\u{05d0}"));
        // 6 does not arise once 5 holds: an LTR label with a
        // right-to-left code point already fails 5.
        assert!(!bidi("a\u{0661}"));
    }
}
