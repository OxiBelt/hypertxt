//! Tests of the profiles, the string classes and the context rules.

use alloc::format;

use super::*;

const MAPPED: UsernameCaseMapped = UsernameCaseMapped;
const PRESERVED: UsernameCasePreserved = UsernameCasePreserved;
const OPAQUE: OpaqueString = OpaqueString;

fn disallowed(code_point: char, position: usize) -> Error {
    Error::Disallowed {
        code_point,
        position,
    }
}

fn context(code_point: char, position: usize) -> Error {
    Error::ContextRule {
        code_point,
        position,
    }
}

/// RFC 8265 §3.6, Table 1: legal userparts, under both username profiles.
#[test]
fn rfc8265_legal_userparts() {
    for userpart in [
        "juliet@example.com",
        "fussball",
        "fu\u{00df}ball",
        "\u{03c0}",
        "\u{03a3}",
        "\u{03c3}",
        "\u{03c2}",
    ] {
        assert_eq!(PRESERVED.enforce(userpart).as_deref(), Ok(userpart));
        assert!(MAPPED.enforce(userpart).is_ok(), "{userpart}");
    }
    // Example 5 maps to example 6; neither matches example 7.
    assert_eq!(MAPPED.enforce("\u{03a3}").as_deref(), Ok("\u{03c3}"));
    assert_eq!(MAPPED.compare("\u{03a3}", "\u{03c3}"), Ok(true));
    assert_eq!(MAPPED.compare("\u{03a3}", "\u{03c2}"), Ok(false));
    assert_eq!(MAPPED.compare("\u{03c3}", "\u{03c2}"), Ok(false));
    assert_eq!(PRESERVED.compare("\u{03a3}", "\u{03c3}"), Ok(false));
    // Examples 2 and 3 differ.
    assert_eq!(MAPPED.compare("fussball", "fu\u{00df}ball"), Ok(false));
}

/// RFC 8265 §3.6, Table 2: strings that are not userparts.
#[test]
fn rfc8265_illegal_userparts() {
    for profile in [|s: &str| MAPPED.enforce(s), |s: &str| PRESERVED.enforce(s)] {
        // 8: SPACE is disallowed in the IdentifierClass.
        assert_eq!(profile("foo bar"), Err(disallowed(' ', 3)));
        // 9: zero length.
        assert_eq!(profile(""), Err(Error::Empty));
        // 10: ROMAN NUMERAL FOUR has a compatibility equivalent.
        assert_eq!(profile("henry\u{2163}"), Err(disallowed('\u{2163}', 5)));
        // 11: INFINITY is a symbol.
        assert_eq!(profile("\u{221e}"), Err(disallowed('\u{221e}', 0)));
    }
}

/// RFC 8265 §4.3, Tables 3 and 4: legal and illegal passwords.
#[test]
fn rfc8265_passwords() {
    for password in [
        "correct horse battery staple",
        "Correct Horse Battery Staple",
        "\u{03c0}\u{00df}\u{00e5}",
        "Jack of \u{2666}s",
    ] {
        assert_eq!(OPAQUE.enforce(password).as_deref(), Ok(password));
    }
    // 13 differs by case from 12.
    assert_eq!(
        OPAQUE.compare(
            "correct horse battery staple",
            "Correct Horse Battery Staple"
        ),
        Ok(false)
    );
    // 16: OGHAM SPACE MARK is mapped to SPACE.
    assert_eq!(OPAQUE.enforce("foo\u{1680}bar").as_deref(), Ok("foo bar"));
    assert_eq!(OPAQUE.compare("foo\u{1680}bar", "foo bar"), Ok(true));
    // 17: zero length; 18: TAB is a control.
    assert_eq!(OPAQUE.enforce(""), Err(Error::Empty));
    assert_eq!(
        OPAQUE.enforce("my cat is a \tby"),
        Err(disallowed('\t', 12))
    );
}

#[test]
fn width_mapping() {
    // Usernames map fullwidth and halfwidth code points, already in
    // preparation; passwords keep them.
    assert_eq!(PRESERVED.prepare("\u{ff21}\u{ff42}c").as_deref(), Ok("Abc"));
    assert_eq!(PRESERVED.enforce("\u{ff21}\u{ff42}c").as_deref(), Ok("Abc"));
    assert_eq!(MAPPED.enforce("\u{ff21}\u{ff42}c").as_deref(), Ok("abc"));
    assert_eq!(
        OPAQUE.enforce("\u{ff21}\u{ff42}c").as_deref(),
        Ok("\u{ff21}\u{ff42}c")
    );
    // HALFWIDTH KATAKANA LETTER KA and VOICED SOUND MARK compose after
    // the mapping: KATAKANA LETTER GA.
    assert_eq!(
        PRESERVED.enforce("\u{ff76}\u{ff9e}").as_deref(),
        Ok("\u{30ac}")
    );
}

#[test]
fn case_mapping() {
    assert_eq!(MAPPED.enforce("Juliet").as_deref(), Ok("juliet"));
    assert_eq!(PRESERVED.enforce("Juliet").as_deref(), Ok("Juliet"));
    assert_eq!(MAPPED.compare("JULIET", "juliet"), Ok(true));
    assert_eq!(PRESERVED.compare("JULIET", "juliet"), Ok(false));
    // The unconditional full mapping of SpecialCasing.txt.
    assert_eq!(MAPPED.enforce("\u{0130}").as_deref(), Ok("i\u{0307}"));
    assert_eq!(
        MAPPED.enforce("\u{03a9}\u{0416}").as_deref(),
        Ok("\u{03c9}\u{0436}")
    );
    // Titlecase code points (LATIN CAPITAL LETTER D WITH SMALL LETTER Z
    // WITH CARON) have compatibility equivalents: preparation refuses
    // them before case mapping could apply.
    assert_eq!(MAPPED.enforce("\u{01c5}"), Err(disallowed('\u{01c5}', 0)));
}

#[test]
fn normalization() {
    for enforce in [
        |s: &str| MAPPED.enforce(s),
        |s: &str| PRESERVED.enforce(s),
        |s: &str| OPAQUE.enforce(s),
    ] {
        assert_eq!(enforce("e\u{0301}").as_deref(), Ok("\u{00e9}"));
        assert_eq!(enforce("\u{00e9}").as_deref(), Ok("\u{00e9}"));
    }
    assert_eq!(OPAQUE.compare("e\u{0301}", "\u{00e9}"), Ok(true));
    // Case mapping runs before normalisation: E + COMBINING ACUTE
    // becomes é.
    assert_eq!(MAPPED.enforce("E\u{0301}").as_deref(), Ok("\u{00e9}"));
    // Preparation does not normalise.
    assert_eq!(OPAQUE.prepare("e\u{0301}").as_deref(), Ok("e\u{0301}"));
}

#[test]
fn preparation() {
    assert_eq!(MAPPED.prepare("Juliet").as_deref(), Ok("Juliet"));
    assert_eq!(MAPPED.prepare("a b"), Err(disallowed(' ', 1)));
    assert_eq!(OPAQUE.prepare("a b").as_deref(), Ok("a b"));
    assert_eq!(OPAQUE.prepare("a\u{3000}b").as_deref(), Ok("a\u{3000}b"));
    assert_eq!(OPAQUE.prepare("a\u{7}"), Err(disallowed('\u{7}', 1)));
    assert_eq!(
        OPAQUE.prepare("a\u{0378}"),
        Err(Error::Unassigned {
            code_point: '\u{0378}',
            position: 1
        })
    );
    // Preparation leaves the empty string and the context rules to
    // enforcement.
    assert_eq!(OPAQUE.prepare("").as_deref(), Ok(""));
    assert_eq!(PRESERVED.prepare("L\u{00b7}L").as_deref(), Ok("L\u{00b7}L"));
}

#[test]
fn disallowed_code_points() {
    // Private use, noncharacters, ignorables, old Hangul jamo, surrogate
    // code points cannot occur in `str`.
    for c in ['\u{e000}', '\u{fdd0}', '\u{00ad}', '\u{1100}', '\u{0640}'] {
        let s = format!("a{c}");
        assert_eq!(OPAQUE.enforce(&s), Err(disallowed(c, 1)), "{c:?}");
        assert_eq!(MAPPED.enforce(&s), Err(disallowed(c, 1)), "{c:?}");
    }
    // Unassigned in Unicode 18.0.
    assert_eq!(
        PRESERVED.enforce("\u{0378}"),
        Err(Error::Unassigned {
            code_point: '\u{0378}',
            position: 0
        })
    );
}

#[test]
fn directionality() {
    // HEBREW LETTER ALEF, BET.
    let hebrew = "\u{05d0}\u{05d1}";
    assert_eq!(PRESERVED.enforce(hebrew).as_deref(), Ok(hebrew));
    assert_eq!(PRESERVED.enforce("\u{05d0}1").as_deref(), Ok("\u{05d0}1"));
    assert_eq!(MAPPED.enforce("a\u{05d0}"), Err(Error::BidiRule));
    assert_eq!(MAPPED.enforce("1\u{05d0}"), Err(Error::BidiRule));
    assert_eq!(PRESERVED.enforce("\u{05d0}!"), Err(Error::BidiRule));
    // Passwords have no directionality rule.
    assert_eq!(OPAQUE.enforce("a\u{05d0}").as_deref(), Ok("a\u{05d0}"));
    assert_eq!(OPAQUE.enforce("\u{05d0} 1!").as_deref(), Ok("\u{05d0} 1!"));
}

/// RFC 5892 Appendix A.1 and A.2.
#[test]
fn context_join_controls() {
    // Persian "mi-khaham", with ZERO WIDTH NON-JOINER between two
    // dual-joining letters.
    let persian = "\u{0645}\u{06cc}\u{200c}\u{062e}\u{0648}\u{0627}\u{0647}\u{0645}";
    assert_eq!(PRESERVED.enforce(persian).as_deref(), Ok(persian));
    // Transparent marks between the letters and the non-joiner.
    let marked = "\u{0628}\u{064e}\u{200c}\u{064e}\u{0628}";
    assert_eq!(OPAQUE.enforce(marked).as_deref(), Ok(marked));
    // The letter after it must join on the right: ALEF is right-joining
    // only, so it cannot come before the non-joiner.
    assert_eq!(
        OPAQUE.enforce("\u{0627}\u{200c}\u{0628}"),
        Err(context('\u{200c}', 1))
    );
    assert_eq!(OPAQUE.enforce("a\u{200c}b"), Err(context('\u{200c}', 1)));
    assert_eq!(OPAQUE.enforce("\u{200c}"), Err(context('\u{200c}', 0)));
    // After a virama (DEVANAGARI SIGN VIRAMA), either join control.
    for joiner in ['\u{200c}', '\u{200d}'] {
        let s = format!("\u{0915}\u{094d}{joiner}\u{0937}");
        assert_eq!(MAPPED.enforce(&s).as_deref(), Ok(s.as_str()));
    }
    assert_eq!(OPAQUE.enforce("a\u{200d}b"), Err(context('\u{200d}', 1)));
}

/// RFC 5892 Appendix A.3 to A.9.
#[test]
fn context_other() {
    // A.3 MIDDLE DOT between two 'l'.
    assert_eq!(PRESERVED.enforce("l\u{00b7}l").as_deref(), Ok("l\u{00b7}l"));
    assert_eq!(PRESERVED.enforce("a\u{00b7}l"), Err(context('\u{00b7}', 1)));
    assert_eq!(OPAQUE.enforce("l\u{00b7}"), Err(context('\u{00b7}', 1)));
    // The rule runs on the case-mapped string.
    assert_eq!(MAPPED.enforce("L\u{00b7}L").as_deref(), Ok("l\u{00b7}l"));
    assert_eq!(PRESERVED.enforce("L\u{00b7}L"), Err(context('\u{00b7}', 1)));
    // A.4 GREEK LOWER NUMERAL SIGN before a Greek letter.
    assert_eq!(
        PRESERVED.enforce("\u{0375}\u{03b1}").as_deref(),
        Ok("\u{0375}\u{03b1}")
    );
    assert_eq!(PRESERVED.enforce("\u{0375}a"), Err(context('\u{0375}', 0)));
    // A.5, A.6 HEBREW PUNCTUATION GERESH and GERSHAYIM after a Hebrew
    // letter.
    for mark in ['\u{05f3}', '\u{05f4}'] {
        let s = format!("\u{05d0}{mark}");
        assert_eq!(PRESERVED.enforce(&s).as_deref(), Ok(s.as_str()));
        let s = format!("a{mark}");
        assert_eq!(OPAQUE.enforce(&s), Err(context(mark, 1)));
    }
    // A.7 KATAKANA MIDDLE DOT with a Hiragana, Katakana or Han code point
    // anywhere.
    for s in ["\u{30ab}\u{30fb}", "\u{30fb}\u{3042}", "x\u{30fb}\u{4e00}"] {
        assert_eq!(PRESERVED.enforce(s).as_deref(), Ok(s));
    }
    assert_eq!(PRESERVED.enforce("a\u{30fb}b"), Err(context('\u{30fb}', 1)));
    // A.8, A.9 ARABIC-INDIC and EXTENDED ARABIC-INDIC DIGITS do not mix.
    let arabic = "\u{0628}\u{0661}\u{0662}";
    assert_eq!(PRESERVED.enforce(arabic).as_deref(), Ok(arabic));
    assert_eq!(
        OPAQUE.enforce("\u{06f1}\u{06f2}").as_deref(),
        Ok("\u{06f1}\u{06f2}")
    );
    assert_eq!(
        OPAQUE.enforce("\u{0661}\u{06f1}"),
        Err(context('\u{0661}', 0))
    );
    assert_eq!(
        OPAQUE.enforce("x\u{06f1}\u{0661}"),
        Err(context('\u{06f1}', 1))
    );
}

#[test]
fn string_classes() {
    use DerivedProperty as P;
    let (id, free) = (StringClass::Identifier, StringClass::Freeform);
    assert_eq!(id.derived_property('a'), P::Pvalid);
    assert_eq!(free.derived_property('a'), P::Pvalid);
    assert_eq!(id.derived_property(' '), P::IdDis);
    assert_eq!(free.derived_property(' '), P::FreePval);
    assert_eq!(id.derived_property('\u{2163}'), P::IdDis);
    assert_eq!(free.derived_property('\u{2163}'), P::FreePval);
    assert_eq!(id.derived_property('\u{200d}'), P::ContextJ);
    assert_eq!(id.derived_property('\u{00b7}'), P::ContextO);
    assert_eq!(free.derived_property('\u{7}'), P::Disallowed);
    assert_eq!(free.derived_property('\u{0378}'), P::Unassigned);
    assert!(P::Pvalid.is_valid() && P::FreePval.is_valid());
    assert!(!P::IdDis.is_valid() && !P::ContextO.is_valid());

    assert_eq!(id.check("l\u{00b7}l"), Ok(()));
    assert_eq!(id.check(""), Ok(()));
    assert_eq!(id.check("a b"), Err(disallowed(' ', 1)));
    assert_eq!(free.check("a b"), Ok(()));
    assert_eq!(free.check("a\u{00b7}"), Err(context('\u{00b7}', 1)));
}

#[test]
fn enforcement_is_idempotent() {
    for s in [
        "Juliet",
        "\u{0130}stanbul",
        "\u{ff76}\u{ff9e}",
        "E\u{0301}\u{0327}",
        "\u{0915}\u{094d}\u{200d}\u{0937}",
    ] {
        let once = MAPPED.enforce(s).unwrap();
        assert_eq!(MAPPED.enforce(&once).as_deref(), Ok(once.as_str()));
        let once = OPAQUE.enforce(s).unwrap();
        assert_eq!(OPAQUE.enforce(&once).as_deref(), Ok(once.as_str()));
    }
}

#[test]
fn comparison_fails_on_invalid_strings() {
    assert_eq!(OPAQUE.compare("", "a"), Err(Error::Empty));
    assert_eq!(OPAQUE.compare("a", "\u{7}"), Err(disallowed('\u{7}', 0)));
    assert_eq!(MAPPED.compare("a b", "a b"), Err(disallowed(' ', 1)));
}

#[test]
fn errors_hide_the_code_point() {
    let error = disallowed('p', 3);
    assert_eq!(format!("{error:?}"), "Disallowed { position: 3, .. }");
    assert_eq!(
        format!("{error}"),
        "PRECIS: the code point at 3 is disallowed"
    );
    assert_eq!(format!("{:?}", Error::BidiRule), "BidiRule");
    let error: &dyn core::error::Error = &Error::Empty;
    assert_eq!(format!("{error}"), "PRECIS: the string is empty");
}
