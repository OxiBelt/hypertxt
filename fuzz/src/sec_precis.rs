//! `sec_precis`: the PRECIS profiles of `whitetext_security::precis`
//! (RFC 8265 over RFC 8264).
//!
//! The input, read as UTF-8 with invalid sequences replaced, is given to
//! every profile, and is also split at the first line feed into two
//! strings to compare. Enforcement is idempotent (it is reapplied until
//! stable); a result is never empty, passes preparation and compares equal
//! to its input; a string that cannot be enforced compares equal to
//! nothing; `compare` agrees with enforcing both sides; and printable
//! ASCII maps to itself under `OpaqueString` and, without spaces, under
//! `UsernameCasePreserved` (to its lowercase under `UsernameCaseMapped`),
//! while the username profiles refuse spaces.

use whitetext_security::precis::{Error, OpaqueString, UsernameCaseMapped, UsernameCasePreserved};

/// The `sec_precis` fuzz target.
pub fn sec_precis(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let (a, b) = text.split_once('\n').unwrap_or((&text, ""));
    profile(
        &text,
        a,
        b,
        |s| UsernameCaseMapped.enforce(s),
        |s| UsernameCaseMapped.prepare(s),
        |x, y| UsernameCaseMapped.compare(x, y),
    );
    profile(
        &text,
        a,
        b,
        |s| UsernameCasePreserved.enforce(s),
        |s| UsernameCasePreserved.prepare(s),
        |x, y| UsernameCasePreserved.compare(x, y),
    );
    profile(
        &text,
        a,
        b,
        |s| OpaqueString.enforce(s),
        |s| OpaqueString.prepare(s),
        |x, y| OpaqueString.compare(x, y),
    );
    ascii(&text);
}

fn profile(
    text: &str,
    a: &str,
    b: &str,
    enforce: impl Fn(&str) -> Result<String, Error>,
    prepare: impl Fn(&str) -> Result<String, Error>,
    compare: impl Fn(&str, &str) -> Result<bool, Error>,
) {
    if let Ok(out) = enforce(text) {
        assert!(!out.is_empty());
        assert_eq!(enforce(&out).as_deref(), Ok(out.as_str()));
        assert!(prepare(&out).is_ok());
        assert_eq!(compare(text, &out), Ok(true));
        assert_eq!(compare(&out, text), Ok(true));
    } else {
        assert!(compare(text, text).is_err());
    }
    match (enforce(a), enforce(b)) {
        (Ok(x), Ok(y)) => assert_eq!(compare(a, b), Ok(x == y)),
        _ => assert!(compare(a, b).is_err()),
    }
}

/// Printable ASCII (and the space for `OpaqueString`) is allowed by every
/// profile and changed by none but the case mapping.
fn ascii(text: &str) {
    if text.is_empty() || !text.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return;
    }
    assert_eq!(OpaqueString.enforce(text).as_deref(), Ok(text));
    if text.contains(' ') {
        assert!(UsernameCasePreserved.enforce(text).is_err());
        assert!(UsernameCaseMapped.enforce(text).is_err());
    } else {
        assert_eq!(UsernameCasePreserved.enforce(text).as_deref(), Ok(text));
        let lower = text.to_ascii_lowercase();
        assert_eq!(
            UsernameCaseMapped.enforce(text).as_deref(),
            Ok(lower.as_str())
        );
    }
}

/// Seeds: ASCII, width and case mappings, non-ASCII spaces, combining
/// marks, context rules and right-to-left text.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = [
        "juliet@example.com",
        "Juliet\nJULIET",
        "\u{FF2A}\u{FF55}\u{FF4C}\u{FF49}\u{FF45}\u{FF54}",
        "correct horse\u{3000}battery staple",
        "\u{03A3}\u{03C3}\u{03C2}\nσσσ",
        "e\u{0301}\n\u{00E9}",
        "L\u{00B7}L\nl\u{00B7}l",
        "\u{05D0}\u{05D1}1\n\u{0627}\u{0644}",
        "a\u{200D}b",
        "\u{2163}\n\u{2173}",
        "",
        "\u{1F600}",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    seeds.push(b"\xff\xfeA\nb".to_vec());
    seeds
}
