//! `core_negotiation`: content negotiation with
//! `whitetext_core::negotiation` (RFC 9110 §12).
//!
//! The input is parsed as `Accept`, `Accept-Charset`, `Accept-Encoding`
//! and `Accept-Language`, whole and split at the first line feed into two
//! field lines. Two lines that parse parse as their comma-joined value;
//! media ranges never have a wildcard type with a concrete subtype; every
//! media type a concrete range names matches it with the expected
//! specificity and gets a non-zero quality only from a range that matches
//! it; each
//! `best` is the earliest alternative of highest non-zero quality;
//! preference values are lowercase, and a token's quality is the weight
//! of its first occurrence (by `same_coding` for content codings).
//! Qualities equal independent oracles: the precedence of §12.5.1 for
//! media types and RFC 4647 basic filtering for language tags.
//! `add_vary` on a `Vary` from the first line and a name from the last
//! keeps the existing lines, ends with the name (or `*`) listed, and is
//! idempotent.

use whitetext_core::field::{self, InvalidField, Weight};
use whitetext_core::media_type::MediaType;
use whitetext_core::negotiation::{
    Accept, AcceptCharset, AcceptEncoding, AcceptLanguage, Preference, add_vary, same_coding,
};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue};

/// The `core_negotiation` fuzz target.
pub fn core_negotiation(data: &[u8]) {
    let split = data.iter().position(|&b| b == b'\n').map(|i| {
        let mut joined = data[..i].to_vec();
        joined.push(b',');
        joined.extend_from_slice(&data[i + 1..]);
        ([&data[..i], &data[i + 1..]], joined)
    });

    if let Some((lines, joined)) = &split {
        // Not the converse: a quoted string may span the line feed.
        same_when_lines_parse(Accept::parse_lines(*lines), || Accept::parse(joined));
        same_when_lines_parse(AcceptCharset::parse_lines(*lines), || {
            AcceptCharset::parse(joined)
        });
        same_when_lines_parse(AcceptEncoding::parse_lines(*lines), || {
            AcceptEncoding::parse(joined)
        });
        same_when_lines_parse(AcceptLanguage::parse_lines(*lines), || {
            AcceptLanguage::parse(joined)
        });
    }

    if let Ok(accept) = Accept::parse(data) {
        check_accept(&accept);
    }
    if let Ok(charset) = AcceptCharset::parse(data) {
        check_tokens(charset.preferences(), |v| charset.quality(v), |a, b| a == b);
        check_best(
            &values(charset.preferences()),
            |v| charset.quality(v),
            |a| charset.best(a),
        );
    }
    if let Ok(encoding) = AcceptEncoding::parse(data) {
        check_tokens(encoding.preferences(), |v| encoding.quality(v), same_coding);
        assert!(same_coding("x-gzip", "GZIP") && !same_coding("gzip", "compress"));
        let mut available = values(encoding.preferences());
        available.push("identity");
        check_best(&available, |v| encoding.quality(v), |a| encoding.best(a));
    }
    if let Ok(language) = AcceptLanguage::parse(data) {
        check_tokens(
            language.preferences(),
            |v| language.quality(v),
            |a, b| a == b,
        );
        for preference in language.preferences() {
            for tag in [
                preference.value().to_string(),
                format!("{}-x1", preference.value()),
            ] {
                if tag != "*" {
                    assert_eq!(
                        language.quality(&tag),
                        basic_filter(language.preferences(), &tag)
                    );
                }
            }
        }
        check_best(
            &values(language.preferences()),
            |v| language.quality(v),
            |a| language.best(a),
        );
    }

    // A name from the last line, added to a `Vary` from the first.
    let last = data.rsplit(|&b| b == b'\n').next().unwrap_or_default();
    if let Ok(name) = HeaderName::from_bytes(last) {
        let mut headers = HeaderMap::new();
        if let Some(i) = data.iter().position(|&b| b == b'\n')
            && let Ok(vary) = HeaderValue::from_bytes(&data[..i])
        {
            headers.append(HeaderName::VARY, vary);
        }
        let original: Vec<_> = headers.get_all(HeaderName::VARY).cloned().collect();
        add_vary(&mut headers, &name);
        let after: Vec<_> = headers.get_all(HeaderName::VARY).cloned().collect();
        // Existing lines stay; at most the name is added.
        assert!(after.starts_with(&original) && after.len() <= original.len() + 1);
        let named = |headers: &HeaderMap| {
            headers.get_all(HeaderName::VARY).any(|value| {
                field::list(value.as_bytes())
                    .any(|e| e == b"*" || e.eq_ignore_ascii_case(name.as_str().as_bytes()))
            })
        };
        assert!(named(&headers));
        if after.len() > original.len() {
            assert_eq!(after[original.len()].as_bytes(), name.as_str().as_bytes());
        }
        let before = headers.clone();
        add_vary(&mut headers, &name);
        assert_eq!(headers, before);
    }
}

/// Field lines that parse parse as their comma-joined value.
fn same_when_lines_parse<T: PartialEq + core::fmt::Debug>(
    lines: Result<T, InvalidField>,
    joined: impl FnOnce() -> Result<T, InvalidField>,
) {
    if let Ok(lines) = lines {
        assert_eq!(joined(), Ok(lines));
    }
}

fn check_accept(accept: &Accept) {
    let mut available = Vec::new();
    for range in accept.ranges() {
        assert!(range.weight() <= Weight::ONE);
        assert!(range.params().get("q").is_none());
        if range.type_() == "*" {
            assert_eq!(range.subtype(), "*");
            continue;
        }
        if range.subtype() == "*" {
            continue;
        }
        let mut media = MediaType::new(range.type_(), range.subtype()).unwrap();
        for (name, value) in range.params().iter() {
            media = media.with_param(name, value.as_bytes()).unwrap();
        }
        assert!(range.matches(&media));
        assert_eq!(accept.quality(&media), most_specific(accept, &media));
        available.push(media);
    }
    check_best(&available, |m| accept.quality(m), |a| accept.best(a));
}

/// The quality of `media` by the precedence of §12.5.1, computed
/// without `MediaRange::matches`: a concrete type, then a concrete
/// subtype, then more parameters; the first of equals.
fn most_specific(accept: &Accept, media: &MediaType) -> Weight {
    if accept.ranges().is_empty() {
        return Weight::ONE;
    }
    let mut best: Option<((bool, bool, usize), Weight)> = None;
    for range in accept.ranges() {
        let matches = (range.type_() == "*" || range.type_() == media.type_())
            && (range.subtype() == "*" || range.subtype() == media.subtype())
            && range.params().iter().all(|(name, value)| {
                media
                    .params()
                    .iter()
                    .any(|(n, v)| n == name && v.as_bytes().eq_ignore_ascii_case(value.as_bytes()))
            });
        let key = (
            range.type_() != "*",
            range.subtype() != "*",
            range.params().len(),
        );
        if matches && best.as_ref().is_none_or(|(k, _)| key > *k) {
            best = Some((key, range.weight()));
        }
    }
    best.map_or(Weight::ZERO, |(_, weight)| weight)
}

/// RFC 4647 §3.3.1 basic filtering: the weight of the longest range that
/// is the tag or a prefix of it ending at a `-` (the first of equals),
/// else of the first `*`, else 0.
fn basic_filter(preferences: &[Preference], tag: &str) -> Weight {
    let tag = tag.to_ascii_lowercase();
    let mut longest: Option<(usize, Weight)> = None;
    for preference in preferences {
        let range = preference.value();
        if range != "*"
            && (tag == range || tag.starts_with(&format!("{range}-")))
            && longest.is_none_or(|(len, _)| range.len() > len)
        {
            longest = Some((range.len(), preference.weight()));
        }
    }
    longest
        .map(|(_, weight)| weight)
        .or_else(|| {
            preferences
                .iter()
                .find(|p| p.value() == "*")
                .map(Preference::weight)
        })
        .unwrap_or(Weight::ZERO)
}

fn values(preferences: &[Preference]) -> Vec<&str> {
    preferences.iter().map(Preference::value).collect()
}

/// Values are lowercase and a value that is not `*` has the weight of the
/// first value that is the `same`.
fn check_tokens(
    preferences: &[Preference],
    quality: impl Fn(&str) -> Weight,
    same: fn(&str, &str) -> bool,
) {
    for (i, preference) in preferences.iter().enumerate() {
        let value = preference.value();
        assert!(!value.bytes().any(|b| b.is_ascii_uppercase()));
        if value != "*" && preferences[..i].iter().all(|p| !same(p.value(), value)) {
            assert_eq!(quality(value), preference.weight());
            assert_eq!(quality(&value.to_ascii_uppercase()), preference.weight());
        }
    }
}

fn check_best<T>(
    available: &[T],
    quality: impl Fn(&T) -> Weight,
    best: impl Fn(&[T]) -> Option<usize>,
) {
    let qualities: Vec<Weight> = available.iter().map(&quality).collect();
    let top = qualities.iter().copied().max().unwrap_or(Weight::ZERO);
    let expected = if top > Weight::ZERO {
        qualities.iter().position(|&q| q == top)
    } else {
        None
    };
    assert_eq!(best(available), expected);
}
