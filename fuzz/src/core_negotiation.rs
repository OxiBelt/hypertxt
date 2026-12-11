//! `core_negotiation`: content negotiation with
//! `hypertxt_core::negotiation` (RFC 9110 §12).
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
//! of its first occurrence; `add_vary` is idempotent.

use hypertxt_core::field::{InvalidField, Weight};
use hypertxt_core::media_type::MediaType;
use hypertxt_core::negotiation::{
    Accept, AcceptCharset, AcceptEncoding, AcceptLanguage, Preference, add_vary,
};
use hypertxt_core::{HeaderMap, HeaderName};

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
        check_tokens(charset.preferences(), |v| charset.quality(v));
        check_best(
            &values(charset.preferences()),
            |v| charset.quality(v),
            |a| charset.best(a),
        );
    }
    if let Ok(encoding) = AcceptEncoding::parse(data) {
        check_tokens(encoding.preferences(), |v| encoding.quality(v));
        let mut available = values(encoding.preferences());
        available.push("identity");
        check_best(&available, |v| encoding.quality(v), |a| encoding.best(a));
    }
    if let Ok(language) = AcceptLanguage::parse(data) {
        check_tokens(language.preferences(), |v| language.quality(v));
        check_best(
            &values(language.preferences()),
            |v| language.quality(v),
            |a| language.best(a),
        );
    }

    if let Ok(name) = HeaderName::from_bytes(data) {
        let mut headers = HeaderMap::new();
        add_vary(&mut headers, &name);
        add_vary(&mut headers, &HeaderName::ACCEPT);
        let before = headers.clone();
        add_vary(&mut headers, &name);
        add_vary(&mut headers, &HeaderName::ACCEPT);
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
        assert_eq!(range.specificity(&media), Some(2 + range.params().len()));
        let quality = accept.quality(&media);
        if quality > Weight::ZERO {
            assert!(
                accept
                    .ranges()
                    .iter()
                    .any(|r| r.weight() == quality && r.specificity(&media).is_some())
            );
        }
        available.push(media);
    }
    check_best(&available, |m| accept.quality(m), |a| accept.best(a));
}

fn values(preferences: &[Preference]) -> Vec<&str> {
    preferences.iter().map(Preference::value).collect()
}

/// Values are lowercase and a value that is not `*` has the weight of its
/// first occurrence.
fn check_tokens(preferences: &[Preference], quality: impl Fn(&str) -> Weight) {
    for (i, preference) in preferences.iter().enumerate() {
        let value = preference.value();
        assert!(!value.bytes().any(|b| b.is_ascii_uppercase()));
        if value != "*" && preferences[..i].iter().all(|p| p.value() != value) {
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
