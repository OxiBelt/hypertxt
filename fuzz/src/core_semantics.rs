//! `core_semantics`: the field value types of `whitetext-core`: `HttpDate`,
//! `RetryAfter`, `MediaType` and `EntityTag`.
//!
//! The whole input is given to every parser. A date that parses formats as
//! an IMF-fixdate that parses to the same time, and reading two-digit years
//! relative to a fuzzed time lands within the century that ends 50 years
//! after it. A
//! media type or entity tag that parses writes a field value that parses
//! to an equal one, and entity tag lists agree with parsing each element.

use whitetext_core::date::{HttpDate, RetryAfter};
use whitetext_core::etag::EntityTag;
use whitetext_core::media_type::MediaType;

/// The `core_semantics` fuzz target.
pub fn core_semantics(data: &[u8]) {
    date(data);
    media_type(data);
    entity_tag(data);
}

fn date(data: &[u8]) {
    if let Ok(date) = HttpDate::parse(data) {
        let text = date.to_string();
        assert_eq!(text.len(), 29);
        assert_eq!(HttpDate::parse(text.as_bytes()), Ok(date));
        assert_eq!(date.to_header_value().as_bytes(), text.as_bytes());
    }
    if let [a, b, c, d, rest @ ..] = data {
        // A time within the representable range, from the first bytes.
        let secs = i64::from(u32::from_be_bytes([*a, *b, *c, *d])) * 32 - 62_000_000_000;
        if let Some(now) = HttpDate::from_unix_secs(secs)
            && let Ok(date) = HttpDate::parse_at(rest, now)
        {
            assert!(HttpDate::parse(rest).is_ok());
            if rest.get(3).is_some_and(|b| *b != b',' && *b != b' ') {
                let limit = now.unix_secs() + 50 * 366 * 86_400;
                assert!(date.unix_secs() <= limit);
                // The year is chosen among a century of candidates.
                assert!(date.unix_secs() > now.unix_secs() - 101 * 366 * 86_400);
            }
        }
    }
    if let Ok(retry) = RetryAfter::parse(data) {
        let text = retry.to_string();
        match retry {
            RetryAfter::Delay(u64::MAX) => {}
            _ => assert_eq!(RetryAfter::parse(text.as_bytes()), Ok(retry)),
        }
    }
}

fn media_type(data: &[u8]) {
    let Ok(media) = MediaType::parse(data) else {
        return;
    };
    assert_eq!(
        media.essence(),
        format!("{}/{}", media.type_(), media.subtype())
    );
    assert!(!media.essence().bytes().any(|b| b.is_ascii_uppercase()));
    let value = media.to_header_value();
    assert_eq!(MediaType::parse(value.as_bytes()), Ok(media));
}

fn entity_tag(data: &[u8]) {
    if let Ok(tag) = EntityTag::parse(data) {
        assert!(tag.weak_eq(&tag));
        assert_eq!(tag.strong_eq(&tag), !tag.is_weak());
        let value = tag.to_header_value();
        assert_eq!(EntityTag::parse(value.as_bytes()), Ok(tag));
    }
    if let Ok(tags) = EntityTag::parse_list(data) {
        let mut text = Vec::new();
        for tag in &tags {
            text.extend_from_slice(tag.to_header_value().as_bytes());
            text.extend_from_slice(b", ");
        }
        assert_eq!(EntityTag::parse_list(&text), Ok(tags));
    }
}
