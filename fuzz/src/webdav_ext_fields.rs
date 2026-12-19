//! `webdav_ext_fields`: the field values of the WebDAV extensions and of
//! `Prefer` (RFC 7240).
//!
//! The whole input is given to every parser, as one field line. What a
//! parser accepts, written back, parses again to an equal value: `Prefer`
//! and `Preference-Applied`, `Ordering-Type` and `Position` (RFC 3648),
//! `Apply-To-Redirect-Ref` (RFC 4437), `DASL` (RFC 5323), `Label` (RFC
//! 3253) and `Slug` (RFC 5023 as used by RFC 5995). A `Slug` gives a member
//! name only as one path segment that decodes to the trimmed text.

use whitetext_core::prefer::{Prefer, parse_applied};
use whitetext_core::uri::percent;
use whitetext_core::webdav::is_segment;
use whitetext_core::webdav_add_member::{decode_slug, encode_slug, slug_segment};
use whitetext_core::webdav_ordering::{
    Position, UNORDERED, is_ordered, parse_ordering_type, same_ordering_type,
};
use whitetext_core::webdav_redirectref::parse_apply_to_redirect_ref;
use whitetext_core::webdav_search::{dasl_value, parse_dasl};
use whitetext_core::webdav_versioning::{label_value, parse_label};

/// The `webdav_ext_fields` fuzz target.
pub fn webdav_ext_fields(data: &[u8]) {
    prefer(data);
    ordering(data);
    if let Ok(apply) = parse_apply_to_redirect_ref(data) {
        let written: &[u8] = if apply { b"T" } else { b"F" };
        assert_eq!(parse_apply_to_redirect_ref(written), Ok(apply));
    }
    if let Ok(uris) = parse_dasl(data) {
        assert!(!uris.is_empty());
        let refs: Vec<&str> = uris.iter().map(String::as_str).collect();
        let written = dasl_value(&refs);
        assert_eq!(parse_dasl(written.as_bytes()), Ok(uris), "{written}");
    }
    if let Ok(label) = parse_label(data) {
        let written = label_value(&label);
        assert_eq!(parse_label(written.as_bytes()), Ok(label), "{written}");
    }
    slug(data);
}

/// `Prefer` and `Preference-Applied` (RFC 7240).
fn prefer(data: &[u8]) {
    let preferences = Prefer::parse([data]);
    if !preferences.0.is_empty() {
        // Parsed names are tokens and values come from tokens or quoted
        // strings, so the writer takes them.
        let written = preferences.to_value().expect("parsed preferences write");
        assert_eq!(Prefer::parse([&written[..]]), preferences);
    }
    if let Ok(applied) = parse_applied([data]) {
        let text: Option<Vec<(&str, Option<&str>)>> = applied
            .iter()
            .map(|(name, value)| {
                let value = match value {
                    Some(v) => Some(core::str::from_utf8(v).ok()?),
                    None => None,
                };
                Some((name.as_str(), value))
            })
            .collect();
        // The writer takes text values only.
        if let Some(text) = text.filter(|t| !t.is_empty()) {
            let written = whitetext_core::prefer::applied_value(&text)
                .expect("parsed applied preferences write");
            assert_eq!(parse_applied([&written[..]]), Ok(applied));
        }
    }
}

/// `Ordering-Type` and `Position` (RFC 3648).
fn ordering(data: &[u8]) {
    if let Ok(uri) = parse_ordering_type(data) {
        assert_eq!(parse_ordering_type(uri.as_bytes()).as_deref(), Ok(&*uri));
        assert!(same_ordering_type(&uri, &uri));
        assert_eq!(is_ordered(&uri), !same_ordering_type(&uri, UNORDERED));
    }
    if let Ok(position) = Position::parse(data) {
        let written = position.to_value();
        assert_eq!(Position::parse(written.as_bytes()).as_ref(), Ok(&position));
        assert_eq!(Position::from_element(&position.to_element()), Ok(position));
    }
}

/// `Slug` (RFC 5023 §9.7) and the member names made from it.
fn slug(data: &[u8]) {
    if let Some(text) = decode_slug(data) {
        assert_eq!(
            decode_slug(encode_slug(&text).as_bytes()),
            Some(text.clone())
        );
        segment(&text);
    }
    // Any text encodes to a value that decodes back to it.
    let text = String::from_utf8_lossy(data);
    let encoded = encode_slug(&text);
    assert!(
        encoded.bytes().all(|b| (0x20..0x7f).contains(&b)),
        "{encoded}"
    );
    assert_eq!(decode_slug(encoded.as_bytes()).as_deref(), Some(&*text));
    segment(&text);
}

/// `slug_segment` gives one path segment that decodes to the trimmed text,
/// and refuses only the names it documents.
fn segment(text: &str) {
    let trimmed = text.trim();
    match slug_segment(text) {
        Some(segment) => {
            assert!(is_segment(&segment), "{segment}");
            let decoded = percent::decode(segment.as_bytes()).expect("a segment decodes");
            assert_eq!(decoded, trimmed.as_bytes());
        }
        None => assert!(
            matches!(trimmed, "" | "." | "..") || trimmed.chars().any(hidden),
            "{text:?}"
        ),
    }
}

/// The characters `slug_segment` refuses: controls, line and paragraph
/// separators, and the bidirectional and zero-width formats.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}
