//! `draft_fields`: the fields of the Internet-Drafts: `Sec-Purpose`
//! (draft-ietf-httpbis-pre-denied-01), `No-Vary-Search`
//! (draft-ietf-httpbis-no-vary-search-11), `Upload-Limit` and the upload
//! state fields (draft-ietf-httpbis-resumable-upload-16), and the content
//! codings that decide `Unencoded-Digest`
//! (draft-ietf-httpbis-unencoded-digest-05).
//!
//! The input is a program: a selector byte, then up to three field lines,
//! and for `No-Vary-Search` two URI references, for the upload fields
//! three integers. Whatever parses writes back to a value that parses to
//! the same thing; a No-Vary-Search config holds each reference
//! equivalent to itself and is symmetric, and two references to one
//! resource are equivalent exactly when their simplified queries are
//! equal; upload limits that parse are consistent; content codings are
//! lowercase, without `identity`, and `Unencoded-Digest` is sensitive
//! exactly with `aes128gcm`.

use whitetext_core::no_vary_search::VariationConfig;
use whitetext_core::pre_denied::Purpose;
use whitetext_core::resumable_upload::{self, Limits};
use whitetext_core::uri::Reference;
use whitetext_core::{HeaderMap, HeaderName, HeaderValue};
use whitetext_security::digest_fields::{
    content_codings, is_unencoded, unencoded_digest_is_sensitive,
};

use crate::input::Input;

/// The `draft_fields` fuzz target.
pub fn draft_fields(data: &[u8]) {
    let mut input = Input::new(data);
    let selector = input.byte() % 5;
    if selector == 3 {
        upload_fields(&mut input);
        return;
    }
    let lines = (0..input.choose(4))
        .map(|_| input.short_field())
        .collect::<Vec<_>>();
    match selector {
        0 => sec_purpose(&lines),
        1 => no_vary_search(&lines, &mut input),
        2 => upload_limit(&lines),
        _ => codings(&lines),
    }
}

fn headers(name: &HeaderName, lines: &[&[u8]]) -> Option<HeaderMap> {
    let mut headers = HeaderMap::new();
    for line in lines {
        headers.append(name.clone(), HeaderValue::from_bytes(line).ok()?);
    }
    Some(headers)
}

fn one(name: &HeaderName, value: HeaderValue) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(name.clone(), value);
    headers
}

fn sec_purpose(lines: &[&[u8]]) {
    let name = HeaderName::SEC_PURPOSE;
    let Some(headers) = headers(&name, lines) else {
        return;
    };
    let Some(purpose) = Purpose::from_headers(&headers) else {
        return;
    };
    assert_eq!(purpose.is_prefetch(), purpose.token() == "prefetch");
    if let Ok(value) = purpose.to_header_value() {
        assert_eq!(Purpose::from_headers(&one(&name, value)), Some(purpose));
    }
}

fn no_vary_search(lines: &[&[u8]], input: &mut Input<'_>) {
    let name = HeaderName::NO_VARY_SEARCH;
    let Some(headers) = headers(&name, lines) else {
        return;
    };
    let config = VariationConfig::from_headers(&headers);
    match config.to_header_value() {
        None => assert!(config.is_default()),
        Some(Ok(value)) => {
            let again = VariationConfig::from_headers(&one(&name, value));
            assert_eq!(again, config);
        }
        Some(Err(_)) => {}
    }
    let a = Reference::parse(input.short_field());
    let b = Reference::parse(input.short_field());
    if let Ok(a) = &a {
        assert!(config.equivalent(a, a));
        let _ = config.simplified_query(a.query());
    }
    if let (Ok(a), Ok(b)) = (&a, &b) {
        let equivalent = config.equivalent(a, b);
        assert_eq!(equivalent, config.equivalent(b, a));
        let (na, nb) = (a.normalized(), b.normalized());
        assert_eq!(equivalent, config.equivalent_normalized(&na, &nb));
        let simplified = |r: &Reference| config.simplified_query(r.query());
        if equivalent {
            assert_eq!(simplified(&na), simplified(&nb));
        }
        // The converse, for a non-default config: equal simplified
        // queries of the same resource are equivalent, so a varied
        // parameter never matches another value.
        let same_resource = na.scheme() == nb.scheme()
            && na.userinfo() == nb.userinfo()
            && na.host() == nb.host()
            && na.port() == nb.port()
            && na.path() == nb.path();
        if same_resource && !config.is_default() {
            assert_eq!(equivalent, simplified(&na) == simplified(&nb));
        }
    }
}

fn upload_limit(lines: &[&[u8]]) {
    let name = HeaderName::UPLOAD_LIMIT;
    let Some(headers) = headers(&name, lines) else {
        return;
    };
    let Some(Ok(limits)) = Limits::from_headers(&headers) else {
        return;
    };
    assert!(limits.is_consistent());
    assert!(limits.is_relaxation_of(&limits));
    match limits.to_header_value() {
        None => assert!(limits.is_empty()),
        Some(value) => assert_eq!(Limits::parse(value.as_bytes()), Ok(limits)),
    }
    let options = limits.options_header_value();
    assert!(Limits::parse(options.as_bytes()).is_ok());
    if let Some(size) = limits.next_append_size(None) {
        assert!(limits.allows_append(size, false));
    }
}

fn upload_fields(input: &mut Input<'_>) {
    let max = whitetext_core::sf::MAX_INTEGER as u64;
    let offset = u64::from(input.u32()) << input.choose(40);
    let length = u64::from(input.u32()) << input.choose(40);
    let complete = input.bool();
    let mut headers = HeaderMap::new();
    resumable_upload::set_upload_offset(&mut headers, offset);
    resumable_upload::set_upload_length(&mut headers, length);
    resumable_upload::set_upload_complete(&mut headers, complete);
    resumable_upload::set_interop_version(&mut headers);
    assert_eq!(
        resumable_upload::upload_offset(&headers),
        Some(offset.min(max))
    );
    assert_eq!(
        resumable_upload::upload_length(&headers),
        Some(length.min(max))
    );
    assert_eq!(resumable_upload::upload_complete(&headers), Some(complete));
    assert!(resumable_upload::has_interop_version(&headers));
    assert!(resumable_upload::is_upload_creation(&headers));
    // Arbitrary lines of each field are read or ignored, never trusted
    // half-way.
    let line = input.short_field();
    if let Ok(value) = HeaderValue::from_bytes(line) {
        let mut headers = HeaderMap::new();
        for name in [
            HeaderName::UPLOAD_OFFSET,
            HeaderName::UPLOAD_LENGTH,
            HeaderName::UPLOAD_COMPLETE,
        ] {
            headers.insert(name, value.clone());
        }
        let offset = resumable_upload::upload_offset(&headers);
        assert_eq!(offset, resumable_upload::upload_length(&headers));
        assert!(offset.is_none() || resumable_upload::upload_complete(&headers).is_none());
    }
}

fn codings(lines: &[&[u8]]) {
    let Some(headers) = headers(&HeaderName::CONTENT_ENCODING, lines) else {
        return;
    };
    let codings = content_codings(&headers);
    for coding in &codings {
        assert_ne!(coding, "identity");
        assert_eq!(coding, &coding.to_ascii_lowercase());
    }
    assert_eq!(is_unencoded(&headers), codings.is_empty());
    assert_eq!(
        unencoded_digest_is_sensitive(&headers),
        codings.iter().any(|c| c == "aes128gcm")
    );
}
