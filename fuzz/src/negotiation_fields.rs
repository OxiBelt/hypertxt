//! `negotiation_fields`: the field values of `Accept-Patch` (RFC 5789),
//! delta encoding (RFC 3229) and transparent content negotiation (RFC
//! 2295).
//!
//! The whole input is given to every parser. What a parser accepts,
//! written back, parses again to an equal value, and no written field
//! value holds a control character other than a tab. Feature qualities
//! stay finite and not negative, and list and choice responses built from
//! an accepted `Alternates` and fuzzed parameters (validator, location,
//! `Vary`, `ETag`, list flag and override) follow RFC 2295 §10.1 and
//! §10.2.

use whitetext_core::delta::{AcceptIm, Im};
use whitetext_core::patch::AcceptPatch;
use whitetext_core::tcn::{
    AcceptFeatures, Alternates, FeatureList, FeatureSet, FeatureTag, Negotiate, Predicate,
    ResponseType, ServerOverride, TagValue, Tcn, VariantList, VariantVary, split_structured,
    structured_etag,
};
use whitetext_core::{HeaderName, HeaderValue, ResponseHead, StatusCode};

use crate::input::Input;

const VARY: HeaderName = HeaderName::from_static("vary");
const ETAG: HeaderName = HeaderName::from_static("etag");

/// The `negotiation_fields` fuzz target. The input up to its first NUL,
/// which no field value holds, is the field value; what follows are the
/// parameters of a choice response.
pub fn negotiation_fields(data: &[u8]) {
    let (data, params) = match data.iter().position(|&b| b == 0) {
        Some(nul) => (&data[..nul], &data[nul + 1..]),
        None => (data, &b""[..]),
    };
    if let Ok(accept) = AcceptPatch::parse(data) {
        let value = checked(accept.to_header_value());
        assert_eq!(AcceptPatch::parse(value.as_bytes()), Ok(accept));
    }
    if let Ok(accept) = AcceptIm::parse(data) {
        let value = checked(accept.to_header_value());
        assert_eq!(AcceptIm::parse(value.as_bytes()), Ok(accept));
    }
    if let Ok(im) = Im::parse(data) {
        let value = checked(im.to_header_value());
        assert_eq!(Im::parse(value.as_bytes()), Ok(im));
    }
    tcn(data, params);
}

fn tcn(data: &[u8], params: &[u8]) {
    if let Ok(negotiate) = Negotiate::parse(data) {
        let value = checked(negotiate.to_header_value());
        assert_eq!(Negotiate::parse(value.as_bytes()), Ok(negotiate));
    }
    if let Ok(tcn) = Tcn::parse(data) {
        let value = checked(tcn.to_header_value());
        assert_eq!(Tcn::parse(value.as_bytes()), Ok(tcn));
    }
    if let Ok(vary) = VariantVary::parse(data) {
        let value = checked(vary.to_header_value().expect("read names can be written"));
        assert_eq!(VariantVary::parse(value.as_bytes()), Ok(vary));
    }
    if let Some((normal, validator)) = split_structured(data) {
        assert_eq!(structured_etag(&normal, validator), Ok(data.to_vec()));
    }
    let set = feature_set();
    if let Ok(predicate) = Predicate::parse(data) {
        let written = predicate.to_string();
        checked_str(&written);
        assert_eq!(Predicate::parse(written.as_bytes()), Ok(predicate.clone()));
        let _ = predicate.evaluate(&set);
    }
    let features = FeatureList::parse(data).ok();
    if let Some(features) = &features {
        let written = features.to_string();
        checked_str(&written);
        assert_eq!(
            FeatureList::parse(written.as_bytes()).as_ref(),
            Ok(features)
        );
        let quality = features.quality(&set);
        assert!(quality.is_finite() && quality >= 0.0);
    }
    if let Ok(accept) = AcceptFeatures::parse(data) {
        let value = checked(accept.to_header_value());
        assert_eq!(
            AcceptFeatures::parse(value.as_bytes()).as_ref(),
            Ok(&accept)
        );
        if let Some(features) = &features
            && let Some(quality) = accept.quality(features)
        {
            assert!(quality.is_finite() && quality >= 0.0);
        }
    }
    if let Ok(alternates) = Alternates::parse(data) {
        let value = checked(alternates.to_header_value());
        assert_eq!(Alternates::parse(value.as_bytes()), Ok(alternates.clone()));
        choice(value, params);
    }
}

/// A list response and a choice response built from the fuzzed
/// `Alternates` and choice parameters drawn from the same input; when the
/// library accepts them, the responses follow RFC 2295 §10.1 and §10.2.
fn choice(alternates: HeaderValue, data: &[u8]) {
    let mut input = Input::new(data);
    let with_list = input.bool();
    let server_override = *input.pick(&[
        None,
        Some(ServerOverride::Keep),
        Some(ServerOverride::ReChoose),
    ]);
    let validator = text(or(input.short_field(), b"v1"));
    let location = text(or(input.short_field(), b"a.html"));
    let list_vary = or(input.short_field(), b"negotiate, accept");
    let variant_vary = input.short_field();
    let etag = input.short_field();
    let (Ok(list_vary_value), Ok(variant_vary_value), Ok(etag_value)) = (
        HeaderValue::from_bytes(list_vary),
        HeaderValue::from_bytes(variant_vary),
        HeaderValue::from_bytes(etag),
    ) else {
        return;
    };
    let Ok(list) = VariantList::new(alternates.clone(), &validator, list_vary_value.clone()) else {
        return;
    };
    let head = list
        .list(StatusCode::MULTIPLE_CHOICES, None)
        .expect("a list response");
    assert_eq!(field(&head, "alternates"), Some(alternates.as_bytes()));
    assert_eq!(field(&head, "vary"), Some(list_vary_value.as_bytes()));
    let mut variant = ResponseHead::new(StatusCode::OK);
    if !variant_vary.is_empty() {
        variant.headers.append(VARY, variant_vary_value.clone());
    }
    if !etag.is_empty() {
        variant.headers.append(ETAG, etag_value);
    }
    let Ok(head) = list.choice(variant, &location, with_list, server_override) else {
        return;
    };
    assert_eq!(head.status, StatusCode::OK);
    let tcn = Tcn::from_headers(&head.headers).unwrap().unwrap();
    assert_eq!(tcn.response_type(), Some(ResponseType::Choice));
    assert_eq!(tcn.server_override(), server_override);
    assert_eq!(field(&head, "content-location"), Some(location.as_bytes()));
    let wants_list = with_list || server_override == Some(ServerOverride::ReChoose);
    assert_eq!(field(&head, "alternates").is_some(), wants_list);
    if !etag.is_empty() {
        let trimmed = etag.trim_ascii();
        let expected = structured_etag(trimmed, &validator).expect("a used ETag is valid");
        assert_eq!(field(&head, "etag"), Some(expected.as_slice()));
    }
    let vary = field(&head, "vary").expect("a choice response varies");
    if variant_vary.is_empty() {
        assert_eq!(vary, list_vary_value.as_bytes());
        assert_eq!(field(&head, "variant-vary"), None);
    } else {
        assert_eq!(
            field(&head, "variant-vary"),
            Some(variant_vary_value.as_bytes())
        );
        // The list's fields come first, or both give way to `*`.
        let own = VariantVary::parse(list_vary_value.as_bytes()).unwrap();
        let merged = VariantVary::parse(vary).unwrap();
        match (own, merged) {
            (VariantVary::Fields(own), VariantVary::Fields(merged)) => {
                assert!(merged.starts_with(&own), "{vary:?}");
            }
            (_, merged) => assert_eq!(merged, VariantVary::Any),
        }
    }
}

fn field<'h>(head: &'h ResponseHead, name: &str) -> Option<&'h [u8]> {
    head.headers.get(name).map(HeaderValue::as_bytes)
}

/// `field`, or `default` when it is empty.
fn or<'a>(field: &'a [u8], default: &'static [u8]) -> &'a [u8] {
    if field.is_empty() { default } else { field }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A field value written by the library holds no control character but
/// tabs.
fn checked(value: HeaderValue) -> HeaderValue {
    checked_str(&String::from_utf8_lossy(value.as_bytes()));
    value
}

fn checked_str(text: &str) {
    assert!(
        !text.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f),
        "{text:?}"
    );
}

fn feature_set() -> FeatureSet {
    let mut set = FeatureSet::new();
    set.insert(FeatureTag::new("a").unwrap());
    set.insert_value(FeatureTag::new("b").unwrap(), TagValue::new("1"));
    set.insert_value(FeatureTag::new("b").unwrap(), TagValue::new("20"));
    set
}
