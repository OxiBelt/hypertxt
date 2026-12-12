//! `negotiation_fields`: the field values of `Accept-Patch` (RFC 5789),
//! delta encoding (RFC 3229) and transparent content negotiation (RFC
//! 2295).
//!
//! The whole input is given to every parser. What a parser accepts,
//! written back, parses again to an equal value, and no written field
//! value holds a control character other than a tab. Feature qualities
//! stay finite and not negative, and a choice response built from
//! fuzzed fields stays within the rules of RFC 2295 §10.2.

use hypertxt_core::delta::{AcceptIm, Im};
use hypertxt_core::patch::AcceptPatch;
use hypertxt_core::tcn::{
    AcceptFeatures, Alternates, FeatureList, FeatureSet, FeatureTag, Negotiate, Predicate,
    ResponseType, TagValue, Tcn, VariantList, VariantVary, split_structured, structured_etag,
};
use hypertxt_core::{HeaderName, HeaderValue, ResponseHead, StatusCode};

/// The `negotiation_fields` fuzz target.
pub fn negotiation_fields(data: &[u8]) {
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
    tcn(data);
}

fn tcn(data: &[u8]) {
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
        assert_eq!(Predicate::parse(written.as_bytes()), Ok(predicate.clone()));
        let _ = predicate.evaluate(&set);
    }
    let features = FeatureList::parse(data).ok();
    if let Some(features) = &features {
        let written = features.to_string();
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
        choice(value);
    }
}

/// A list response and a choice response with the fuzzed `Alternates`,
/// for a variant that varies on `Accept`.
fn choice(alternates: HeaderValue) {
    let vary = HeaderValue::from_static("negotiate, accept-language");
    let list = VariantList::new(alternates, "v1", vary).expect("a parsed list is not empty");
    let head = list
        .list(StatusCode::MULTIPLE_CHOICES, Some(b"\"l\""))
        .expect("a list response");
    let tcn = Tcn::from_headers(&head.headers).unwrap().unwrap();
    assert_eq!(tcn.response_type(), Some(ResponseType::List));
    let mut variant = ResponseHead::new(StatusCode::OK);
    variant.headers.append(
        HeaderName::from_static("vary"),
        HeaderValue::from_static("accept"),
    );
    let head = list.choice(variant, "a.html", false, None).unwrap();
    let vary = head.headers.get("vary").unwrap().as_bytes();
    assert_eq!(vary, b"negotiate, accept-language, accept");
    assert_eq!(
        head.headers.get("variant-vary").unwrap().as_bytes(),
        b"accept"
    );
}

/// A field value written by the library holds no control character but
/// tabs.
fn checked(value: HeaderValue) -> HeaderValue {
    assert!(
        !value
            .as_bytes()
            .iter()
            .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f),
        "{value:?}"
    );
    value
}

fn feature_set() -> FeatureSet {
    let mut set = FeatureSet::new();
    set.insert(FeatureTag::new("a").unwrap());
    set.insert_value(FeatureTag::new("b").unwrap(), TagValue::new("1"));
    set.insert_value(FeatureTag::new("b").unwrap(), TagValue::new("20"));
    set
}
