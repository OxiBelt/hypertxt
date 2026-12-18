//! Tests of the fields and limits, with the examples of
//! draft-ietf-httpbis-resumable-upload-16.

use alloc::string::ToString;

use super::*;
use crate::{HeaderMap, HeaderName, HeaderValue, StatusCode};

fn headers(fields: &[(HeaderName, &'static str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in fields {
        headers.append(name.clone(), HeaderValue::from_static(value));
    }
    headers
}

#[test]
fn state_fields_are_items() {
    let h = headers(&[
        (HeaderName::UPLOAD_OFFSET, "25000000"),
        (HeaderName::UPLOAD_COMPLETE, "?0"),
        (HeaderName::UPLOAD_LENGTH, "100000000;unit=bytes"),
        (HeaderName::UPLOAD_DRAFT_INTEROP_VERSION, "11"),
    ]);
    assert_eq!(upload_offset(&h), Some(25_000_000));
    assert_eq!(upload_complete(&h), Some(false));
    assert_eq!(upload_length(&h), Some(100_000_000));
    assert!(has_interop_version(&h));
    assert!(is_upload_creation(&h));
}

#[test]
fn other_values_are_ignored() {
    for value in ["-1", "1.5", "\"1\"", "?1", "1, 2", "", "abc"] {
        let h = headers(&[
            (HeaderName::UPLOAD_OFFSET, value),
            (HeaderName::UPLOAD_LENGTH, value),
        ]);
        assert_eq!(upload_offset(&h), None, "{value}");
        assert_eq!(upload_length(&h), None, "{value}");
    }
    for value in ["1", "true", "?2", "\"?1\"", "?1, ?1"] {
        let h = headers(&[(HeaderName::UPLOAD_COMPLETE, value)]);
        assert_eq!(upload_complete(&h), None, "{value}");
        assert!(!is_upload_creation(&h));
    }
    // Two lines make a List, not an Item.
    let h = headers(&[
        (HeaderName::UPLOAD_OFFSET, "1"),
        (HeaderName::UPLOAD_OFFSET, "1"),
    ]);
    assert_eq!(upload_offset(&h), None);
    let h = headers(&[(HeaderName::UPLOAD_DRAFT_INTEROP_VERSION, "10")]);
    assert!(!has_interop_version(&h));
    assert_eq!(interop_version(&h), Some(10));
    assert!(!has_interop_version(&HeaderMap::new()));
}

#[test]
fn state_fields_are_written() {
    let mut h = HeaderMap::new();
    set_upload_offset(&mut h, 12_500_000);
    set_upload_complete(&mut h, true);
    set_upload_length(&mut h, 0);
    set_interop_version(&mut h);
    assert_eq!(h.get(HeaderName::UPLOAD_OFFSET).unwrap(), "12500000");
    assert_eq!(h.get(HeaderName::UPLOAD_COMPLETE).unwrap(), "?1");
    assert_eq!(h.get(HeaderName::UPLOAD_LENGTH).unwrap(), "0");
    assert_eq!(
        h.get(HeaderName::UPLOAD_DRAFT_INTEROP_VERSION).unwrap(),
        "11"
    );
    set_upload_complete(&mut h, false);
    assert_eq!(upload_complete(&h), Some(false));
    // Beyond the largest Integer, the maximum is written.
    set_upload_offset(&mut h, u64::MAX);
    assert_eq!(upload_offset(&h), Some(999_999_999_999_999));
}

#[test]
fn limits_of_the_examples() {
    assert_eq!(
        Limits::parse(b"max-size=1234567890").unwrap(),
        Limits {
            max_size: Some(1_234_567_890),
            ..Limits::none()
        }
    );
    assert_eq!(Limits::parse(b"max-age=3600").unwrap().max_age, Some(3600));
    let all = Limits::parse(
        b"max-size=1000, min-size=10, max-append-size=100, min-append-size=5, max-age=60, x=?1",
    )
    .unwrap();
    assert_eq!(
        all,
        Limits {
            max_size: Some(1000),
            min_size: Some(10),
            max_append_size: Some(100),
            min_append_size: Some(5),
            max_age: Some(60),
        }
    );
    assert_eq!(
        all.to_header_value().unwrap(),
        "max-size=1000, min-size=10, max-append-size=100, min-append-size=5, max-age=60"
    );
    // Parameters are ignored.
    assert_eq!(Limits::parse(b"max-size=5;x").unwrap().max_size, Some(5));
}

#[test]
fn invalid_limits_invalidate_the_field() {
    for (value, error) in [
        (&b"max-size=0"[..], InvalidLimits::Member("max-size")),
        (
            b"max-append-size=0",
            InvalidLimits::Member("max-append-size"),
        ),
        (b"min-size=-1", InvalidLimits::Member("min-size")),
        (b"max-age=1.5", InvalidLimits::Member("max-age")),
        (b"max-size=\"1\"", InvalidLimits::Member("max-size")),
        (b"max-size=(1)", InvalidLimits::Member("max-size")),
        (b"min-size=10, max-size=5", InvalidLimits::Range),
        (
            b"min-append-size=10, max-append-size=5",
            InvalidLimits::Range,
        ),
        (b"min-append-size=10, max-size=5", InvalidLimits::Range),
        (b"max-size=", InvalidLimits::Syntax),
    ] {
        assert_eq!(Limits::parse(value), Err(error), "{value:?}");
    }
    let h = headers(&[(HeaderName::UPLOAD_LIMIT, "max-size=0")]);
    assert!(Limits::from_headers(&h).unwrap().is_err());
    assert!(Limits::from_headers(&HeaderMap::new()).is_none());
    // Several lines form one Dictionary.
    let h = headers(&[
        (HeaderName::UPLOAD_LIMIT, "max-size=10"),
        (HeaderName::UPLOAD_LIMIT, "max-age=1"),
    ]);
    let limits = Limits::from_headers(&h).unwrap().unwrap();
    assert_eq!((limits.max_size, limits.max_age), (Some(10), Some(1)));
    assert!(InvalidLimits::Range.to_string().contains("Upload-Limit"));
}

#[test]
fn options_announce_support() {
    // §5.2: no limits are announced as `min-size=0`.
    assert!(Limits::none().is_empty());
    assert_eq!(Limits::none().to_header_value(), None);
    assert_eq!(Limits::none().options_header_value(), "min-size=0");
    let limits = Limits {
        max_size: Some(1 << 30),
        ..Limits::none()
    };
    assert_eq!(limits.options_header_value(), "max-size=1073741824");
    // Inconsistent limits of a sender are not written.
    let wrong = Limits {
        max_size: Some(1),
        min_size: Some(2),
        ..Limits::none()
    };
    assert!(!wrong.is_consistent());
    assert_eq!(wrong.to_header_value(), None);
}

#[test]
fn limits_decide() {
    let limits = Limits {
        max_size: Some(1000),
        min_size: Some(100),
        max_append_size: Some(300),
        min_append_size: Some(50),
        max_age: None,
    };
    assert!(limits.allows_length(1000));
    assert!(!limits.allows_length(1001));
    assert!(limits.offers_resumption(Some(100)));
    assert!(!limits.offers_resumption(Some(99)));
    assert!(!limits.offers_resumption(None));
    assert!(Limits::none().offers_resumption(None));
    assert!(limits.allows_append(300, false));
    assert!(!limits.allows_append(301, true));
    assert!(!limits.allows_append(10, false));
    assert!(limits.allows_append(10, true));
    assert!(limits.allows_append(0, false));
    assert_eq!(limits.next_append_size(Some(1000)), Some(300));
    assert_eq!(limits.next_append_size(Some(20)), Some(20));
    assert_eq!(limits.next_append_size(None), Some(300));
    assert_eq!(Limits::none().next_append_size(None), None);
}

#[test]
fn limit_changes() {
    let before = Limits {
        max_size: Some(1000),
        min_append_size: Some(10),
        ..Limits::none()
    };
    let larger = Limits {
        max_size: Some(2000),
        min_append_size: Some(5),
        ..Limits::none()
    };
    assert!(larger.is_relaxation_of(&before));
    assert!(!before.is_relaxation_of(&larger));
    let new_min = Limits {
        min_size: Some(1),
        ..before
    };
    assert!(!new_min.is_relaxation_of(&before));
    assert!(Limits::none().is_relaxation_of(&before));
}

#[test]
fn constants() {
    assert_eq!(StatusCode::UPLOAD_RESUMPTION_SUPPORTED.as_u16(), 104);
    assert!(StatusCode::UPLOAD_RESUMPTION_SUPPORTED.is_informational());
    assert_eq!(
        StatusCode::UPLOAD_RESUMPTION_SUPPORTED.to_string(),
        "104 Upload Resumption Supported"
    );
    assert_eq!(PARTIAL_UPLOAD, "application/partial-upload");
    assert_eq!(INTEROP_VERSION, 11);
}

#[test]
fn problem_types() {
    let problem = problem::mismatching_offset(12_500_000, 25_000_000);
    assert_eq!(problem.problem_type(), problem::MISMATCHING_UPLOAD_OFFSET);
    assert_eq!(problem.status(), Some(StatusCode::CONFLICT));
    assert_eq!(
        problem
            .extension("expected-offset")
            .and_then(|v| v.as_u64()),
        Some(12_500_000)
    );
    assert_eq!(
        problem
            .extension("provided-offset")
            .and_then(|v| v.as_u64()),
        Some(25_000_000)
    );
    let problem = problem::inconsistent_length();
    assert_eq!(problem.problem_type(), problem::INCONSISTENT_UPLOAD_LENGTH);
    assert_eq!(problem.status(), Some(StatusCode::BAD_REQUEST));
    assert!(
        problem
            .to_json()
            .contains("inconsistent length values for upload")
    );
}
