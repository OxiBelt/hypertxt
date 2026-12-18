//! Tests of the client's view of an upload, with the examples of
//! draft-ietf-httpbis-resumable-upload-16.

use super::client::{ClientUpload, Failure, Interim, Next};
use super::*;
use crate::{HeaderMap, HeaderName, HeaderValue, ResponseHead, StatusCode};

fn response(status: u16, fields: &[(HeaderName, &'static str)]) -> ResponseHead {
    let status = StatusCode::from_bytes(alloc::format!("{status}").as_bytes()).unwrap();
    let mut head = ResponseHead::new(status);
    for (name, value) in fields {
        head.headers
            .append(name.clone(), HeaderValue::from_static(value));
    }
    head
}

const VERSION: (HeaderName, &str) = (HeaderName::UPLOAD_DRAFT_INTEROP_VERSION, "11");

fn announce() -> ResponseHead {
    response(
        104,
        &[
            (HeaderName::LOCATION, "https://example.com/upload/b530ce8ff"),
            (HeaderName::UPLOAD_LIMIT, "max-size=1234567890"),
            VERSION,
        ],
    )
}

fn creating(size: u64, completes: bool) -> (ClientUpload, HeaderMap) {
    let mut upload = ClientUpload::new(None);
    let mut headers = HeaderMap::new();
    upload.creation_headers(&mut headers, Some(size), completes);
    (upload, headers)
}

#[test]
fn creation_request_fields() {
    let (upload, headers) = creating(1000, true);
    assert_eq!(upload_complete(&headers), Some(true));
    assert_eq!(upload_length(&headers), Some(1000));
    assert!(has_interop_version(&headers));
    assert_eq!(upload.length(), Some(1000));
    let (upload, headers) = creating(300, false);
    assert_eq!(upload_complete(&headers), Some(false));
    assert_eq!(upload_length(&headers), None);
    assert_eq!(upload.length(), None);
}

#[test]
fn optimistic_creation_completes() {
    // §6.3 A.
    let (mut upload, _) = creating(1000, true);
    assert_eq!(upload.on_interim(&announce()), Ok(Interim::Resource));
    assert_eq!(
        upload.resource().map(HeaderValue::as_bytes),
        Some(&b"https://example.com/upload/b530ce8ff"[..])
    );
    assert_eq!(
        upload.limits().and_then(|l| l.max_size),
        Some(1_234_567_890)
    );
    let progress = response(104, &[(HeaderName::UPLOAD_OFFSET, "600"), VERSION]);
    assert_eq!(upload.on_interim(&progress), Ok(Interim::Progress(600)));
    assert_eq!(upload.offset(), 600);
    let done = response(
        201,
        &[
            (HeaderName::UPLOAD_COMPLETE, "?1"),
            (
                HeaderName::LOCATION,
                "https://example.com/project/123/files/b530ce8ff",
            ),
        ],
    );
    assert_eq!(upload.on_final(&done), Next::Done);
}

#[test]
fn interim_without_the_version_is_ignored() {
    let (mut upload, _) = creating(1000, true);
    let old = response(
        104,
        &[
            (HeaderName::LOCATION, "/upload/x"),
            (HeaderName::UPLOAD_DRAFT_INTEROP_VERSION, "6"),
        ],
    );
    assert_eq!(upload.on_interim(&old), Ok(Interim::Ignored));
    assert_eq!(upload.on_interim(&response(100, &[])), Ok(Interim::Ignored));
    assert!(upload.resource().is_none());
    // A server without resumption answers conventionally (§6.1,
    // §17.1.1): that response is the upload's.
    assert_eq!(upload.on_final(&response(500, &[])), Next::Done);
    // Without Upload-Complete: ?1 in the request, nothing can be resumed.
    let (mut upload, _) = creating(1000, false);
    assert_eq!(
        upload.on_final(&response(500, &[])),
        Next::Failed(Failure::NoResource)
    );
}

#[test]
fn server_error_after_announcement_resumes() {
    // §6.3 C, then §7 and §8.
    let (mut upload, _) = creating(1000, true);
    upload.on_interim(&announce()).unwrap();
    assert_eq!(upload.on_final(&response(500, &[])), Next::RetrieveOffset);
    let mut headers = HeaderMap::new();
    upload.offset_headers(&mut headers);
    assert!(has_interop_version(&headers));
    let offset = response(
        204,
        &[
            (HeaderName::UPLOAD_COMPLETE, "?0"),
            (HeaderName::UPLOAD_OFFSET, "400"),
            (HeaderName::UPLOAD_LENGTH, "1000"),
            (HeaderName::CACHE_CONTROL, "no-store"),
        ],
    );
    assert_eq!(upload.on_offset(&offset), Next::Append(400));
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::CONTENT_ENCODING,
        HeaderValue::from_static("gzip"),
    );
    upload.append_headers(&mut headers, Some(600), true);
    assert_eq!(
        headers
            .get(HeaderName::CONTENT_TYPE)
            .map(HeaderValue::as_bytes),
        Some(PARTIAL_UPLOAD.as_bytes())
    );
    assert!(!headers.contains(HeaderName::CONTENT_ENCODING));
    assert_eq!(upload_offset(&headers), Some(400));
    assert_eq!(upload_complete(&headers), Some(true));
    assert_eq!(upload_length(&headers), Some(1000));
    let done = response(200, &[(HeaderName::UPLOAD_COMPLETE, "?1")]);
    assert_eq!(upload.on_final(&done), Next::Done);
}

#[test]
fn careful_creation_then_appends() {
    // §17.2 and §8.3 A.
    let mut upload = ClientUpload::new(Some(1000));
    let mut headers = HeaderMap::new();
    upload.creation_headers(&mut headers, Some(0), false);
    assert_eq!(upload_length(&headers), Some(1000));
    let created = response(
        201,
        &[
            (HeaderName::LOCATION, "/upload/3fd4994ad"),
            (HeaderName::UPLOAD_COMPLETE, "?0"),
            (HeaderName::UPLOAD_LIMIT, "max-append-size=400"),
        ],
    );
    assert_eq!(upload.on_final(&created), Next::Append(0));
    assert_eq!(upload.next_append_size(Some(1000)), Some(400));
    let mut headers = HeaderMap::new();
    upload.append_headers(&mut headers, Some(400), false);
    let progress = response(104, &[(HeaderName::UPLOAD_OFFSET, "250"), VERSION]);
    assert_eq!(upload.on_interim(&progress), Ok(Interim::Progress(250)));
    // A progress offset beyond the data sent is not credible.
    let beyond = response(104, &[(HeaderName::UPLOAD_OFFSET, "900"), VERSION]);
    assert_eq!(upload.on_interim(&beyond), Ok(Interim::Ignored));
    let appended = response(204, &[(HeaderName::UPLOAD_COMPLETE, "?0")]);
    assert_eq!(upload.on_final(&appended), Next::Append(400));
    // An Upload-Offset that contradicts the inferred offset (§4.1.1).
    upload.append_headers(&mut HeaderMap::new(), Some(400), false);
    let wrong = response(
        204,
        &[
            (HeaderName::UPLOAD_COMPLETE, "?0"),
            (HeaderName::UPLOAD_OFFSET, "700"),
        ],
    );
    assert_eq!(upload.on_final(&wrong), Next::Failed(Failure::Inconsistent));
}

#[test]
fn creation_without_location_fails() {
    let (mut upload, _) = creating(0, false);
    let created = response(201, &[(HeaderName::UPLOAD_COMPLETE, "?0")]);
    assert_eq!(upload.on_final(&created), Next::Failed(Failure::NoResource));
}

#[test]
fn location_must_not_change() {
    let (mut upload, _) = creating(1000, false);
    upload.on_interim(&announce()).unwrap();
    let moved = response(
        104,
        &[
            (HeaderName::LOCATION, "https://example.com/upload/other"),
            VERSION,
        ],
    );
    assert_eq!(upload.on_interim(&moved), Err(Failure::LocationChanged));
    assert!(upload.should_cancel());
}

#[test]
fn limits_that_exclude_the_representation() {
    let (mut upload, _) = creating(1000, true);
    let small = response(
        104,
        &[
            (HeaderName::LOCATION, "/upload/x"),
            (HeaderName::UPLOAD_LIMIT, "max-size=500"),
            VERSION,
        ],
    );
    assert_eq!(upload.on_interim(&small), Err(Failure::Limits));
    // An invalid field is ignored as a whole.
    let (mut upload, _) = creating(1000, true);
    let invalid = response(
        104,
        &[
            (HeaderName::LOCATION, "/upload/x"),
            (HeaderName::UPLOAD_LIMIT, "max-size=500, min-size=600"),
            VERSION,
        ],
    );
    assert_eq!(upload.on_interim(&invalid), Ok(Interim::Resource));
    assert!(upload.limits().is_none());
}

#[test]
fn retry_heuristics() {
    // §11.
    let resumable = || {
        let (mut upload, _) = creating(1000, true);
        upload.on_interim(&announce()).unwrap();
        upload
    };
    let conflict = response(
        409,
        &[
            (HeaderName::UPLOAD_COMPLETE, "?0"),
            (HeaderName::UPLOAD_OFFSET, "300"),
        ],
    );
    assert_eq!(resumable().on_final(&conflict), Next::Append(300));
    let conflict = response(409, &[(HeaderName::UPLOAD_COMPLETE, "?0")]);
    assert_eq!(resumable().on_final(&conflict), Next::RetrieveOffset);
    assert_eq!(resumable().on_final(&response(413, &[])), Next::Shrink);
    assert_eq!(resumable().on_final(&response(429, &[])), Next::RetryLater);
    assert_eq!(
        resumable().on_final(&response(503, &[])),
        Next::RetrieveOffset
    );
    assert_eq!(
        resumable().on_final(&response(403, &[])),
        Next::Failed(Failure::Refused)
    );
    // A redirect that does not complete the upload is not followed (§4).
    let redirect = response(
        307,
        &[
            (HeaderName::UPLOAD_COMPLETE, "?0"),
            (HeaderName::LOCATION, "/elsewhere"),
        ],
    );
    assert_eq!(
        resumable().on_final(&redirect),
        Next::Failed(Failure::Refused)
    );
    // An error from the target resource ends the upload (§6.1).
    let processed = response(400, &[(HeaderName::UPLOAD_COMPLETE, "?1")]);
    assert_eq!(resumable().on_final(&processed), Next::Done);
    // No final response.
    assert_eq!(resumable().on_interrupted(), Next::RetrieveOffset);
    let (mut upload, _) = creating(1000, true);
    assert_eq!(upload.on_interrupted(), Next::Failed(Failure::NoResource));
}

#[test]
fn offset_retrieval_outcomes() {
    let resumable = || {
        let (mut upload, _) = creating(1000, true);
        upload.on_interim(&announce()).unwrap();
        upload
            .on_interim(&response(
                104,
                &[(HeaderName::UPLOAD_OFFSET, "500"), VERSION],
            ))
            .unwrap();
        upload
    };
    let offset = |value: &'static str| {
        response(
            204,
            &[
                (HeaderName::UPLOAD_COMPLETE, "?0"),
                (HeaderName::UPLOAD_OFFSET, value),
            ],
        )
    };
    // The offset as seen by the client never decreases (§4.1).
    assert_eq!(
        resumable().on_offset(&offset("400")),
        Next::Failed(Failure::Inconsistent)
    );
    assert_eq!(resumable().on_offset(&offset("700")), Next::Append(700));
    assert_eq!(
        resumable().on_offset(&offset("1001")),
        Next::Failed(Failure::Inconsistent)
    );
    assert_eq!(
        resumable().on_offset(&response(204, &[])),
        Next::RetrieveOffset
    );
    assert_eq!(
        resumable().on_offset(&response(503, &[])),
        Next::RetrieveOffset
    );
    assert_eq!(
        resumable().on_offset(&response(404, &[])),
        Next::Failed(Failure::Refused)
    );
    let length = response(
        204,
        &[
            (HeaderName::UPLOAD_OFFSET, "500"),
            (HeaderName::UPLOAD_LENGTH, "999"),
        ],
    );
    assert_eq!(
        resumable().on_offset(&length),
        Next::Failed(Failure::Inconsistent)
    );
    // A length below the offset is not recorded (found by fuzzing).
    let mut upload = ClientUpload::new(None);
    upload.creation_headers(&mut HeaderMap::new(), Some(0), false);
    let created = response(
        201,
        &[
            (HeaderName::LOCATION, "/upload/x"),
            (HeaderName::UPLOAD_COMPLETE, "?0"),
        ],
    );
    assert_eq!(upload.on_final(&created), Next::Append(0));
    upload.append_headers(&mut HeaderMap::new(), Some(10), false);
    let appended = response(204, &[(HeaderName::UPLOAD_COMPLETE, "?0")]);
    assert_eq!(upload.on_final(&appended), Next::Append(10));
    let short = response(
        204,
        &[
            (HeaderName::UPLOAD_OFFSET, "10"),
            (HeaderName::UPLOAD_LENGTH, "5"),
        ],
    );
    assert_eq!(
        upload.on_offset(&short),
        Next::Failed(Failure::Inconsistent)
    );
    assert_eq!(upload.length(), None);
    let complete = response(
        204,
        &[
            (HeaderName::UPLOAD_COMPLETE, "?1"),
            (HeaderName::UPLOAD_OFFSET, "1000"),
        ],
    );
    assert_eq!(resumable().on_offset(&complete), Next::CompletedElsewhere);
}

#[test]
fn completing_request_needs_a_completing_answer() {
    let mut upload = ClientUpload::new(None);
    upload.creation_headers(&mut HeaderMap::new(), Some(0), false);
    let created = response(
        201,
        &[
            (HeaderName::LOCATION, "/upload/x"),
            (HeaderName::UPLOAD_COMPLETE, "?0"),
        ],
    );
    assert_eq!(upload.on_final(&created), Next::Append(0));
    upload.append_headers(&mut HeaderMap::new(), Some(10), true);
    assert_eq!(upload.length(), Some(10));
    let wrong = response(204, &[(HeaderName::UPLOAD_COMPLETE, "?0")]);
    assert_eq!(upload.on_final(&wrong), Next::Failed(Failure::Inconsistent));
    assert_eq!(upload.on_final(&wrong), Next::Failed(Failure::Refused));
}

#[test]
fn incomplete_success_needs_the_field() {
    // §6.1: a conventional 201 with a `Location` is no upload resource.
    let (mut upload, _) = creating(0, false);
    let conventional = response(201, &[(HeaderName::LOCATION, "/files/1")]);
    assert_eq!(
        upload.on_final(&conventional),
        Next::Failed(Failure::NoResource)
    );
    assert!(upload.resource().is_none());
    // §8.1: an append answer leaves the upload incomplete explicitly.
    let mut upload = ClientUpload::new(Some(1000));
    upload.creation_headers(&mut HeaderMap::new(), Some(0), false);
    let created = response(
        201,
        &[
            (HeaderName::LOCATION, "/upload/a"),
            (HeaderName::UPLOAD_COMPLETE, "?0"),
        ],
    );
    assert_eq!(upload.on_final(&created), Next::Append(0));
    upload.append_headers(&mut HeaderMap::new(), Some(400), false);
    assert_eq!(
        upload.on_final(&response(204, &[])),
        Next::Failed(Failure::Inconsistent)
    );
}

#[test]
fn cancellation_fields() {
    let (mut upload, _) = creating(10, false);
    let mut headers = HeaderMap::new();
    upload.cancel_headers(&mut headers);
    assert!(has_interop_version(&headers));
    // No request is in flight any more.
    assert_eq!(
        upload.on_final(&response(204, &[])),
        Next::Failed(Failure::Refused)
    );
}

#[test]
fn limits_below_the_acknowledged_offset() {
    // §5.3: an unknown length, but 300 bytes already acknowledged.
    let mut upload = ClientUpload::new(None);
    upload.creation_headers(&mut HeaderMap::new(), Some(300), false);
    let created = response(
        201,
        &[
            (HeaderName::LOCATION, "/upload/a"),
            (HeaderName::UPLOAD_COMPLETE, "?0"),
        ],
    );
    assert_eq!(upload.on_final(&created), Next::Append(300));
    let smaller = response(
        204,
        &[
            (HeaderName::UPLOAD_OFFSET, "300"),
            (HeaderName::UPLOAD_COMPLETE, "?0"),
            (HeaderName::UPLOAD_LIMIT, "max-size=100"),
        ],
    );
    assert_eq!(upload.on_offset(&smaller), Next::Failed(Failure::Limits));
}
