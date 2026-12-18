//! Tests of the server's upload resource, with the examples of
//! draft-ietf-httpbis-resumable-upload-16 §6.3, §7.3, §8.3 and §9.3.

use super::server::{BodyEnd, Finished, NotCreated, RejectionKind, Upload, sends_interim};
use super::*;
use crate::{HeaderName, HeaderValue, Method, RequestHead, StatusCode};

fn request(method: Method, fields: &[(HeaderName, &'static str)]) -> RequestHead {
    let mut head = RequestHead::new(method, crate::PathAndQuery::from_bytes(b"/upload").unwrap());
    for (name, value) in fields {
        head.headers
            .append(name.clone(), HeaderValue::from_static(value));
    }
    head
}

fn field(head: &crate::ResponseHead, name: HeaderName) -> Option<&[u8]> {
    head.headers.get(name).map(HeaderValue::as_bytes)
}

fn limits() -> Limits {
    Limits {
        max_size: Some(1_234_567_890),
        ..Limits::none()
    }
}

fn location() -> HeaderValue {
    HeaderValue::from_static("https://example.com/upload/3fd4994ad")
}

fn create(fields: &[(HeaderName, &'static str)], length: Option<u64>) -> (Upload, server::Append) {
    match Upload::create(&request(Method::POST, fields), length, limits(), location()) {
        Ok(created) => created,
        Err(error) => panic!("not created: {error:?}"),
    }
}

fn patch(fields: &[(HeaderName, &'static str)]) -> RequestHead {
    let mut all = alloc::vec![(HeaderName::CONTENT_TYPE, PARTIAL_UPLOAD)];
    all.extend_from_slice(fields);
    request(Method::PATCH, &all)
}

#[test]
fn creation_with_all_data() {
    // §6.3 A, scaled down.
    let (mut upload, mut append) = create(
        &[
            (HeaderName::UPLOAD_LENGTH, "1000"),
            (HeaderName::UPLOAD_COMPLETE, "?1"),
            (HeaderName::UPLOAD_DRAFT_INTEROP_VERSION, "11"),
        ],
        Some(1000),
    );
    assert!(append.is_creation() && append.completes());
    assert_eq!(upload.length(), Some(1000));
    let interim = upload.creation_interim();
    assert_eq!(interim.status, StatusCode::UPLOAD_RESUMPTION_SUPPORTED);
    assert_eq!(
        field(&interim, HeaderName::LOCATION),
        Some(&b"https://example.com/upload/3fd4994ad"[..])
    );
    assert_eq!(
        field(&interim, HeaderName::UPLOAD_LIMIT),
        Some(&b"max-size=1234567890"[..])
    );
    assert!(has_interop_version(&interim.headers));
    assert_eq!(upload.accept(&mut append, 600).ok(), Some(600));
    let progress = upload.progress_interim();
    assert_eq!(upload_offset(&progress.headers), Some(600));
    assert!(!progress.headers.contains(HeaderName::LOCATION));
    assert_eq!(upload.accept(&mut append, 400).ok(), Some(1000));
    assert!(matches!(
        upload.finish(append, BodyEnd::Complete),
        Finished::Completed
    ));
    assert!(upload.is_complete());
    let mut response = crate::ResponseHead::new(StatusCode::CREATED);
    server::mark_complete(&mut response.headers);
    assert_eq!(upload_complete(&response.headers), Some(true));
}

#[test]
fn interim_needs_the_interop_version() {
    let with = request(
        Method::POST,
        &[(HeaderName::UPLOAD_DRAFT_INTEROP_VERSION, "11")],
    );
    let older = request(
        Method::POST,
        &[(HeaderName::UPLOAD_DRAFT_INTEROP_VERSION, "10")],
    );
    assert!(sends_interim(&with));
    assert!(!sends_interim(&older));
    assert!(!sends_interim(&request(Method::POST, &[])));
}

#[test]
fn creation_of_a_part_then_append() {
    // §6.3 B and §8.3 A, B, scaled down.
    let (mut upload, mut append) = create(
        &[
            (HeaderName::UPLOAD_COMPLETE, "?0"),
            (HeaderName::UPLOAD_LENGTH, "1000"),
        ],
        Some(300),
    );
    assert_eq!(upload.accept(&mut append, 300).ok(), Some(300));
    let Finished::Appended(response) = upload.finish(append, BodyEnd::Complete) else {
        panic!("not appended");
    };
    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(
        field(&response, HeaderName::LOCATION),
        Some(location().as_bytes())
    );
    assert_eq!(upload_complete(&response.headers), Some(false));
    assert!(response.headers.contains(HeaderName::UPLOAD_LIMIT));

    let request = patch(&[
        (HeaderName::UPLOAD_COMPLETE, "?0"),
        (HeaderName::UPLOAD_OFFSET, "300"),
    ]);
    let mut append = upload.begin_append(&request, Some(200)).unwrap();
    upload.accept(&mut append, 200).unwrap();
    let Finished::Appended(response) = upload.finish(append, BodyEnd::Complete) else {
        panic!("not appended");
    };
    assert_eq!(response.status, StatusCode::NO_CONTENT);
    assert_eq!(upload_offset(&response.headers), Some(500));
    assert_eq!(upload_complete(&response.headers), Some(false));

    let request = patch(&[
        (HeaderName::UPLOAD_COMPLETE, "?1"),
        (HeaderName::UPLOAD_OFFSET, "500"),
    ]);
    let mut append = upload.begin_append(&request, Some(500)).unwrap();
    upload.accept(&mut append, 500).unwrap();
    assert!(matches!(
        upload.finish(append, BodyEnd::Complete),
        Finished::Completed
    ));
    assert!(upload.is_complete());
}

#[test]
fn offset_retrieval() {
    // §7.3.
    let (mut upload, mut append) = create(
        &[
            (HeaderName::UPLOAD_COMPLETE, "?1"),
            (HeaderName::UPLOAD_LENGTH, "1000"),
        ],
        None,
    );
    upload.accept(&mut append, 250).unwrap();
    upload.set_max_age(Some(3600));
    let response = upload.offset_response();
    assert_eq!(response.status, StatusCode::NO_CONTENT);
    assert_eq!(upload_offset(&response.headers), Some(250));
    assert_eq!(upload_complete(&response.headers), Some(false));
    assert_eq!(upload_length(&response.headers), Some(1000));
    assert_eq!(
        field(&response, HeaderName::UPLOAD_LIMIT),
        Some(&b"max-size=1234567890, max-age=3600"[..])
    );
    assert_eq!(
        field(&response, HeaderName::CACHE_CONTROL),
        Some(&b"no-store"[..])
    );
    // The retrieval superseded the creation request (§10).
    assert!(!upload.is_current(&append));
    assert!(upload.accept(&mut append, 1).is_err());
    assert_eq!(upload.offset(), 250);
    assert!(matches!(
        upload.finish(append, BodyEnd::Complete),
        Finished::Interrupted
    ));
}

#[test]
fn interrupted_transfer_keeps_its_data() {
    let (mut upload, mut append) = create(&[(HeaderName::UPLOAD_COMPLETE, "?1")], Some(1000));
    upload.accept(&mut append, 400).unwrap();
    assert!(matches!(
        upload.finish(append, BodyEnd::Interrupted),
        Finished::Interrupted
    ));
    assert_eq!(upload.offset(), 400);
    assert!(!upload.is_complete());
    // The length from Upload-Complete: ?1 and Content-Length was recorded.
    assert_eq!(upload.length(), Some(1000));
}

#[test]
fn short_content_is_an_interruption() {
    let (mut upload, mut append) = create(&[(HeaderName::UPLOAD_COMPLETE, "?1")], Some(10));
    upload.accept(&mut append, 4).unwrap();
    assert!(matches!(
        upload.finish(append, BodyEnd::Complete),
        Finished::Interrupted
    ));
}

#[test]
fn append_checks() {
    let (mut upload, mut append) = create(&[(HeaderName::UPLOAD_COMPLETE, "?0")], None);
    upload.accept(&mut append, 10).unwrap();
    let _ = upload.finish(append, BodyEnd::Complete);

    let kind = |upload: &mut Upload, request: &RequestHead| {
        upload.begin_append(request, None).err().map(|rejection| {
            assert_eq!(upload_complete(&rejection.head().headers), Some(false));
            (rejection.kind(), rejection.head().status)
        })
    };
    let plain = request(
        Method::PATCH,
        &[
            (HeaderName::UPLOAD_COMPLETE, "?0"),
            (HeaderName::UPLOAD_OFFSET, "10"),
        ],
    );
    assert_eq!(
        kind(&mut upload, &plain),
        Some((RejectionKind::MediaType, StatusCode::UNSUPPORTED_MEDIA_TYPE))
    );
    let coded = patch(&[
        (HeaderName::UPLOAD_COMPLETE, "?0"),
        (HeaderName::UPLOAD_OFFSET, "10"),
        (HeaderName::CONTENT_ENCODING, "gzip"),
    ]);
    assert_eq!(
        kind(&mut upload, &coded),
        Some((
            RejectionKind::ContentEncoding,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        ))
    );
    for fields in [
        &[(HeaderName::UPLOAD_COMPLETE, "?0")][..],
        &[(HeaderName::UPLOAD_OFFSET, "10")][..],
        &[
            (HeaderName::UPLOAD_COMPLETE, "1"),
            (HeaderName::UPLOAD_OFFSET, "10"),
        ][..],
    ] {
        assert_eq!(
            kind(&mut upload, &patch(fields)),
            Some((RejectionKind::MissingFields, StatusCode::BAD_REQUEST))
        );
    }
    let wrong = patch(&[
        (HeaderName::UPLOAD_COMPLETE, "?0"),
        (HeaderName::UPLOAD_OFFSET, "7"),
    ]);
    let rejection = upload.begin_append(&wrong, None).unwrap_err();
    assert_eq!(rejection.kind(), RejectionKind::MismatchingOffset);
    assert_eq!(rejection.head().status, StatusCode::CONFLICT);
    assert_eq!(upload_offset(&rejection.head().headers), Some(10));
    let problem = rejection.problem().unwrap();
    assert_eq!(problem.problem_type(), problem::MISMATCHING_UPLOAD_OFFSET);
    assert_eq!(
        problem.to_json(),
        "{\"type\":\"https://iana.org/assignments/http-problem-types#mismatching-upload-offset\",\
         \"status\":409,\"title\":\"offset from request does not match offset of resource\",\
         \"expected-offset\":10,\"provided-offset\":7}"
    );
    assert_eq!(
        field(rejection.head(), HeaderName::CONTENT_TYPE),
        Some(&b"application/problem+json"[..])
    );
    // Parameters and case of the media type do not matter.
    let mut fine = request(
        Method::PATCH,
        &[
            (HeaderName::CONTENT_TYPE, "Application/Partial-Upload; x=1"),
            (HeaderName::UPLOAD_COMPLETE, "?0"),
            (HeaderName::UPLOAD_OFFSET, "10"),
        ],
    );
    assert!(upload.begin_append(&fine, Some(0)).is_ok());
    fine.headers.remove(HeaderName::UPLOAD_OFFSET);
    assert!(upload.begin_append(&fine, Some(0)).is_err());
}

#[test]
fn inconsistent_lengths() {
    // Upload-Length against Upload-Complete: ?1 with Content-Length (§4.3).
    let creation = request(
        Method::POST,
        &[
            (HeaderName::UPLOAD_COMPLETE, "?1"),
            (HeaderName::UPLOAD_LENGTH, "100"),
        ],
    );
    let Err(NotCreated::Rejected(rejection)) =
        Upload::create(&creation, Some(99), limits(), location())
    else {
        panic!("created");
    };
    assert_eq!(rejection.kind(), RejectionKind::InconsistentLength);
    assert_eq!(rejection.head().status, StatusCode::BAD_REQUEST);
    assert_eq!(
        rejection.problem().unwrap().problem_type(),
        problem::INCONSISTENT_UPLOAD_LENGTH
    );

    // A length that changes between requests.
    let (mut upload, mut append) = create(
        &[
            (HeaderName::UPLOAD_COMPLETE, "?0"),
            (HeaderName::UPLOAD_LENGTH, "100"),
        ],
        Some(10),
    );
    upload.accept(&mut append, 10).unwrap();
    let _ = upload.finish(append, BodyEnd::Complete);
    let changed = patch(&[
        (HeaderName::UPLOAD_COMPLETE, "?0"),
        (HeaderName::UPLOAD_OFFSET, "10"),
        (HeaderName::UPLOAD_LENGTH, "200"),
    ]);
    let rejection = upload.begin_append(&changed, None).unwrap_err();
    assert_eq!(rejection.kind(), RejectionKind::InconsistentLength);
    // Completing early, with chunked content.
    let early = patch(&[
        (HeaderName::UPLOAD_COMPLETE, "?1"),
        (HeaderName::UPLOAD_OFFSET, "10"),
    ]);
    let mut append = upload.begin_append(&early, None).unwrap();
    upload.accept(&mut append, 50).unwrap();
    let Finished::Rejected(rejection) = upload.finish(append, BodyEnd::Complete) else {
        panic!("completed");
    };
    assert_eq!(rejection.kind(), RejectionKind::InconsistentLength);
    assert!(!upload.is_complete() && !upload.is_deactivated());
}

#[test]
fn passing_the_length_deactivates() {
    let (mut upload, mut append) = create(
        &[
            (HeaderName::UPLOAD_COMPLETE, "?0"),
            (HeaderName::UPLOAD_LENGTH, "100"),
        ],
        None,
    );
    assert_eq!(upload.room(&append), Some(100));
    upload.accept(&mut append, 90).unwrap();
    assert_eq!(upload.room(&append), Some(10));
    let rejection = upload.accept(&mut append, 11).unwrap_err();
    assert_eq!(rejection.kind(), RejectionKind::TooLarge);
    assert_eq!(rejection.head().status, StatusCode::CONTENT_TOO_LARGE);
    assert!(upload.is_deactivated());
    assert_eq!(upload.offset(), 90);
    assert_eq!(upload.offset_response().status, StatusCode::NOT_FOUND);

    // Announced content past the length.
    let (mut upload, mut append) = create(
        &[
            (HeaderName::UPLOAD_COMPLETE, "?0"),
            (HeaderName::UPLOAD_LENGTH, "100"),
        ],
        None,
    );
    upload.accept(&mut append, 50).unwrap();
    let _ = upload.finish(append, BodyEnd::Complete);
    let long = patch(&[
        (HeaderName::UPLOAD_COMPLETE, "?0"),
        (HeaderName::UPLOAD_OFFSET, "50"),
    ]);
    let rejection = upload.begin_append(&long, Some(51)).unwrap_err();
    assert_eq!(rejection.kind(), RejectionKind::TooLarge);
    assert!(upload.is_deactivated());
}

#[test]
fn limits_on_creation() {
    let limits = Limits {
        max_size: Some(1000),
        min_size: Some(100),
        max_append_size: Some(500),
        min_append_size: Some(50),
        max_age: None,
    };
    let try_create = |fields: &[(HeaderName, &'static str)], length| {
        Upload::create(&request(Method::POST, fields), length, limits, location())
    };
    let complete = [(HeaderName::UPLOAD_COMPLETE, "?1")];
    let partial = [(HeaderName::UPLOAD_COMPLETE, "?0")];
    // Too large: 413 with the limits (§5.4).
    let Err(NotCreated::Rejected(rejection)) = try_create(&complete, Some(2000)) else {
        panic!("created");
    };
    assert_eq!(rejection.kind(), RejectionKind::TooLarge);
    assert_eq!(
        field(rejection.head(), HeaderName::UPLOAD_LIMIT),
        Some(&b"max-size=1000, min-size=100, max-append-size=500, min-append-size=50"[..])
    );
    // Too small, or no length with min-size: no upload resource.
    assert!(matches!(
        try_create(&complete, Some(10)),
        Err(NotCreated::NotOffered)
    ));
    assert!(matches!(
        try_create(&partial, Some(10)),
        Err(NotCreated::NotOffered)
    ));
    // Content beyond max-append-size, or below min-append-size.
    let with_length = [
        (HeaderName::UPLOAD_COMPLETE, "?0"),
        (HeaderName::UPLOAD_LENGTH, "900"),
    ];
    let Err(NotCreated::Rejected(rejection)) = try_create(&with_length, Some(600)) else {
        panic!("created");
    };
    assert_eq!(
        (rejection.kind(), rejection.head().status),
        (RejectionKind::AppendSize, StatusCode::CONTENT_TOO_LARGE)
    );
    let Err(NotCreated::Rejected(rejection)) = try_create(&with_length, Some(20)) else {
        panic!("created");
    };
    assert_eq!(
        (rejection.kind(), rejection.head().status),
        (RejectionKind::AppendSize, StatusCode::BAD_REQUEST)
    );
    // An empty creation request is fine (§5.1.4).
    assert!(try_create(&with_length, Some(0)).is_ok());
    // Not an upload creation request.
    assert!(matches!(
        try_create(&[], Some(10)),
        Err(NotCreated::NotRequested)
    ));
}

#[test]
fn max_append_size_with_chunked_content() {
    let limits = Limits {
        max_append_size: Some(100),
        ..Limits::none()
    };
    let creation = request(Method::POST, &[(HeaderName::UPLOAD_COMPLETE, "?0")]);
    let (mut upload, mut append) = Upload::create(&creation, None, limits, location()).unwrap();
    upload.accept(&mut append, 80).unwrap();
    assert_eq!(upload.room(&append), Some(20));
    let rejection = upload.accept(&mut append, 30).unwrap_err();
    assert_eq!(rejection.kind(), RejectionKind::AppendSize);
    assert_eq!(rejection.head().status, StatusCode::CONTENT_TOO_LARGE);
    // The data appended so far stays and the upload goes on (§11).
    assert_eq!(upload.offset(), 80);
    assert!(!upload.is_deactivated());
    let next = patch(&[
        (HeaderName::UPLOAD_COMPLETE, "?1"),
        (HeaderName::UPLOAD_OFFSET, "80"),
    ]);
    let mut append = upload.begin_append(&next, Some(30)).unwrap();
    upload.accept(&mut append, 30).unwrap();
    assert!(matches!(
        upload.finish(append, BodyEnd::Complete),
        Finished::Completed
    ));
    assert_eq!(upload.length(), Some(110));
}

#[test]
fn new_append_supersedes_the_transfer() {
    // §10: an append after a lost connection, while the server still
    // reads the old request.
    let (mut upload, mut old) = create(&[(HeaderName::UPLOAD_COMPLETE, "?1")], Some(100));
    upload.accept(&mut old, 40).unwrap();
    let resume = patch(&[
        (HeaderName::UPLOAD_COMPLETE, "?1"),
        (HeaderName::UPLOAD_OFFSET, "40"),
    ]);
    let mut new = upload.begin_append(&resume, Some(60)).unwrap();
    assert!(!upload.is_current(&old));
    assert!(upload.accept(&mut old, 10).is_err());
    assert!(matches!(
        upload.finish(old, BodyEnd::Complete),
        Finished::Interrupted
    ));
    upload.accept(&mut new, 60).unwrap();
    assert!(matches!(
        upload.finish(new, BodyEnd::Complete),
        Finished::Completed
    ));
}

#[test]
fn completed_and_cancelled_uploads() {
    let (mut upload, mut append) = create(&[(HeaderName::UPLOAD_COMPLETE, "?1")], Some(5));
    upload.accept(&mut append, 5).unwrap();
    assert!(matches!(
        upload.finish(append, BodyEnd::Complete),
        Finished::Completed
    ));
    let response = upload.offset_response();
    assert_eq!(upload_complete(&response.headers), Some(true));
    assert_eq!(upload_offset(&response.headers), Some(5));
    let again = patch(&[
        (HeaderName::UPLOAD_COMPLETE, "?1"),
        (HeaderName::UPLOAD_OFFSET, "5"),
    ]);
    let rejection = upload.begin_append(&again, Some(0)).unwrap_err();
    assert_eq!(rejection.kind(), RejectionKind::Completed);
    assert_eq!(upload_complete(&rejection.head().headers), Some(false));

    // §9.3.
    assert_eq!(upload.cancel().status, StatusCode::NO_CONTENT);
    assert!(upload.is_deactivated());
    assert_eq!(upload.cancel().status, StatusCode::NOT_FOUND);
    let rejection = upload.begin_append(&again, Some(0)).unwrap_err();
    assert_eq!(rejection.kind(), RejectionKind::Deactivated);

    let rejection = Upload::method_not_allowed();
    assert_eq!(rejection.head().status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        field(rejection.head(), HeaderName::ALLOW),
        Some(&b"GET, HEAD, PATCH, DELETE"[..])
    );
}

#[test]
fn offsets_saturate() {
    let (mut upload, mut append) = create(&[(HeaderName::UPLOAD_COMPLETE, "?0")], None);
    let unbounded = Limits::none();
    assert!(unbounded.is_empty());
    upload.accept(&mut append, 1_000_000_000).unwrap();
    // Past max-size (1234567890): deactivated, not overflowed.
    assert!(upload.accept(&mut append, u64::MAX).is_err());
    assert!(upload.is_deactivated());
}

#[test]
fn refused_chunk_ends_the_transfer() {
    // A completing request with chunked content refused by
    // `max-append-size` must not complete a truncated representation.
    let limits = Limits {
        max_append_size: Some(100),
        ..Limits::none()
    };
    let creation = request(Method::POST, &[(HeaderName::UPLOAD_COMPLETE, "?1")]);
    let (mut upload, mut append) = Upload::create(&creation, None, limits, location()).unwrap();
    upload.accept(&mut append, 100).unwrap();
    assert!(upload.accept(&mut append, 50).is_err());
    assert!(matches!(
        upload.finish(append, BodyEnd::Complete),
        Finished::Interrupted
    ));
    assert!(!upload.is_complete());
    assert_eq!(upload.offset(), 100);
}

#[test]
fn offsets_stay_structured_field_integers() {
    let creation = request(Method::POST, &[(HeaderName::UPLOAD_COMPLETE, "?0")]);
    let (mut upload, mut append) =
        Upload::create(&creation, None, Limits::none(), location()).unwrap();
    let max = crate::sf::MAX_INTEGER as u64;
    assert_eq!(upload.accept(&mut append, max).ok(), Some(max));
    let rejection = upload.accept(&mut append, 1).unwrap_err();
    assert_eq!(rejection.kind(), RejectionKind::TooLarge);
    assert!(upload.is_deactivated());
}
