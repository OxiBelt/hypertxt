//! `upload_state`: the upload resource of a server and the client's view of
//! an upload (draft-ietf-httpbis-resumable-upload-16), driven by a program.
//!
//! The input is limits, then the fields of a creation request (or none),
//! then operations: append requests with chosen fields, content chunks,
//! ends, interruptions, offset retrievals and cancellations on the server;
//! and interim, final and offset responses with chosen fields on the
//! client. The server's offset never decreases nor passes the length or
//! `max-size`; a rejected chunk changes nothing; a deactivated resource
//! stays deactivated and accepts nothing; a completed upload has its
//! offset as length; every response it builds has a status of its kind.
//! The client's offset never decreases nor passes a known length, and an
//! append it builds starts at that offset.

use whitetext_core::resumable_upload::client::{ClientUpload, Next};
use whitetext_core::resumable_upload::server::{Append, BodyEnd, Finished, NotCreated, Upload};
use whitetext_core::resumable_upload::{self, Limits, PARTIAL_UPLOAD};
use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Method, RequestHead, ResponseHead};
use whitetext_core::{PathAndQuery, StatusCode};

use crate::input::Input;

/// The `upload_state` fuzz target.
pub fn upload_state(data: &[u8]) {
    let mut input = Input::new(data);
    if input.bool() {
        client(&mut input);
    } else {
        server(&mut input);
    }
}

/// A small size, or none.
fn size(input: &mut Input<'_>) -> Option<u64> {
    match input.byte() {
        0..=31 => None,
        n => Some(u64::from(n - 32) * u64::from(input.byte() % 8 + 1)),
    }
}

fn limits(input: &mut Input<'_>) -> Limits {
    let limits = Limits {
        max_size: size(input).filter(|&n| n > 0),
        min_size: size(input),
        max_append_size: size(input).filter(|&n| n > 0),
        min_append_size: size(input),
        max_age: size(input),
    };
    if limits.is_consistent() {
        limits
    } else {
        Limits::none()
    }
}

/// Field lines from the input: a field chosen among the upload fields
/// and `Content-Type`/`Content-Encoding`, each with a value.
fn fields(input: &mut Input<'_>, headers: &mut HeaderMap) {
    const NAMES: [HeaderName; 7] = [
        HeaderName::UPLOAD_OFFSET,
        HeaderName::UPLOAD_COMPLETE,
        HeaderName::UPLOAD_LENGTH,
        HeaderName::UPLOAD_LIMIT,
        HeaderName::CONTENT_TYPE,
        HeaderName::CONTENT_ENCODING,
        HeaderName::LOCATION,
    ];
    for _ in 0..input.choose(5) {
        let name = input.pick(&NAMES).clone();
        let value = match input.choose(6) {
            0 => size(input).unwrap_or(0).to_string(),
            1 => String::from("?1"),
            2 => String::from("?0"),
            3 => String::from(PARTIAL_UPLOAD),
            4 => String::from("/upload/1"),
            _ => String::from_utf8_lossy(input.short_field()).into_owned(),
        };
        if let Ok(value) = HeaderValue::from_bytes(value.as_bytes()) {
            headers.append(name, value);
        }
    }
}

fn request(input: &mut Input<'_>, method: Method) -> RequestHead {
    let mut head = RequestHead::new(method, PathAndQuery::ROOT);
    fields(input, &mut head.headers);
    if input.bool() {
        resumable_upload::set_interop_version(&mut head.headers);
    }
    head
}

fn server(input: &mut Input<'_>) {
    let limits = limits(input);
    let creation = request(input, Method::POST);
    let location = HeaderValue::from_static("/upload/1");
    let (mut upload, append) = match Upload::create(&creation, size(input), limits, location) {
        Ok(created) => created,
        Err(NotCreated::Rejected(rejection)) => {
            assert!(rejection.head().status.is_client_error());
            return;
        }
        Err(_) => return,
    };
    assert_eq!(
        upload.creation_interim().status,
        StatusCode::UPLOAD_RESUMPTION_SUPPORTED
    );
    let mut appends: Vec<Append> = vec![append];
    let mut deactivated = false;
    for _ in 0..64 {
        if input.is_empty() {
            break;
        }
        let before = upload.offset();
        let complete = upload.is_complete();
        match input.choose(7) {
            0 => {
                let head = request(input, Method::PATCH);
                match upload.begin_append(&head, size(input)) {
                    Ok(append) => appends.push(append),
                    Err(rejection) => assert!(rejection.head().status.is_client_error()),
                }
            }
            1 | 2 => {
                let n = u64::from(input.byte());
                if let Some(append) = appends.last_mut() {
                    let room = upload.room(append);
                    match upload.accept(append, n) {
                        Ok(offset) => {
                            assert_eq!(offset, before + n);
                            assert!(room.is_none_or(|room| n <= room));
                        }
                        Err(_) => assert_eq!(upload.offset(), before),
                    }
                }
            }
            3 | 4 => {
                if let Some(append) = appends.pop() {
                    let end = if input.bool() {
                        BodyEnd::Complete
                    } else {
                        BodyEnd::Interrupted
                    };
                    match upload.finish(append, end) {
                        Finished::Appended(head) => assert!(head.status.is_success()),
                        Finished::Completed => {
                            assert!(upload.is_complete());
                            assert_eq!(upload.length(), Some(upload.offset()));
                        }
                        Finished::Rejected(rejection) => {
                            assert!(rejection.head().status.is_client_error());
                        }
                        Finished::Interrupted => {}
                    }
                }
            }
            5 => {
                let head = upload.offset_response();
                if deactivated {
                    assert_eq!(head.status, StatusCode::NOT_FOUND);
                } else {
                    assert_eq!(resumable_upload::upload_offset(&head.headers), Some(before));
                }
            }
            _ => {
                let _ = upload.cancel();
            }
        }
        assert!(upload.offset() >= before);
        assert!(
            upload
                .length()
                .is_none_or(|length| upload.offset() <= length)
        );
        assert!(limits.max_size.is_none_or(|max| upload.offset() <= max));
        assert!(!complete || upload.is_complete() || upload.is_deactivated());
        if deactivated {
            assert!(upload.is_deactivated());
            assert_eq!(upload.offset(), before);
        }
        deactivated = upload.is_deactivated();
    }
}

fn response(input: &mut Input<'_>, statuses: &[u16]) -> ResponseHead {
    let status = *input.pick(statuses);
    let mut head = ResponseHead::new(StatusCode::from_u16(status).unwrap_or(StatusCode::OK));
    fields(input, &mut head.headers);
    if input.bool() {
        resumable_upload::set_interop_version(&mut head.headers);
    }
    head
}

fn client(input: &mut Input<'_>) {
    const FINAL: [u16; 10] = [200, 201, 204, 307, 400, 404, 409, 413, 429, 503];
    let mut upload = ClientUpload::new(size(input));
    let mut headers = HeaderMap::new();
    upload.creation_headers(&mut headers, size(input), input.bool());
    for _ in 0..64 {
        if input.is_empty() {
            break;
        }
        let before = upload.offset();
        let length = upload.length();
        match input.choose(6) {
            0 => {
                let _ = upload.on_interim(&response(input, &[100, 103, 104]));
            }
            1 => {
                let _ = upload.on_final(&response(input, &FINAL));
            }
            2 => {
                let next = upload.on_offset(&response(input, &FINAL));
                if let Next::Append(offset) = next {
                    assert_eq!(offset, upload.offset());
                }
            }
            3 => {
                let mut headers = HeaderMap::new();
                upload.append_headers(&mut headers, size(input), input.bool());
                assert_eq!(resumable_upload::upload_offset(&headers), Some(before));
            }
            4 => {
                let _ = upload.on_interrupted();
            }
            _ => {
                let remaining = upload.length().map(|l| l.saturating_sub(before));
                if let (Some(size), Some(remaining)) =
                    (upload.next_append_size(remaining), remaining)
                {
                    assert!(size <= remaining);
                }
            }
        }
        assert!(upload.offset() >= before);
        if let Some(length) = length {
            assert_eq!(upload.length(), Some(length));
        }
        assert!(
            upload
                .length()
                .is_none_or(|length| upload.offset() <= length)
        );
    }
}
