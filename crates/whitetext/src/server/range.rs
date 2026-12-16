//! Answering range requests (RFC 9110 §14).

use std::hash::{BuildHasher, RandomState};
use whitetext_core::conditional::{Preconditions, Validators};

use whitetext_core::range::{
    Boundary, ByteRanges, ContentRange, Resolution, write_end, write_part_head,
};
use whitetext_core::{
    HeaderName, HeaderValue, Method, RequestHead, Response, ResponseHead, StatusCode,
};

use crate::body::Body;

/// The most parts a `multipart/byteranges` response holds; a request for
/// more (after overlapping ranges are merged) gets the whole
/// representation (§14.2).
pub const MAX_RANGES: usize = 16;

/// The response to a `GET` of `data`, a representation held in memory
/// whose `200` head is `ok`, honouring the request's `Range`.
///
/// The range is honoured for a `GET` with one `Range` field in the `bytes`
/// unit when `If-Range` holds ([`Preconditions::range_applies`] with
/// `current`): one range is a `206 Partial Content` with `Content-Range`,
/// several a `206` with a `multipart/byteranges` body, and none that
/// overlaps the data a `416 Range Not Satisfiable` with `Content-Range:
/// bytes */length`. Otherwise, and for a `Range` that does not parse or
/// asks for more than [`MAX_RANGES`] parts, the response is the `200` with
/// all of `data`. Every response says `Accept-Ranges: bytes`. A head `ok`
/// whose status is not `200` is returned with `data` as it is.
///
/// A `206` keeps the fields of `ok` (`ETag`, `Cache-Control` and the
/// like, which §15.3.7 asks for), with `Content-Range` for one part or a
/// `multipart/byteranges` `Content-Type` for several.
///
/// Preconditions are checked first, with
/// [`check_preconditions`](super::check_preconditions).
pub fn respond_with_ranges(
    request: &RequestHead,
    preconditions: &Preconditions,
    current: &Validators<'_>,
    mut ok: ResponseHead,
    data: Vec<u8>,
) -> Response<Body> {
    if ok.status != StatusCode::OK {
        return Response::new(ok, Body::from(data));
    }
    if !ok.headers.contains(HeaderName::ACCEPT_RANGES) {
        ok.headers
            .append(HeaderName::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }
    let mut lines = request.headers.get_all(HeaderName::RANGE);
    let range = match (lines.next(), lines.next()) {
        (Some(range), None) if request.method == Method::GET => range,
        _ => return Response::new(ok, Body::from(data)),
    };
    if !preconditions.range_applies(current) {
        return Response::new(ok, Body::from(data));
    }
    let Ok(ranges) = ByteRanges::parse(range.as_bytes()) else {
        return Response::new(ok, Body::from(data));
    };
    let length = data.len() as u64;
    let parts = match ranges.resolve(length, MAX_RANGES) {
        Resolution::Ranges(parts) => parts,
        Resolution::Unsatisfiable => {
            let mut head = ResponseHead::new(StatusCode::RANGE_NOT_SATISFIABLE);
            head.headers
                .append(HeaderName::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            let content_range = ContentRange::Unsatisfied { complete: length };
            head.headers
                .append(HeaderName::CONTENT_RANGE, content_range.to_header_value());
            return Response::new(head, Body::empty());
        }
        _ => return Response::new(ok, Body::from(data)),
    };
    let slice = |range: &core::ops::Range<u64>| {
        // Resolved ranges lie within `data`.
        let start = usize::try_from(range.start).unwrap_or(data.len());
        let end = usize::try_from(range.end).unwrap_or(data.len());
        data.get(start..end).unwrap_or_default()
    };
    // A multipart body needs a boundary that no part holds.
    let boundary = match parts.as_slice() {
        [_] => None,
        _ => match boundary_for(parts.iter().map(slice)) {
            Some(boundary) => Some(boundary),
            None => return Response::new(ok, Body::from(data)),
        },
    };
    ok.status = StatusCode::PARTIAL_CONTENT;
    ok.headers.remove(HeaderName::CONTENT_LENGTH);
    let Some(boundary) = boundary else {
        let range = &parts[0];
        if let Some(content_range) = ContentRange::bytes(range.clone(), Some(length)) {
            ok.headers
                .insert(HeaderName::CONTENT_RANGE, content_range.to_header_value());
        }
        let body = slice(range).to_vec();
        return Response::new(ok, Body::from(body));
    };
    let content_type = ok
        .headers
        .remove(HeaderName::CONTENT_TYPE)
        .into_iter()
        .next();
    let mut body = Vec::new();
    for range in &parts {
        write_part_head(&mut body, &boundary, content_type.as_ref(), range, length);
        body.extend_from_slice(slice(range));
    }
    write_end(&mut body, &boundary);
    ok.headers
        .insert(HeaderName::CONTENT_TYPE, boundary.content_type());
    Response::new(ok, Body::from(body))
}

/// A multipart boundary that no part holds: random, so that content
/// cannot be made to hold the boundaries the server will try. A few
/// attempts at most; `None` if each collides.
fn boundary_for<'a>(parts: impl Iterator<Item = &'a [u8]> + Clone) -> Option<Boundary> {
    let random = RandomState::new();
    (0u64..4).find_map(|attempt| {
        let n = random.hash_one(attempt);
        let boundary = Boundary::new(&format!("whitetext-{n:016x}")).ok()?;
        let text = boundary.as_str().as_bytes();
        let collides = parts
            .clone()
            .any(|part| part.windows(text.len()).any(|w| w == text));
        (!collides).then_some(boundary)
    })
}
