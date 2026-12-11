//! Answering range requests (RFC 9110 §14).

use hypertxt_core::conditional::{Preconditions, Validators};
use hypertxt_core::range::{
    ByteRanges, ContentRange, Resolution, multipart_content_type, write_end, write_part_head,
};
use hypertxt_core::{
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
/// all of `data`. Every response says `Accept-Ranges: bytes`.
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
    ok.status = StatusCode::PARTIAL_CONTENT;
    ok.headers.remove(HeaderName::CONTENT_LENGTH);
    let slice = |range: &core::ops::Range<u64>| {
        // Resolved ranges lie within `data`.
        let start = usize::try_from(range.start).unwrap_or(data.len());
        let end = usize::try_from(range.end).unwrap_or(data.len());
        data.get(start..end).unwrap_or_default()
    };
    if let [range] = parts.as_slice() {
        let content_range = ContentRange::Bytes {
            range: range.clone(),
            complete: Some(length),
        };
        ok.headers
            .insert(HeaderName::CONTENT_RANGE, content_range.to_header_value());
        let body = slice(range).to_vec();
        return Response::new(ok, Body::from(body));
    }
    let boundary = boundary_for(&data);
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
    if let Ok(value) = multipart_content_type(&boundary) {
        ok.headers.insert(HeaderName::CONTENT_TYPE, value);
    }
    Response::new(ok, Body::from(body))
}

/// A multipart boundary that does not occur in `data`.
fn boundary_for(data: &[u8]) -> String {
    let mut n: u64 = 0x6879_7065_7274_7874;
    loop {
        let boundary = format!("hypertxt-{n:016x}");
        if !data
            .windows(boundary.len())
            .any(|w| w == boundary.as_bytes())
        {
            return boundary;
        }
        n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
    }
}
