//! Message body length (RFC 9112 §6).
//!
//! The rules refuse every message whose length two implementations could
//! determine differently, the cause of request smuggling (RFC 9112 §11.2):
//!
//! - `Transfer-Encoding` together with `Content-Length` is an error, in
//!   requests and in responses (RFC 9112 §6.3 allows treating it as one);
//! - `Transfer-Encoding` in an HTTP/1.0 message is an error (§6.1);
//! - `chunked` may appear once; a request whose last transfer coding is
//!   not `chunked` is an error (§6.3), a response whose last coding is not
//!   `chunked` ends when the connection closes (§6.3), and other codings
//!   before a final `chunked` are [`ErrorKind::UnsupportedTransferCoding`];
//! - `Content-Length` values must be digits and, when repeated, equal
//!   (RFC 9110 §8.6).

use whitetext_core::{
    HeaderMap, HeaderName, Method, RequestHead, ResponseHead, StatusCode, Version,
};

use crate::error::{Error, ErrorKind};
use crate::parse::trim_ows;

/// How a message body is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// The message has no body.
    Empty,
    /// The body has this many bytes (`Content-Length`).
    Length(u64),
    /// The body uses the chunked transfer coding.
    Chunked,
    /// The body ends when the connection closes (responses only). It is
    /// still in the codings that `Transfer-Encoding` names, if any (a
    /// response whose last coding is not `chunked`).
    Close,
}

/// The framing of a received request (RFC 9112 §6.3).
///
/// A `CONNECT` request has no content (RFC 9110 §9.3.6): one with
/// `Transfer-Encoding` or a non-zero `Content-Length` is refused, so that
/// the bytes after its head are never split between a body and a tunnel
/// differently from another implementation (RFC 9931).
pub fn request_framing(head: &RequestHead) -> Result<Framing, Error> {
    let chunked = match codings(&head.headers, head.version)? {
        Codings::None => false,
        Codings::Chunked => true,
        Codings::Unsupported => return Err(ErrorKind::UnsupportedTransferCoding.into()),
        // A request body without a final `chunked` has no length: 400
        // (RFC 9112 §6.3).
        Codings::NotChunked => return Err(ErrorKind::TransferEncoding.into()),
    };
    let length = content_length(&head.headers)?;
    if head.method == Method::CONNECT {
        if chunked {
            return Err(ErrorKind::TransferEncoding.into());
        }
        if length.is_some_and(|n| n > 0) {
            return Err(ErrorKind::ContentLength.into());
        }
    }
    match (chunked, length) {
        (true, Some(_)) => Err(ErrorKind::TransferEncoding.into()),
        (true, None) => Ok(Framing::Chunked),
        (false, Some(0) | None) => Ok(Framing::Empty),
        (false, Some(n)) => Ok(Framing::Length(n)),
    }
}

/// The framing of a received response to a request with `method` (RFC
/// 9112 §6.3).
///
/// Responses to `HEAD`, 1xx, 204 and 304 responses, and 2xx responses to
/// `CONNECT` have no body whatever their fields say; after a 2xx response
/// to `CONNECT` the connection is a tunnel.
pub fn response_framing(method: &Method, head: &ResponseHead) -> Result<Framing, Error> {
    if !response_has_body(method, head.status) {
        return Ok(Framing::Empty);
    }
    let coding = codings(&head.headers, head.version)?;
    let length = content_length(&head.headers)?;
    let chunked = match coding {
        Codings::None => false,
        Codings::Chunked => true,
        Codings::Unsupported => return Err(ErrorKind::UnsupportedTransferCoding.into()),
        // Without a final `chunked` the body ends when the connection
        // closes (RFC 9112 §6.3); with `Content-Length` too it stays an
        // error.
        Codings::NotChunked if length.is_none() => return Ok(Framing::Close),
        Codings::NotChunked => return Err(ErrorKind::TransferEncoding.into()),
    };
    match (chunked, length) {
        (true, Some(_)) => Err(ErrorKind::TransferEncoding.into()),
        (true, None) => Ok(Framing::Chunked),
        (false, Some(0)) => Ok(Framing::Empty),
        (false, Some(n)) => Ok(Framing::Length(n)),
        (false, None) => Ok(Framing::Close),
    }
}

/// Whether a response with `status` to a request with `method` can have a
/// body (RFC 9110 §6.4.1).
pub fn response_has_body(method: &Method, status: StatusCode) -> bool {
    !(*method == Method::HEAD
        || status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || (*method == Method::CONNECT && status.is_success()))
}

/// The transfer codings of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Codings {
    /// No `Transfer-Encoding`.
    None,
    /// `chunked` alone.
    Chunked,
    /// Other codings, then `chunked`.
    Unsupported,
    /// The last coding is not `chunked`.
    NotChunked,
}

/// Whether the fields ask for the chunked coding alone. `Ok(false)` when
/// there is no `Transfer-Encoding`; other codings are errors.
pub(crate) fn transfer_encoding(fields: &HeaderMap, version: Version) -> Result<bool, Error> {
    match codings(fields, version)? {
        Codings::None => Ok(false),
        Codings::Chunked => Ok(true),
        Codings::Unsupported => Err(ErrorKind::UnsupportedTransferCoding.into()),
        Codings::NotChunked => Err(ErrorKind::TransferEncoding.into()),
    }
}

fn codings(fields: &HeaderMap, version: Version) -> Result<Codings, Error> {
    let mut seen = false;
    let mut chunked = false;
    let mut other = false;
    let mut last_chunked = false;
    for value in fields.get_all(HeaderName::TRANSFER_ENCODING) {
        for coding in value.as_bytes().split(|&b| b == b',') {
            seen = true;
            let coding = trim_ows(coding);
            // RFC 9110 §5.6.1 lets a recipient ignore empty list elements,
            // but an implementation that reads only one of several field
            // lines could see no coding at all: refuse them.
            if coding.is_empty() {
                return Err(ErrorKind::TransferEncoding.into());
            }
            last_chunked = coding.eq_ignore_ascii_case(b"chunked");
            if !last_chunked {
                other = true;
            } else if chunked {
                // `chunked` twice (RFC 9112 §6.1).
                return Err(ErrorKind::TransferEncoding.into());
            } else {
                chunked = true;
            }
        }
    }
    if !seen {
        return Ok(Codings::None);
    }
    if version == Version::Http10 {
        return Err(ErrorKind::TransferEncoding.into());
    }
    Ok(match (last_chunked, other) {
        (false, _) => Codings::NotChunked,
        (true, true) => Codings::Unsupported,
        (true, false) => Codings::Chunked,
    })
}

/// The `Content-Length`, if the fields have one.
pub(crate) fn content_length(fields: &HeaderMap) -> Result<Option<u64>, Error> {
    let mut length = None;
    for value in fields.get_all(HeaderName::CONTENT_LENGTH) {
        for element in value.as_bytes().split(|&b| b == b',') {
            let n = parse_length(trim_ows(element)).ok_or(ErrorKind::ContentLength)?;
            if length.is_some_and(|l| l != n) {
                return Err(ErrorKind::ContentLength.into());
            }
            length = Some(n);
        }
    }
    Ok(length)
}

fn parse_length(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    let mut n: u64 = 0;
    for &d in digits {
        if !d.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(u64::from(d - b'0'))?;
    }
    Some(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use whitetext_core::{HeaderValue, PathAndQuery};

    fn request(version: Version, fields: &[(&'static str, &'static str)]) -> RequestHead {
        let mut head = RequestHead::new(Method::POST, PathAndQuery::ROOT);
        head.version = version;
        for &(n, v) in fields {
            head.headers
                .append(HeaderName::from_static(n), HeaderValue::from_static(v));
        }
        head
    }

    fn framing(fields: &[(&'static str, &'static str)]) -> Result<Framing, ErrorKind> {
        request_framing(&request(Version::Http11, fields)).map_err(|e| e.kind())
    }

    #[test]
    fn connect_requests_have_no_content() {
        let connect = |fields: &[(&'static str, &'static str)]| {
            let mut head = request(Version::Http11, fields);
            head.method = Method::CONNECT;
            request_framing(&head).map_err(|e| e.kind())
        };
        assert_eq!(connect(&[]), Ok(Framing::Empty));
        assert_eq!(connect(&[("content-length", "0")]), Ok(Framing::Empty));
        assert_eq!(
            connect(&[("content-length", "5")]),
            Err(ErrorKind::ContentLength)
        );
        assert_eq!(
            connect(&[("transfer-encoding", "chunked")]),
            Err(ErrorKind::TransferEncoding)
        );
    }

    #[test]
    fn request_lengths() {
        assert_eq!(framing(&[]), Ok(Framing::Empty));
        assert_eq!(framing(&[("content-length", "0")]), Ok(Framing::Empty));
        assert_eq!(
            framing(&[("content-length", "12")]),
            Ok(Framing::Length(12))
        );
        assert_eq!(
            framing(&[("content-length", "5, 5"), ("content-length", "5")]),
            Ok(Framing::Length(5))
        );
        for bad in [
            "",
            "-1",
            "+1",
            "1 2",
            "0x10",
            "5, 6",
            "5,",
            "18446744073709551616",
        ] {
            assert_eq!(
                framing(&[("content-length", bad)]),
                Err(ErrorKind::ContentLength),
                "{bad:?}"
            );
        }
        assert_eq!(
            framing(&[("content-length", "18446744073709551615")]),
            Ok(Framing::Length(u64::MAX))
        );
    }

    #[test]
    fn request_transfer_encodings() {
        assert_eq!(
            framing(&[("transfer-encoding", "chunked")]),
            Ok(Framing::Chunked)
        );
        assert_eq!(
            framing(&[("transfer-encoding", " Chunked ")]),
            Ok(Framing::Chunked)
        );
        for bad in [" Chunked ,", ", chunked", "chunked,,"] {
            assert_eq!(
                framing(&[("transfer-encoding", bad)]),
                Err(ErrorKind::TransferEncoding),
                "{bad:?}"
            );
        }
        assert_eq!(
            framing(&[("transfer-encoding", "chunked"), ("transfer-encoding", "")]),
            Err(ErrorKind::TransferEncoding)
        );
        assert_eq!(
            framing(&[("transfer-encoding", "chunked"), ("content-length", "1")]),
            Err(ErrorKind::TransferEncoding)
        );
        assert_eq!(
            framing(&[("transfer-encoding", "chunked, chunked")]),
            Err(ErrorKind::TransferEncoding)
        );
        assert_eq!(
            framing(&[
                ("transfer-encoding", "chunked"),
                ("transfer-encoding", "chunked")
            ]),
            Err(ErrorKind::TransferEncoding)
        );
        assert_eq!(
            framing(&[("transfer-encoding", "")]),
            Err(ErrorKind::TransferEncoding)
        );
        assert_eq!(
            framing(&[("transfer-encoding", "gzip, chunked")]),
            Err(ErrorKind::UnsupportedTransferCoding)
        );
        // A request whose last coding is not `chunked` has no length.
        for bad in ["chunked;x=1", "gzip", "chunked, gzip", "chunked, identity"] {
            assert_eq!(
                framing(&[("transfer-encoding", bad)]),
                Err(ErrorKind::TransferEncoding),
                "{bad:?}"
            );
        }
        assert_eq!(
            framing(&[
                ("transfer-encoding", "chunked"),
                ("transfer-encoding", "identity")
            ]),
            Err(ErrorKind::TransferEncoding)
        );
        let http10 = request(Version::Http10, &[("transfer-encoding", "chunked")]);
        assert_eq!(
            request_framing(&http10).map_err(|e| e.kind()),
            Err(ErrorKind::TransferEncoding)
        );
    }

    #[test]
    fn response_transfer_encodings() {
        let response = |codings: &'static str, length: Option<&'static str>| {
            let mut head = ResponseHead::new(StatusCode::OK);
            head.headers.append(
                HeaderName::TRANSFER_ENCODING,
                HeaderValue::from_static(codings),
            );
            if let Some(length) = length {
                head.headers
                    .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_static(length));
            }
            response_framing(&Method::GET, &head).map_err(|e| e.kind())
        };
        // Without a final `chunked` the connection close ends the body.
        assert_eq!(response("gzip", None), Ok(Framing::Close));
        assert_eq!(response("chunked, gzip", None), Ok(Framing::Close));
        assert_eq!(
            response("gzip", Some("3")),
            Err(ErrorKind::TransferEncoding)
        );
        assert_eq!(
            response("gzip, chunked", None),
            Err(ErrorKind::UnsupportedTransferCoding)
        );
        assert_eq!(response("chunked", None), Ok(Framing::Chunked));
    }

    #[test]
    fn response_lengths() {
        let mut head = ResponseHead::new(StatusCode::OK);
        assert_eq!(response_framing(&Method::GET, &head), Ok(Framing::Close));
        head.headers
            .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_static("3"));
        assert_eq!(
            response_framing(&Method::GET, &head),
            Ok(Framing::Length(3))
        );
        assert_eq!(response_framing(&Method::HEAD, &head), Ok(Framing::Empty));
        assert_eq!(
            response_framing(&Method::CONNECT, &head),
            Ok(Framing::Empty)
        );
        head.headers.append(
            HeaderName::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        assert_eq!(
            response_framing(&Method::GET, &head).map_err(|e| e.kind()),
            Err(ErrorKind::TransferEncoding)
        );
        for status in [
            StatusCode::CONTINUE,
            StatusCode::NO_CONTENT,
            StatusCode::NOT_MODIFIED,
        ] {
            head.status = status;
            assert_eq!(response_framing(&Method::GET, &head), Ok(Framing::Empty));
        }
        head.status = StatusCode::BAD_GATEWAY;
        head.headers.remove("content-length");
        assert_eq!(
            response_framing(&Method::CONNECT, &head),
            Ok(Framing::Chunked)
        );
    }
}
