//! `h1_request_head` and `h1_response_head`: the HTTP/1.1 head parsers of
//! `whitetext-h1`, their writers and the body framing rules.
//!
//! Input: a limits selector byte, then the bytes to parse.
//!
//! A head that parses must parse the same from exactly the bytes it took,
//! whatever follows; written back with the writer (when the writer accepts
//! it), it must parse to the same head. The framing decided from a head
//! must never let `Content-Length` and `Transfer-Encoding` both frame the
//! body (request smuggling, RFC 9112 §6.3).

use whitetext_core::{HeaderMap, HeaderName, HeaderValue, Method, RequestHead, ResponseHead};
use whitetext_h1::framing::{Framing, request_framing, response_framing, response_has_body};
use whitetext_h1::parse::{parse_request, parse_response};
use whitetext_h1::write::{TargetForm, write_request_head, write_response_head};
use whitetext_h1::{Error, Limits};

use crate::h1_limits;

/// The `h1_request_head` fuzz target.
pub fn h1_request_head(data: &[u8]) {
    let Some((&selector, buf)) = data.split_first() else {
        return;
    };
    let limits = h1_limits(selector);
    let Ok(Some((head, len))) = parse_request(buf, &limits) else {
        return;
    };
    assert!(len <= buf.len() && len <= limits.max_head_size);
    let exact = parse_request(&buf[..len], &limits);
    assert_eq!(exact.ok().flatten(), Some((head.clone(), len)));

    check_request_framing(&head);

    // Written back in the form it arrived in: absolute form when the
    // target had a scheme.
    let form = if head.scheme.is_some() {
        TargetForm::Absolute
    } else {
        TargetForm::Origin
    };
    let mut out = Vec::new();
    if write_request_head(&head, form, &mut out).is_err() {
        assert!(out.is_empty(), "a refused head wrote bytes");
        return;
    }
    let (reparsed, reparsed_len) = parse_request(&out, &relaxed(&out, &head.headers))
        .expect("a written request head parses")
        .expect("a written request head is complete");
    assert_eq!(reparsed_len, out.len());
    // The writer adds `Host` from the authority when the fields have none.
    let mut expected = head;
    if !expected.headers.contains(HeaderName::HOST)
        && let Some(authority) = &expected.authority
    {
        let mut headers = HeaderMap::new();
        headers.append(
            HeaderName::HOST,
            HeaderValue::from_bytes(authority.as_str().as_bytes()).unwrap(),
        );
        headers.extend(expected.headers);
        expected.headers = headers;
    }
    assert_eq!(reparsed, expected);
}

/// The `h1_response_head` fuzz target.
pub fn h1_response_head(data: &[u8]) {
    let Some((&selector, buf)) = data.split_first() else {
        return;
    };
    let limits = h1_limits(selector);
    let Ok(Some((head, len))) = parse_response(buf, &limits) else {
        return;
    };
    assert!(len <= buf.len() && len <= limits.max_head_size);
    let exact = parse_response(&buf[..len], &limits);
    assert_eq!(exact.ok().flatten(), Some((head.clone(), len)));

    let method = [Method::GET, Method::HEAD, Method::CONNECT, Method::POST]
        [usize::from(selector) % 4]
        .clone();
    check_response_framing(&method, &head);

    let mut out = Vec::new();
    write_response_head(&head, &mut out).expect("a parsed response head can be written");
    let (reparsed, reparsed_len) = parse_response(&out, &relaxed(&out, &head.headers))
        .expect("a written response head parses")
        .expect("a written response head is complete");
    assert_eq!(reparsed_len, out.len());
    // The reason phrase is not kept, so the head is all there is to compare.
    assert_eq!(reparsed, head);
}

/// Limits that a written head, possibly longer than the one parsed, fits.
fn relaxed(out: &[u8], headers: &HeaderMap) -> Limits {
    let mut limits = Limits::DEFAULT;
    limits.max_head_size = out.len() + 1;
    limits.max_fields = headers.len() + 1;
    limits
}

fn check_request_framing(head: &RequestHead) {
    let framing = request_framing(head);
    check_framing(&head.headers, framing.as_ref());
    assert_ne!(
        framing.ok(),
        Some(Framing::Close),
        "a request body is never delimited by the connection closing"
    );
}

fn check_response_framing(method: &Method, head: &ResponseHead) {
    let framing = response_framing(method, head);
    if !response_has_body(method, head.status) {
        assert_eq!(framing, Ok(Framing::Empty));
        return;
    }
    check_framing(&head.headers, framing.as_ref());
}

/// A message framed by both `Content-Length` and `Transfer-Encoding` is
/// refused, and the framing follows the field that is present.
fn check_framing(headers: &HeaderMap, framing: Result<&Framing, &Error>) {
    let has_length = headers.contains(HeaderName::CONTENT_LENGTH);
    let has_coding = headers.contains(HeaderName::TRANSFER_ENCODING);
    let Ok(framing) = framing else {
        return;
    };
    assert!(!(has_length && has_coding), "ambiguous framing accepted");
    match framing {
        Framing::Chunked => assert!(has_coding),
        Framing::Length(n) => assert!(has_length && *n > 0),
        Framing::Empty => assert!(!has_coding),
        // A response whose last transfer coding is not `chunked`, or one
        // without either field.
        Framing::Close => assert!(!has_length),
    }
}
