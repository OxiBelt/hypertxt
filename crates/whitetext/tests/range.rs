//! A server answering range requests (RFC 9110 §14) with
//! `respond_with_ranges`, through the client.

#![cfg(all(feature = "h1", feature = "range"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use whitetext::client::Client;
use whitetext::conditional::{Preconditions, Validators};
use whitetext::etag::EntityTag;
use whitetext::range::ContentRange;
use whitetext::server::{Server, respond_with_ranges};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

const DATA: &[u8] = b"0123456789abcdefghij";

/// Serves `DATA` as `text/plain` with entity tag `"v1"`.
async fn start() -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(|request: Request<Body>| async move {
        let etag = EntityTag::strong("v1").unwrap();
        let mut ok = ResponseHead::new(StatusCode::OK);
        ok.headers.append(HeaderName::ETAG, etag.to_header_value());
        ok.headers.append(
            HeaderName::CONTENT_TYPE,
            HeaderValue::from_static("text/plain"),
        );
        let preconditions = Preconditions::from_headers(&request.head.headers);
        let current = Validators::new().etag(&etag);
        respond_with_ranges(&request.head, &preconditions, &current, ok, DATA.to_vec())
    }));
    format!("http://{addr}/")
}

async fn get(
    base: &str,
    method: Method,
    fields: &[(HeaderName, &'static str)],
) -> (Response<Body>, Vec<u8>) {
    let mut head = RequestHead::from_uri(method, Uri::from_bytes(base.as_bytes()).unwrap());
    for (name, value) in fields {
        head.headers
            .append(name.clone(), HeaderValue::from_static(value));
    }
    let mut response = Client::new()
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    let body = std::mem::replace(&mut response.body, Body::empty());
    (response, body.collect().await.unwrap())
}

fn field(response: &Response<Body>, name: HeaderName) -> &[u8] {
    response
        .headers()
        .get(name)
        .map_or(&b""[..], HeaderValue::as_bytes)
}

#[tokio::test]
async fn answers_ranges() {
    let base = start().await;
    let (response, body) = get(&base, Method::GET, &[(HeaderName::RANGE, "bytes=2-4")]).await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(field(&response, HeaderName::CONTENT_RANGE), b"bytes 2-4/20");
    assert_eq!(field(&response, HeaderName::CONTENT_TYPE), b"text/plain");
    assert_eq!(body, b"234");

    let (response, body) = get(&base, Method::GET, &[(HeaderName::RANGE, "bytes=0-1,-2")]).await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    let content_type =
        String::from_utf8(field(&response, HeaderName::CONTENT_TYPE).to_vec()).unwrap();
    let boundary = content_type
        .strip_prefix("multipart/byteranges; boundary=")
        .unwrap();
    let expected = format!(
        "\r\n--{boundary}\r\ncontent-type: text/plain\r\ncontent-range: bytes 0-1/20\r\n\r\n01\
         \r\n--{boundary}\r\ncontent-type: text/plain\r\ncontent-range: bytes 18-19/20\r\n\r\nij\
         \r\n--{boundary}--\r\n"
    );
    assert_eq!(String::from_utf8(body).unwrap(), expected);

    let (response, body) = get(&base, Method::GET, &[(HeaderName::RANGE, "bytes=30-")]).await;
    assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    let content_range = ContentRange::parse(field(&response, HeaderName::CONTENT_RANGE)).unwrap();
    assert_eq!(content_range, ContentRange::Unsatisfied { complete: 20 });
    assert!(body.is_empty());

    // Whole representation: no Range, If-Range mismatch, other unit, HEAD.
    for (method, fields) in [
        (Method::GET, &[][..]),
        (
            Method::GET,
            &[
                (HeaderName::RANGE, "bytes=0-1"),
                (HeaderName::IF_RANGE, "\"v0\""),
            ][..],
        ),
        (Method::GET, &[(HeaderName::RANGE, "items=0-1")][..]),
        (Method::HEAD, &[(HeaderName::RANGE, "bytes=0-1")][..]),
    ] {
        let (response, body) = get(&base, method.clone(), fields).await;
        assert_eq!(response.status(), StatusCode::OK, "{fields:?}");
        assert_eq!(field(&response, HeaderName::ACCEPT_RANGES), b"bytes");
        if method == Method::GET {
            assert_eq!(body, DATA);
        }
    }
    // Overlapping ranges merge into one part.
    let (response, body) = get(&base, Method::GET, &[(HeaderName::RANGE, "bytes=0-3,2-5")]).await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(field(&response, HeaderName::CONTENT_RANGE), b"bytes 0-5/20");
    assert_eq!(body, b"012345");
    let (response, _) = get(
        &base,
        Method::GET,
        &[
            (HeaderName::RANGE, "bytes=0-1"),
            (HeaderName::IF_RANGE, "\"v1\""),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
}
