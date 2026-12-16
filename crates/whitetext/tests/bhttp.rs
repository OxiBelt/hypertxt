//! Binary HTTP messages (RFC 9292) sent and answered through the
//! high-level client and server, over HTTP/1.1 and `h2c`.

#![cfg(all(feature = "h1", feature = "bhttp"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;

use whitetext::bhttp::{self, BinaryMessage, BinaryRequest, BinaryResponse, Framing};
use whitetext::client::Client;
use whitetext::server::{Informational, Server};
use whitetext::{
    Body, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, PathAndQuery, Request,
    RequestHead, ResponseHead, Scheme, StatusCode,
};

fn field(name: &str, value: &'static str) -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_bytes(name.as_bytes()).unwrap(),
        HeaderValue::from_static(value),
    )
}

/// A server that answers with a binary response turned into a response:
/// a 103, then 200 with the request it got, in binary form, as content
/// and a trailer field.
async fn start() -> SocketAddr {
    let listener = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(listener.serve(|request: Request<Body>| async move {
        let informational = Informational::for_request(&request);
        let method = request.head.method.clone();
        let mut echoed = Vec::new();
        bhttp::read_request(request, 1 << 16)
            .await
            .unwrap()
            .encode(Framing::IndeterminateLength, &mut echoed)
            .unwrap();
        let mut hints = ResponseHead::new(StatusCode::EARLY_HINTS);
        let (name, value) = field("link", "</style.css>; rel=preload");
        hints.headers.append(name, value);
        let mut stored = BinaryResponse::new(ResponseHead::new(StatusCode::OK));
        stored.informational.push(hints);
        stored.head.headers.append(
            HeaderName::CONTENT_TYPE,
            HeaderValue::from_static(bhttp::MEDIA_TYPE),
        );
        let (name, value) = field("connection", "x-hop");
        stored.head.headers.append(name, value);
        let (name, value) = field("x-hop", "1");
        stored.head.headers.append(name, value);
        stored.content = echoed;
        let (name, value) = field("x-checksum", "ok");
        stored.trailers.append(name, value);
        let (interim, response) = bhttp::into_response(stored, &method).unwrap();
        if let Some(informational) = informational {
            for head in interim {
                informational.send(head).await.unwrap();
            }
        }
        response
    }));
    addr
}

/// A decoded binary POST for `addr`, whose authority is only in `Host`.
fn request(addr: SocketAddr) -> BinaryRequest {
    let mut head = RequestHead::new(Method::POST, PathAndQuery::from_bytes(b"/submit").unwrap());
    head.scheme = Some(Scheme::HTTP);
    head.headers.append(
        HeaderName::HOST,
        HeaderValue::from_bytes(addr.to_string().as_bytes()).unwrap(),
    );
    let (name, value) = field("content-length", "5");
    head.headers.append(name, value);
    let mut request = BinaryRequest::new(head);
    request.content = b"hello".to_vec();
    // Through the encoding, as a gateway receives it.
    let mut bytes = Vec::new();
    request.encode(Framing::KnownLength, &mut bytes).unwrap();
    let BinaryMessage::Request(request) = bhttp::decode(&bytes).unwrap() else {
        panic!("not a request");
    };
    request
}

async fn exchange(client: Client) {
    let addr = start().await;
    let response = client.send_binary(request(addr), 1 << 16).await.unwrap();
    assert_eq!(response.head.status, StatusCode::OK);
    let statuses: Vec<u16> = response
        .informational
        .iter()
        .map(|head| head.status.as_u16())
        .collect();
    assert_eq!(statuses, [103]);
    assert!(!response.head.headers.contains("x-hop"));
    assert_eq!(
        response
            .trailers
            .get("x-checksum")
            .map(HeaderValue::as_bytes),
        Some(&b"ok"[..])
    );
    // The server saw the request with its content.
    let BinaryMessage::Request(seen) = bhttp::decode(&response.content).unwrap() else {
        panic!("not a request");
    };
    assert_eq!(seen.head.method, Method::POST);
    assert_eq!(seen.content, b"hello");
    // The whole response encodes and decodes again.
    let mut bytes = Vec::new();
    response.encode(Framing::KnownLength, &mut bytes).unwrap();
    let BinaryMessage::Response(again) = bhttp::decode(&bytes).unwrap() else {
        panic!("not a response");
    };
    assert_eq!(again.informational.len(), 1);
    assert_eq!(again.content, response.content);
}

#[tokio::test]
async fn http1_exchange() {
    exchange(Client::new()).await;
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn h2c_exchange() {
    exchange(Client::builder().http2_prior_knowledge(true).build()).await;
}

#[tokio::test]
async fn content_over_the_limit_fails() {
    let addr = start().await;
    let error = Client::new()
        .send_binary(request(addr), 8)
        .await
        .unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::BodyTooLarge), "{error:?}");
}

#[tokio::test]
async fn invalid_requests_are_not_sent() {
    let mut request = request("127.0.0.1:9".parse().unwrap());
    request.content.push(b'!');
    let error = Client::new()
        .send_binary(request, 1 << 16)
        .await
        .unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::BinaryMessage(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn conversions_keep_trailers() {
    let mut binary = BinaryResponse::new(ResponseHead::new(StatusCode::OK));
    binary.content = b"data".to_vec();
    let (name, value) = field("x-checksum", "1");
    binary.trailers.append(name, value);
    let (interim, response) = bhttp::into_response(binary.clone(), &Method::GET).unwrap();
    assert!(interim.is_empty());
    let read = bhttp::read_response(response, 1 << 16).await.unwrap();
    assert_eq!(read, binary);

    let mut head = RequestHead::new(Method::GET, PathAndQuery::ROOT);
    head.scheme = Some(Scheme::HTTP);
    let request = Request::new(head, Body::empty());
    let read = bhttp::read_request(request, 0).await.unwrap();
    assert!(read.content.is_empty());
    assert_eq!(read.trailers, HeaderMap::new());

    // A response to HEAD keeps its Content-Length without content.
    let mut head_response = BinaryResponse::new(ResponseHead::new(StatusCode::OK));
    let (name, value) = field("content-length", "12");
    head_response.head.headers.append(name, value);
    let (_, response) = bhttp::into_response(head_response.clone(), &Method::HEAD).unwrap();
    assert_eq!(
        response
            .headers()
            .get("content-length")
            .map(HeaderValue::as_bytes),
        Some(&b"12"[..])
    );
    assert!(bhttp::into_response(head_response, &Method::GET).is_err());
}
