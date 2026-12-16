//! Live content (RFC 8673) between the high-level client and server.

#![cfg(all(feature = "h1", feature = "live-ranges"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use whitetext::client::Client;
use whitetext::server::{LiveContent, Server};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, ResponseHead, StatusCode, Uri,
};

/// Serves `content` at every path.
async fn start(content: LiveContent) -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let content = content.clone();
        async move {
            let mut ok = ResponseHead::new(StatusCode::OK);
            ok.headers.append(
                HeaderName::CONTENT_TYPE,
                HeaderValue::from_static("text/plain"),
            );
            content.respond(&request.head, ok)
        }
    }));
    format!("http://{addr}/log")
}

async fn send(
    client: &Client,
    method: Method,
    uri: &str,
    range: Option<&'static str>,
) -> (ResponseHead, Vec<u8>) {
    let mut head = RequestHead::from_uri(method, Uri::from_bytes(uri.as_bytes()).unwrap());
    if let Some(range) = range {
        head.headers
            .append(HeaderName::RANGE, HeaderValue::from_static(range));
    }
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    let (head, body) = response.into_parts();
    (head, body.collect().await.unwrap())
}

fn content_range(head: &ResponseHead) -> &str {
    head.headers
        .get(HeaderName::CONTENT_RANGE)
        .unwrap()
        .to_str()
        .unwrap()
}

#[tokio::test]
async fn live_content_is_sent_as_it_is_appended() {
    let content = LiveContent::new(1 << 20);
    content.append(b"0123456789");
    let uri = start(content.clone()).await;
    let client = Client::new();

    // §2.1: what is accessible now, with an unknown length.
    let (head, body) = send(&client, Method::HEAD, &uri, Some("bytes=0-")).await;
    assert_eq!(head.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(content_range(&head), "bytes 0-9/*");
    assert!(body.is_empty());

    // §2.2: from position 5 on, as it is appended.
    let live = client.get_live(&uri, 5).await.unwrap();
    assert!(live.live);
    assert_eq!(
        live.content_range.unwrap().to_string(),
        "bytes 5-9007199254740991/*"
    );
    let mut body = live.response.body;
    assert_eq!(body.data().await.unwrap().unwrap(), b"56789");
    content.append(b"abc");
    assert_eq!(body.data().await.unwrap().unwrap(), b"abc");
    tokio::time::sleep(Duration::from_millis(20)).await;
    content.append(b"de");
    content.finish();
    assert_eq!(body.collect().await.unwrap(), b"de");

    // Finished content has a length.
    let (head, body) = send(&client, Method::GET, &uri, Some("bytes=10-")).await;
    assert_eq!(content_range(&head), "bytes 10-14/15");
    assert_eq!(body, b"abcde");
    let live = client.get_live(&uri, 3).await.unwrap();
    assert!(!live.live);
    assert_eq!(live.response.body.collect().await.unwrap(), b"3456789abcde");
}

#[tokio::test]
async fn shift_buffers_drop_their_start() {
    let content = LiveContent::new(8);
    content.append(b"0123456789abcdefghij");
    assert_eq!(content.held(), 12..20);
    let uri = start(content.clone()).await;
    let client = Client::new();

    // §3.2: a request from 0 starts at what is held.
    let (head, body) = send(&client, Method::GET, &uri, Some("bytes=0-")).await;
    assert_eq!(content_range(&head), "bytes 12-19/*");
    assert_eq!(body, b"cdefghij");
    let live = client.get_live(&uri, 0).await.unwrap();
    assert!(live.live);
    assert_eq!(
        live.content_range.unwrap().to_string(),
        "bytes 12-9007199254740991/*"
    );
    content.finish();
    assert_eq!(live.response.body.collect().await.unwrap(), b"cdefghij");

    // Without `Range`, a `200` that may not be stored.
    let (head, body) = send(&client, Method::GET, &uri, None).await;
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(body, b"cdefghij");
    assert_eq!(
        head.headers
            .get(HeaderName::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );
    // Dropped positions only: `416`, without a length to tell.
    let (head, _) = send(&client, Method::GET, &uri, Some("bytes=0-3")).await;
    assert_eq!(head.status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert!(!head.headers.contains(HeaderName::CONTENT_RANGE));
}

#[tokio::test]
async fn a_server_without_live_content_answers_with_what_it_has() {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(|request: Request<Body>| async move {
        let ok = ResponseHead::new(StatusCode::OK);
        // A finished representation, served by the plain range responder.
        whitetext::server::respond_with_ranges(
            &request.head,
            &whitetext::conditional::Preconditions::from_headers(&request.head.headers),
            &whitetext::conditional::Validators::default(),
            ok,
            b"0123456789".to_vec(),
        )
    }));
    let live = Client::new()
        .get_live(&format!("http://{addr}/"), 4)
        .await
        .unwrap();
    assert!(!live.live);
    assert_eq!(live.content_range.unwrap().to_string(), "bytes 4-9/10");
    assert_eq!(live.response.body.collect().await.unwrap(), b"456789");
}

#[tokio::test]
async fn dropped_content_ends_live_responses_incomplete() {
    let content = LiveContent::new(1 << 20);
    content.append(b"0123456789");
    let mut request = RequestHead::from_uri(
        Method::GET,
        Uri::from_bytes(b"http://example.com/log").unwrap(),
    );
    request.headers.append(
        HeaderName::RANGE,
        HeaderValue::from_static("bytes=0-9007199254740991"),
    );
    let response = content.respond(&request, ResponseHead::new(StatusCode::OK));
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    drop(content);
    let collected = tokio::time::timeout(Duration::from_secs(5), response.body.collect())
        .await
        .expect("the body must end once the content is dropped");
    assert!(collected.is_err());
}
