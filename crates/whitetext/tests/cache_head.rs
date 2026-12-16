//! The client's cache freshening stored responses with `HEAD` (RFC 9111
//! §4.3.5) against the high-level server.

#![cfg(all(feature = "h1", feature = "cache"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use whitetext::client::{Client, MemoryCache};
use whitetext::server::Server;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

#[derive(Default)]
struct Origin {
    content: &'static str,
    /// The methods of the requests that reached the server.
    seen: Vec<Method>,
}

/// Serves `content` without validators: `GET` responses are fresh for a
/// second, `HEAD` responses for a minute.
async fn start(origin: Arc<Mutex<Origin>>) -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let origin = origin.clone();
        async move {
            let mut origin = origin.lock().unwrap();
            origin.seen.push(request.head.method.clone());
            let head_only = request.head.method == Method::HEAD;
            let mut response = ResponseHead::new(StatusCode::OK);
            let control = if head_only { "max-age=60" } else { "max-age=1" };
            response
                .headers
                .append(HeaderName::CACHE_CONTROL, HeaderValue::from_static(control));
            let length = origin.content.len().to_string();
            response.headers.append(
                HeaderName::CONTENT_LENGTH,
                HeaderValue::from_bytes(length.as_bytes()).unwrap(),
            );
            let body = if head_only {
                Body::empty()
            } else {
                Body::from(origin.content)
            };
            Response::new(response, body)
        }
    }));
    format!("http://{addr}/a")
}

async fn send(client: &Client, method: Method, uri: &str) -> Vec<u8> {
    let head = RequestHead::from_uri(method, Uri::from_bytes(uri.as_bytes()).unwrap());
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.body.collect().await.unwrap()
}

fn seen(origin: &Mutex<Origin>) -> Vec<Method> {
    origin.lock().unwrap().seen.clone()
}

#[tokio::test]
async fn matching_head_freshens_the_stored_get() {
    let origin = Arc::new(Mutex::new(Origin {
        content: "hello",
        ..Origin::default()
    }));
    let uri = start(origin.clone()).await;
    let client = Client::builder().cache(MemoryCache::new(1 << 20)).build();

    assert_eq!(send(&client, Method::GET, &uri).await, b"hello");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    // Stale, without validators: the HEAD goes to the server, and its
    // 200 of the same length makes the stored GET fresh for a minute.
    assert!(send(&client, Method::HEAD, &uri).await.is_empty());
    assert_eq!(send(&client, Method::GET, &uri).await, b"hello");
    assert_eq!(seen(&origin), [Method::GET, Method::HEAD]);
}

#[tokio::test]
async fn different_head_drops_the_stored_get() {
    let origin = Arc::new(Mutex::new(Origin {
        content: "hello",
        ..Origin::default()
    }));
    let uri = start(origin.clone()).await;
    let client = Client::builder().cache(MemoryCache::new(1 << 20)).build();

    assert_eq!(send(&client, Method::GET, &uri).await, b"hello");
    origin.lock().unwrap().content = "hello, world";
    tokio::time::sleep(Duration::from_millis(1100)).await;
    // Another length: the stored GET response is stale and goes.
    assert!(send(&client, Method::HEAD, &uri).await.is_empty());
    assert_eq!(send(&client, Method::GET, &uri).await, b"hello, world");
    assert_eq!(seen(&origin), [Method::GET, Method::HEAD, Method::GET]);
}
