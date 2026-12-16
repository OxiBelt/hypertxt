//! The client's cache and immutable responses (RFC 8246) against the
//! high-level server.

#![cfg(all(feature = "h1", feature = "immutable"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use whitetext::cache::CacheOptions;
use whitetext::client::{Client, MemoryCache};
use whitetext::server::Server;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// Counts the requests that reach the server, which answers every path
/// with an immutable response that has an entity tag.
async fn start(hits: Arc<AtomicUsize>) -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let hits = hits.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            let mut response = ResponseHead::new(StatusCode::OK);
            let value = match request.head.path.as_ref().unwrap().path() {
                "/short" => "max-age=1, immutable",
                _ => "max-age=600, immutable",
            };
            response
                .headers
                .append(HeaderName::CACHE_CONTROL, HeaderValue::from_static(value));
            response
                .headers
                .append(HeaderName::ETAG, HeaderValue::from_static("\"v1\""));
            if request.head.headers.contains(HeaderName::IF_NONE_MATCH) {
                response.status = StatusCode::NOT_MODIFIED;
                return Response::new(response, Body::empty());
            }
            Response::new(response, Body::from("app"))
        }
    }));
    format!("http://{addr}")
}

async fn get(client: &Client, uri: &str, cache_control: Option<&'static str>) -> Vec<u8> {
    let mut head = RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap());
    if let Some(value) = cache_control {
        head.headers
            .append(HeaderName::CACHE_CONTROL, HeaderValue::from_static(value));
    }
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.body.collect().await.unwrap()
}

#[tokio::test]
async fn reloads_are_served_from_the_cache() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    // Over `http`, the directive needs the option (RFC 8246 §3).
    let options = CacheOptions::private().immutable_over_http(true);
    let cache = MemoryCache::new(1 << 20).with_options(options);
    let client = Client::builder().cache(cache).build();
    let uri = format!("{base}/app.js");

    assert_eq!(get(&client, &uri, None).await, b"app");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    // Ages are in seconds: let the stored response grow older than the
    // reload's `max-age=0`.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    // A reload is answered by the cache.
    assert_eq!(get(&client, &uri, Some("max-age=0")).await, b"app");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    // A force reload revalidates.
    assert_eq!(get(&client, &uri, Some("no-cache")).await, b"app");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn stale_immutable_responses_are_revalidated() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let options = CacheOptions::private().immutable_over_http(true);
    let cache = MemoryCache::new(1 << 20).with_options(options);
    let client = Client::builder().cache(cache).build();
    let uri = format!("{base}/short");

    get(&client, &uri, None).await;
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    assert_eq!(get(&client, &uri, Some("max-age=0")).await, b"app");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn http_targets_revalidate_without_the_option() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let client = Client::builder().cache(MemoryCache::new(1 << 20)).build();
    let uri = format!("{base}/app.js");

    get(&client, &uri, None).await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(get(&client, &uri, Some("max-age=0")).await, b"app");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    // Without a reload, the fresh response is served as always.
    get(&client, &uri, None).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}
