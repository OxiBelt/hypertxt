//! The client's cache and stale content (RFC 5861) against the high-level
//! server.

#![cfg(all(feature = "h1", feature = "stale-content"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use whitetext::client::{Client, MemoryCache};
use whitetext::server::Server;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// Counts the requests that reach the server. `/swr` changes from `v1` to
/// `v2` on the second request; `/same` stays `v1` and answers `304` to
/// revalidations; `/error` fails after the first request.
async fn start(hits: Arc<AtomicUsize>) -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let hits = hits.clone();
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst);
            let head = request.head;
            let mut response = ResponseHead::new(StatusCode::OK);
            let mut set = |name: HeaderName, value: &'static str| {
                response
                    .headers
                    .append(name, HeaderValue::from_static(value));
            };
            let body = match head.path.as_ref().unwrap().path() {
                "/swr" => {
                    set(
                        HeaderName::CACHE_CONTROL,
                        "max-age=1, stale-while-revalidate=60",
                    );
                    if n == 0 { "v1" } else { "v2" }
                }
                "/same" => {
                    set(
                        HeaderName::CACHE_CONTROL,
                        "max-age=1, stale-while-revalidate=60",
                    );
                    set(HeaderName::ETAG, "\"v1\"");
                    if head.headers.contains(HeaderName::IF_NONE_MATCH) {
                        response.status = StatusCode::NOT_MODIFIED;
                        return Response::new(response, Body::empty());
                    }
                    "v1"
                }
                "/gone" if n == 0 => {
                    set(
                        HeaderName::CACHE_CONTROL,
                        "max-age=1, stale-while-revalidate=60",
                    );
                    "v1"
                }
                "/gone" => {
                    set(HeaderName::CACHE_CONTROL, "no-store");
                    "v2"
                }
                "/error" if n == 0 => {
                    set(HeaderName::CACHE_CONTROL, "max-age=1, stale-if-error=2");
                    "v1"
                }
                _ => {
                    response.status = StatusCode::SERVICE_UNAVAILABLE;
                    "down"
                }
            };
            Response::new(response, Body::from(body))
        }
    }));
    format!("http://{addr}")
}

async fn send(client: &Client, method: Method, uri: &str) -> (StatusCode, Vec<u8>) {
    let head = RequestHead::from_uri(method, Uri::from_bytes(uri.as_bytes()).unwrap());
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    let status = response.status();
    (status, response.body.collect().await.unwrap())
}

async fn get(client: &Client, uri: &str) -> (StatusCode, Vec<u8>) {
    send(client, Method::GET, uri).await
}

/// Waits until `hits` reaches `n`, for at most two seconds.
async fn until_hits(hits: &AtomicUsize, n: usize) {
    for _ in 0..200 {
        if hits.load(Ordering::SeqCst) >= n {
            // Let the background task store what it read.
            tokio::time::sleep(Duration::from_millis(50)).await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "the server got {} requests, not {n}",
        hits.load(Ordering::SeqCst)
    );
}

fn client() -> Client {
    Client::builder().cache(MemoryCache::new(1 << 20)).build()
}

#[tokio::test]
async fn stale_responses_are_served_while_they_are_revalidated() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let client = client();
    let uri = format!("{base}/swr");

    assert_eq!(get(&client, &uri).await.1, b"v1");
    tokio::time::sleep(Duration::from_millis(2100)).await;
    // Stale within the window: served at once, revalidated behind.
    assert_eq!(get(&client, &uri).await.1, b"v1");
    until_hits(&hits, 2).await;
    // The new response replaced the stored one and is fresh.
    assert_eq!(get(&client, &uri).await.1, b"v2");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_304_in_the_background_refreshes_the_stored_response() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let client = client();
    let uri = format!("{base}/same");

    get(&client, &uri).await;
    tokio::time::sleep(Duration::from_millis(2100)).await;
    // A HEAD served from the stored GET revalidates the GET.
    let (status, body) = send(&client, Method::HEAD, &uri).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());
    until_hits(&hits, 2).await;
    assert_eq!(get(&client, &uri).await.1, b"v1");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn stale_if_error_bounds_stale_answers_to_errors() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let client = client();
    let uri = format!("{base}/error");

    assert_eq!(get(&client, &uri).await, (StatusCode::OK, b"v1".to_vec()));
    tokio::time::sleep(Duration::from_millis(2100)).await;
    // Stale by at most 2 seconds: the stored response hides the 503.
    assert_eq!(get(&client, &uri).await, (StatusCode::OK, b"v1".to_vec()));
    tokio::time::sleep(Duration::from_millis(3100)).await;
    // Beyond `stale-if-error`, the error goes through.
    let (status, _) = get(&client, &uri).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_replacement_that_may_not_be_stored_removes_the_stale_response() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let client = Client::builder().cache(MemoryCache::new(1 << 20)).build();
    let uri = format!("{base}/gone");
    assert_eq!(send(&client, Method::GET, &uri).await.1, b"v1");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    // Served stale; the background revalidation gets `no-store`.
    assert_eq!(send(&client, Method::GET, &uri).await.1, b"v1");
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    // The stale response is gone, and so is every later one.
    assert_eq!(send(&client, Method::GET, &uri).await.1, b"v2");
    assert_eq!(send(&client, Method::GET, &uri).await.1, b"v2");
    assert_eq!(hits.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn requests_with_credentials_revalidate_in_the_foreground() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let client = Client::builder().cache(MemoryCache::new(1 << 20)).build();
    let uri = format!("{base}/swr");
    let get = || {
        let mut head = RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap());
        head.headers.append(
            HeaderName::AUTHORIZATION,
            HeaderValue::from_static("Bearer e2e"),
        );
        Request::new(head, Body::empty())
    };
    let first = client.request(get()).await.unwrap();
    assert_eq!(first.body.collect().await.unwrap(), b"v1");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    // Not served stale: the caller waits for the new response.
    let second = client.request(get()).await.unwrap();
    assert_eq!(second.body.collect().await.unwrap(), b"v2");
}
