//! The client's cache (RFC 9111) against the high-level server.

#![cfg(all(feature = "h1", feature = "cache"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use whitetext::cache::CacheOptions;
use whitetext::client::{Client, MemoryCache};
use whitetext::server::Server;
use whitetext::{
    Body, Frame, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// Counts the requests that reach the server and answers by path.
async fn start(hits: Arc<AtomicUsize>) -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let hits = hits.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            let head = request.head;
            let path = head.path.as_ref().unwrap().path().to_owned();
            let mut response = ResponseHead::new(StatusCode::OK);
            let mut set = |name: HeaderName, value: &'static str| {
                response
                    .headers
                    .append(name, HeaderValue::from_static(value));
            };
            let body = match path.as_str() {
                "/fresh" => {
                    set(HeaderName::CACHE_CONTROL, "max-age=60");
                    "fresh".to_owned()
                }
                "/etag" => {
                    set(HeaderName::CACHE_CONTROL, "max-age=0");
                    set(HeaderName::ETAG, "\"v1\"");
                    if head.headers.get(HeaderName::IF_NONE_MATCH)
                        == Some(&HeaderValue::from_static("\"v1\""))
                    {
                        response.status = StatusCode::NOT_MODIFIED;
                        return Response::new(response, Body::empty());
                    }
                    "tagged".to_owned()
                }
                "/no-store" => {
                    set(HeaderName::CACHE_CONTROL, "no-store, max-age=60");
                    "secret".to_owned()
                }
                "/vary" => {
                    set(HeaderName::CACHE_CONTROL, "max-age=60");
                    set(HeaderName::VARY, "Accept-Language");
                    let language = head
                        .headers
                        .get(HeaderName::ACCEPT_LANGUAGE)
                        .map_or("none", |v| v.to_str().unwrap());
                    format!("lang {language}")
                }
                "/large" => {
                    set(HeaderName::CACHE_CONTROL, "max-age=60");
                    "x".repeat(10_000)
                }
                "/error" => {
                    response.status = StatusCode::SERVICE_UNAVAILABLE;
                    "down".to_owned()
                }
                _ => {
                    response.status = StatusCode::NOT_FOUND;
                    String::new()
                }
            };
            Response::new(response, Body::from(body))
        }
    }));
    format!("http://{addr}")
}

fn head(method: Method, uri: &str, fields: &[(HeaderName, &'static str)]) -> RequestHead {
    let mut head = RequestHead::from_uri(method, Uri::from_bytes(uri.as_bytes()).unwrap());
    for (name, value) in fields {
        head.headers
            .append(name.clone(), HeaderValue::from_static(value));
    }
    head
}

async fn send(client: &Client, head: RequestHead) -> (Response<Body>, Vec<u8>) {
    let mut response = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    let body = std::mem::take(&mut response.body).collect().await.unwrap();
    (response, body)
}

async fn get(client: &Client, uri: &str) -> (Response<Body>, Vec<u8>) {
    send(client, head(Method::GET, uri, &[])).await
}

fn setup(cache: MemoryCache) -> Client {
    Client::builder().cache(cache).build()
}

#[tokio::test]
async fn serves_fresh_responses() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let cache = MemoryCache::new(1 << 20);
    let client = setup(cache.clone());
    let uri = format!("{base}/fresh");

    let (response, body) = get(&client, &uri).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body, b"fresh");
    assert_eq!(cache.len(), 1);
    let (response, body) = get(&client, &uri).await;
    assert_eq!(body, b"fresh");
    assert!(response.headers().contains(HeaderName::AGE));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // HEAD from the stored GET, and no-cache going to the origin.
    let (response, body) = send(&client, head(Method::HEAD, &uri, &[])).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(body.is_empty());
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    send(
        &client,
        head(
            Method::GET,
            &uri,
            &[(HeaderName::CACHE_CONTROL, "no-cache")],
        ),
    )
    .await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // A POST to the URI invalidates it.
    send(&client, head(Method::POST, &uri, &[])).await;
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    assert!(cache.is_empty());
    get(&client, &uri).await;
    assert_eq!(hits.load(Ordering::SeqCst), 4);

    // Own preconditions bypass the cache.
    send(
        &client,
        head(Method::GET, &uri, &[(HeaderName::RANGE, "bytes=0-1")]),
    )
    .await;
    assert_eq!(hits.load(Ordering::SeqCst), 5);
}

#[tokio::test]
async fn revalidates_stale_responses() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let cache = MemoryCache::new(1 << 20);
    let client = setup(cache.clone());
    let uri = format!("{base}/etag");
    let (_, body) = get(&client, &uri).await;
    assert_eq!(body, b"tagged");
    // The server answers `304`; the client returns the stored body.
    let (response, body) = get(&client, &uri).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body, b"tagged");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(cache.len(), 1);
}

#[tokio::test]
async fn honours_storage_limits() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let cache = MemoryCache::new(1 << 20).max_body(1_000);
    let client = setup(cache.clone());
    for path in ["/no-store", "/large", "/error", "/missing"] {
        get(&client, &format!("{base}{path}")).await;
    }
    // Only the 404 is heuristically cacheable and small.
    assert_eq!(cache.len(), 1);

    // only-if-cached without a stored response.
    let (response, _) = send(
        &client,
        head(
            Method::GET,
            &format!("{base}/fresh"),
            &[(HeaderName::CACHE_CONTROL, "only-if-cached")],
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    // Also when the request would bypass the cache.
    let before = hits.load(Ordering::SeqCst);
    let (response, _) = send(
        &client,
        head(
            Method::GET,
            &format!("{base}/fresh"),
            &[
                (HeaderName::CACHE_CONTROL, "only-if-cached"),
                (HeaderName::RANGE, "bytes=0-1"),
            ],
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(hits.load(Ordering::SeqCst), before);

    // A full cache drops the least recently used response.
    let small = MemoryCache::new(300);
    let client = setup(small.clone());
    get(&client, &format!("{base}/fresh")).await;
    get(&client, &format!("{base}/missing")).await;
    assert_eq!(small.len(), 1);
}

#[tokio::test]
async fn keeps_variants_apart() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let cache = MemoryCache::new(1 << 20);
    let client = setup(cache.clone());
    let uri = format!("{base}/vary");
    let ko = || head(Method::GET, &uri, &[(HeaderName::ACCEPT_LANGUAGE, "ko")]);
    let en = || head(Method::GET, &uri, &[(HeaderName::ACCEPT_LANGUAGE, "en")]);
    assert_eq!(send(&client, ko()).await.1, b"lang ko");
    assert_eq!(send(&client, en()).await.1, b"lang en");
    assert_eq!(send(&client, ko()).await.1, b"lang ko");
    assert_eq!(send(&client, en()).await.1, b"lang en");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(cache.len(), 2);
}

#[tokio::test]
async fn caches_only_get_at_the_target_sent() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let options = CacheOptions::private().method(Method::POST);
    let cache = MemoryCache::new(1 << 20).with_options(options);
    let client = setup(cache.clone());
    let uri = format!("{base}/fresh");

    // POST is not answered from the cache, and invalidates the URI.
    get(&client, &uri).await;
    send(&client, head(Method::POST, &uri, &[])).await;
    send(&client, head(Method::POST, &uri, &[])).await;
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    assert!(cache.is_empty());

    // A target that normalizes to another is neither stored nor served
    // for that other target.
    get(&client, &format!("{base}/x/%2e%2e/fresh")).await;
    assert!(cache.is_empty());
    get(&client, &uri).await;
    assert_eq!(hits.load(Ordering::SeqCst), 5);
}

#[tokio::test]
async fn releases_the_connection_when_the_body_is_dropped() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0; 4096];
        let _ = socket.read(&mut buf).await.unwrap();
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\n\
                  Content-Length: 100\r\n\r\n0123456789",
            )
            .await
            .unwrap();
        // The server stalls; the client must close once its caller
        // drops the body.
        loop {
            match socket.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    });
    let cache = MemoryCache::new(1 << 20);
    let client = setup(cache.clone());
    let mut response = client.get(&format!("http://{addr}/")).await.unwrap();
    let frame = response.body.frame().await.unwrap().unwrap();
    assert!(matches!(frame, Frame::Data(_)));
    drop(response);
    tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .expect("the connection stays open")
        .unwrap();
    assert!(cache.is_empty());
}

#[tokio::test]
async fn transfer_coded_bodies_are_not_stored() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // A body in a coding the client does not decode, read until the
    // close: stored without `Transfer-Encoding`, it would be replayed as
    // if it were not coded.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\n\
                      Transfer-Encoding: gzip\r\n\r\nCODED",
                )
                .await
                .unwrap();
            let _ = socket.shutdown().await;
        }
    });
    let cache = MemoryCache::new(1 << 20);
    let client = setup(cache.clone());
    let uri = format!("http://{addr}/");
    for _ in 0..2 {
        let (response, body) = get(&client, &uri).await;
        assert_eq!(body, b"CODED");
        assert!(response.headers().contains(HeaderName::TRANSFER_ENCODING));
    }
    assert!(cache.is_empty());
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}
