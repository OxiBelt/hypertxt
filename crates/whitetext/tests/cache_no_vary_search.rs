//! The client's cache with `No-Vary-Search`
//! (draft-ietf-httpbis-no-vary-search-11).

#![cfg(all(feature = "h1", feature = "no-vary-search"))]
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use whitetext::client::{Client, MemoryCache};
use whitetext::no_vary_search::VariationConfig;
use whitetext::server::Server;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// A server whose `/search` ignores `utm` and the order of parameters, and
/// whose `/plain` sends no `No-Vary-Search`; both answer with the request
/// target and are fresh for a minute.
async fn start(hits: Arc<AtomicUsize>) -> String {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let hits = hits.clone();
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst);
            let target = request.head.path.as_ref().unwrap().as_str().to_owned();
            let mut head = ResponseHead::new(StatusCode::OK);
            head.headers.insert(
                HeaderName::CACHE_CONTROL,
                HeaderValue::from_static("max-age=60"),
            );
            if target.starts_with("/search") {
                let config = VariationConfig::ignoring(["utm"]).ignoring_key_order();
                head.headers.insert(
                    HeaderName::NO_VARY_SEARCH,
                    config.to_header_value().unwrap().unwrap(),
                );
            }
            Response::new(head, Body::from(format!("{n} {target}")))
        }
    }));
    format!("http://{addr}")
}

async fn send(client: &Client, method: Method, uri: &str) -> String {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    let response = client
        .request(Request::new(
            RequestHead::from_uri(method, uri),
            Body::empty(),
        ))
        .await
        .unwrap();
    assert!(response.status().is_success());
    String::from_utf8(response.body.collect().await.unwrap()).unwrap()
}

#[tokio::test]
async fn equivalent_uris_share_a_stored_response() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let client = Client::builder().cache(MemoryCache::new(1 << 20)).build();

    let first = send(&client, Method::GET, &format!("{base}/search?q=a&utm=mail")).await;
    assert_eq!(first, "0 /search?q=a&utm=mail");
    // Another `utm`, another order: the stored response serves it.
    for target in ["/search?utm=ad&q=a", "/search?q=a", "/search?q=a&utm=&&"] {
        let again = send(&client, Method::GET, &format!("{base}{target}")).await;
        assert_eq!(again, first, "{target}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    // A significant parameter differs.
    let other = send(&client, Method::GET, &format!("{base}/search?q=b&utm=mail")).await;
    assert_eq!(other, "1 /search?q=b&utm=mail");
    // Another path never matches.
    send(&client, Method::GET, &format!("{base}/searches?q=a")).await;
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn without_the_field_queries_must_be_identical() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let client = Client::builder().cache(MemoryCache::new(1 << 20)).build();
    send(&client, Method::GET, &format!("{base}/plain?a=1&b=2")).await;
    send(&client, Method::GET, &format!("{base}/plain?a=1&b=2")).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    send(&client, Method::GET, &format!("{base}/plain?b=2&a=1")).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn unsafe_requests_invalidate_equivalent_responses() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let cache = MemoryCache::new(1 << 20);
    let client = Client::builder().cache(cache.clone()).build();
    send(&client, Method::GET, &format!("{base}/search?q=a&utm=1")).await;
    assert_eq!(cache.len(), 1);
    send(&client, Method::POST, &format!("{base}/search?utm=2&q=a")).await;
    assert_eq!(cache.len(), 0);
    let fetched = send(&client, Method::GET, &format!("{base}/search?q=a&utm=1")).await;
    assert_eq!(fetched, "2 /search?q=a&utm=1");
}

#[tokio::test]
async fn a_new_response_replaces_the_equivalent_one() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let cache = MemoryCache::new(1 << 20);
    let client = Client::builder().cache(cache.clone()).build();
    send(&client, Method::GET, &format!("{base}/search?q=a&utm=1")).await;
    // A reload goes to the origin, and its response replaces the stored
    // one that the request would have been served.
    let uri = Uri::from_bytes(format!("{base}/search?utm=2&q=a").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    head.headers.insert(
        HeaderName::CACHE_CONTROL,
        HeaderValue::from_static("no-cache"),
    );
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    response.body.collect().await.unwrap();
    assert_eq!(cache.len(), 1);
    let served = send(&client, Method::GET, &format!("{base}/search?q=a")).await;
    assert_eq!(served, "1 /search?utm=2&q=a");
}

/// A server whose `/narrow` first ignores `utm`, then, in the `304` that
/// revalidates it, varies on it.
async fn start_narrowing(hits: Arc<AtomicUsize>) -> String {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let hits = hits.clone();
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst);
            let revalidation = request.headers().contains(HeaderName::IF_NONE_MATCH);
            let status = if revalidation {
                StatusCode::NOT_MODIFIED
            } else {
                StatusCode::OK
            };
            let mut head = ResponseHead::new(status);
            let (cache_control, no_vary) = if revalidation {
                ("max-age=60", "key-order")
            } else {
                ("max-age=0", "params=(\"utm\")")
            };
            for (name, value) in [
                (HeaderName::CACHE_CONTROL, cache_control),
                (HeaderName::NO_VARY_SEARCH, no_vary),
                (HeaderName::ETAG, "\"v\""),
            ] {
                head.headers.insert(name, HeaderValue::from_static(value));
            }
            let body = if revalidation {
                Body::empty()
            } else {
                Body::from(format!("{n}"))
            };
            Response::new(head, body)
        }
    }));
    format!("http://{addr}")
}

#[tokio::test]
async fn a_304_updates_the_variation_config() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start_narrowing(hits.clone()).await;
    let client = Client::builder().cache(MemoryCache::new(1 << 20)).build();
    assert_eq!(
        send(&client, Method::GET, &format!("{base}/narrow?q=a&utm=1")).await,
        "0"
    );
    // Stale: revalidated with a 304 that now varies on `utm`.
    assert_eq!(
        send(&client, Method::GET, &format!("{base}/narrow?q=a&utm=1")).await,
        "0"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    // Another `utm` is no longer equivalent.
    assert_eq!(
        send(&client, Method::GET, &format!("{base}/narrow?q=a&utm=2")).await,
        "2"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn vary_still_applies_to_equivalent_uris() {
    let hits = Arc::new(AtomicUsize::new(0));
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let counted = hits.clone();
    tokio::spawn(server.serve(move |_request: Request<Body>| {
        let n = counted.fetch_add(1, Ordering::SeqCst);
        async move {
            let mut head = ResponseHead::new(StatusCode::OK);
            for (name, value) in [
                (HeaderName::CACHE_CONTROL, "max-age=60"),
                (HeaderName::NO_VARY_SEARCH, "params=(\"utm\")"),
                (HeaderName::VARY, "Accept-Language"),
            ] {
                head.headers.insert(name, HeaderValue::from_static(value));
            }
            Response::new(head, Body::from(format!("{n}")))
        }
    }));
    let client = Client::builder().cache(MemoryCache::new(1 << 20)).build();
    let get = |language: &'static str, target: &str| {
        let uri = Uri::from_bytes(format!("http://{addr}{target}").as_bytes()).unwrap();
        let mut head = RequestHead::from_uri(Method::GET, uri);
        head.headers.insert(
            HeaderName::ACCEPT_LANGUAGE,
            HeaderValue::from_static(language),
        );
        let request = Request::new(head, Body::empty());
        let client = &client;
        async move {
            let response = client.request(request).await.unwrap();
            String::from_utf8(response.body.collect().await.unwrap()).unwrap()
        }
    };
    assert_eq!(get("en", "/v?q=a&utm=1").await, "0");
    assert_eq!(get("en", "/v?q=a&utm=2").await, "0");
    // An equivalent URI, but another language: Vary still selects.
    assert_eq!(get("ko", "/v?q=a&utm=2").await, "1");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}
