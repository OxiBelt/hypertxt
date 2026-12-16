//! The client's cache for QUERY (RFC 10008 §2.7) against the high-level
//! server.

#![cfg(all(feature = "h1", feature = "cache"))]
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

/// Counts the requests that reach the server, and answers every request
/// with a fresh response that echoes its method, `Content-Type` and
/// content, or just `ok` for the query string `short`. For the query
/// string `etag`, the response must be revalidated (`no-cache`, `ETag`),
/// and the server answers `304` only to a revalidation that carries the
/// content `abc`.
async fn start(hits: Arc<AtomicUsize>) -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let hits = hits.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            let (head, body) = request.into_parts();
            let content = body.collect().await.unwrap();
            let content_type = head
                .headers
                .get(HeaderName::CONTENT_TYPE)
                .map_or("-", |value| value.to_str().unwrap());
            let mut response = ResponseHead::new(StatusCode::OK);
            response.headers.append(
                HeaderName::CACHE_CONTROL,
                HeaderValue::from_static("max-age=60"),
            );
            match head.path.as_ref().and_then(|path| path.query()) {
                Some("short") => return Response::new(response, Body::from("ok")),
                Some("etag") => {
                    response.headers.insert(
                        HeaderName::CACHE_CONTROL,
                        HeaderValue::from_static("no-cache"),
                    );
                    response
                        .headers
                        .insert(HeaderName::ETAG, HeaderValue::from_static("\"v1\""));
                    if head.headers.contains(&HeaderName::IF_NONE_MATCH) {
                        response.status = if content == b"abc" {
                            StatusCode::NOT_MODIFIED
                        } else {
                            StatusCode::BAD_REQUEST
                        };
                        return Response::new(response, Body::empty());
                    }
                    return Response::new(response, Body::from("tagged"));
                }
                _ => {}
            }
            let echo = format!(
                "{} {content_type} {}",
                head.method,
                String::from_utf8_lossy(&content)
            );
            Response::new(response, Body::from(echo))
        }
    }));
    format!("http://{addr}/search")
}

fn head(method: Method, uri: &str, content_type: Option<&'static str>) -> RequestHead {
    let mut head = RequestHead::from_uri(method, Uri::from_bytes(uri.as_bytes()).unwrap());
    if let Some(value) = content_type {
        head.headers
            .append(HeaderName::CONTENT_TYPE, HeaderValue::from_static(value));
    }
    head
}

async fn send(client: &Client, head: RequestHead, body: Body) -> String {
    let mut response = client.request(Request::new(head, body)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = std::mem::take(&mut response.body).collect().await.unwrap();
    String::from_utf8(body).unwrap()
}

async fn query(client: &Client, uri: &str, content_type: &'static str, content: &str) -> String {
    let head = head(Method::QUERY, uri, Some(content_type));
    send(client, head, Body::from(content.to_owned())).await
}

/// A QUERY with `fields` besides `Content-Type: text/plain`.
async fn query_with(
    client: &Client,
    uri: &str,
    fields: &[(HeaderName, &'static str)],
    content: &str,
) -> String {
    let mut head = head(Method::QUERY, uri, Some("text/plain"));
    for (name, value) in fields {
        head.headers
            .append(name.clone(), HeaderValue::from_static(value));
    }
    send(client, head, Body::from(content.to_owned())).await
}

fn query_cache() -> MemoryCache {
    MemoryCache::new(1 << 20).with_options(CacheOptions::private().method(Method::QUERY))
}

#[tokio::test]
async fn query_is_cached_only_when_the_options_allow_it() {
    let hits = Arc::new(AtomicUsize::new(0));
    let uri = start(hits.clone()).await;
    let cache = MemoryCache::new(1 << 20);
    let client = Client::builder().cache(cache.clone()).build();
    query(&client, &uri, "text/plain", "a").await;
    query(&client, &uri, "text/plain", "a").await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(cache.is_empty());
}

#[tokio::test]
async fn query_responses_are_keyed_on_content_and_its_fields() {
    let hits = Arc::new(AtomicUsize::new(0));
    let uri = start(hits.clone()).await;
    let cache = query_cache();
    let client = Client::builder().cache(cache.clone()).build();

    assert_eq!(
        query(&client, &uri, "text/plain", "a").await,
        "QUERY text/plain a"
    );
    assert_eq!(
        query(&client, &uri, "text/plain", "a").await,
        "QUERY text/plain a"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Other content, or the same content of another type, is another key.
    assert_eq!(
        query(&client, &uri, "text/plain", "b").await,
        "QUERY text/plain b"
    );
    assert_eq!(
        query(&client, &uri, "text/csv", "a").await,
        "QUERY text/csv a"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    assert_eq!(cache.len(), 3);
    // Content is compared exactly: leading whitespace makes another key.
    assert_eq!(
        query(&client, &uri, "text/plain", " a").await,
        "QUERY text/plain  a"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 4);

    // A GET of the same target is not answered with a QUERY response.
    let body = send(&client, head(Method::GET, &uri, None), Body::empty()).await;
    assert_eq!(body, "GET - ");
    assert_eq!(hits.load(Ordering::SeqCst), 5);

    // An unsafe method invalidates the target, whatever the content.
    send(&client, head(Method::POST, &uri, None), Body::empty()).await;
    assert!(cache.is_empty());
    query(&client, &uri, "text/plain", "a").await;
    assert_eq!(hits.load(Ordering::SeqCst), 7);
}

#[tokio::test]
async fn streamed_or_large_query_content_is_not_cached() {
    let hits = Arc::new(AtomicUsize::new(0));
    let uri = start(hits.clone()).await;
    let cache = query_cache().max_body(16);
    let client = Client::builder().cache(cache.clone()).build();

    for _ in 0..2 {
        let (mut sender, body) = Body::channel(1);
        tokio::spawn(async move {
            sender.send_data(b"streamed".to_vec()).await.unwrap();
            sender.finish();
        });
        let head = head(Method::QUERY, &uri, Some("text/plain"));
        assert_eq!(send(&client, head, body).await, "QUERY text/plain streamed");
    }
    // The response is small enough to store; the request content is not.
    let short = format!("{uri}?short");
    let large = "x".repeat(17);
    assert_eq!(query(&client, &short, "text/plain", &large).await, "ok");
    assert_eq!(query(&client, &short, "text/plain", &large).await, "ok");
    assert_eq!(hits.load(Ordering::SeqCst), 4);
    assert!(cache.is_empty());

    // Content within the limit is cached.
    query(&client, &short, "text/plain", "small").await;
    query(&client, &short, "text/plain", "small").await;
    assert_eq!(hits.load(Ordering::SeqCst), 5);
    assert_eq!(cache.len(), 1);
}

#[tokio::test]
async fn every_content_field_is_part_of_the_key() {
    let hits = Arc::new(AtomicUsize::new(0));
    let uri = format!("{}?short", start(hits.clone()).await);
    let client = Client::builder().cache(query_cache()).build();

    let variants: [&[(HeaderName, &'static str)]; 4] = [
        &[],
        &[(HeaderName::CONTENT_ENCODING, "identity")],
        &[(HeaderName::CONTENT_LANGUAGE, "en")],
        &[(HeaderName::CONTENT_LOCATION, "/q/1")],
    ];
    for fields in variants {
        query_with(&client, &uri, fields, "same").await;
    }
    assert_eq!(hits.load(Ordering::SeqCst), 4);
    for fields in variants {
        query_with(&client, &uri, fields, "same").await;
    }
    assert_eq!(hits.load(Ordering::SeqCst), 4);

    // The same bytes split differently between a field and the content
    // are another request.
    query_with(&client, &uri, &[(HeaderName::CONTENT_LANGUAGE, "a")], "b").await;
    query_with(&client, &uri, &[], "ab").await;
    assert_eq!(hits.load(Ordering::SeqCst), 6);
}

#[tokio::test]
async fn revalidation_sends_the_content_again() {
    let hits = Arc::new(AtomicUsize::new(0));
    let uri = format!("{}?etag", start(hits.clone()).await);
    let cache = query_cache();
    let client = Client::builder().cache(cache.clone()).build();

    assert_eq!(query(&client, &uri, "text/plain", "abc").await, "tagged");
    // The server answers `304` only if the revalidation carries `abc`.
    assert_eq!(query(&client, &uri, "text/plain", "abc").await, "tagged");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(cache.len(), 1);
}

#[tokio::test]
async fn the_content_in_the_key_counts_towards_the_size() {
    let hits = Arc::new(AtomicUsize::new(0));
    let uri = format!("{}?short", start(hits.clone()).await);
    // The response (`ok` and its head) fits; with a 2000-byte key it does
    // not.
    let cache = MemoryCache::new(1000)
        .with_options(CacheOptions::private().method(Method::QUERY))
        .max_body(4000);
    let client = Client::builder().cache(cache.clone()).build();
    query(&client, &uri, "text/plain", "small").await;
    assert_eq!(cache.len(), 1);
    cache.clear();
    let large = "x".repeat(2000);
    query(&client, &uri, "text/plain", &large).await;
    assert!(cache.is_empty());
}
