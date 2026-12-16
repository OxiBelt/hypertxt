//! The client cache's `Cache-Status` member (RFC 9211) against the
//! high-level server.

#![cfg(all(feature = "h1", feature = "cache", feature = "cache-status"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use whitetext::cache_status::{CacheStatus, Entry, Forward};
use whitetext::client::{Client, MemoryCache};
use whitetext::server::Server;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// Answers by path; every response already has the origin's member.
async fn start() -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(|request: Request<Body>| async move {
        let head = request.head;
        let mut response = ResponseHead::new(StatusCode::OK);
        let mut set = |name: HeaderName, value: &'static str| {
            response
                .headers
                .append(name, HeaderValue::from_static(value));
        };
        set(HeaderName::CACHE_STATUS, "Origin; fwd=bypass");
        match head.path.as_ref().unwrap().path() {
            "/fresh" => set(HeaderName::CACHE_CONTROL, "max-age=60"),
            "/etag" => {
                set(HeaderName::CACHE_CONTROL, "max-age=0");
                set(HeaderName::ETAG, "\"v1\"");
                if head.headers.contains(HeaderName::IF_NONE_MATCH) {
                    response.status = StatusCode::NOT_MODIFIED;
                    return Response::new(response, Body::empty());
                }
            }
            "/vary" => {
                set(HeaderName::CACHE_CONTROL, "max-age=60");
                set(HeaderName::VARY, "Accept-Language");
            }
            _ => set(HeaderName::CACHE_CONTROL, "no-store"),
        }
        Response::new(response, Body::from("data"))
    }));
    format!("http://{addr}")
}

/// The members of `Cache-Status` in the response to `method` of `uri`.
async fn status(
    client: &Client,
    method: Method,
    uri: &str,
    fields: &[(HeaderName, &'static str)],
) -> Vec<Entry> {
    let mut head = RequestHead::from_uri(method, Uri::from_bytes(uri.as_bytes()).unwrap());
    for (name, value) in fields {
        head.headers
            .append(name.clone(), HeaderValue::from_static(value));
    }
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    let status = CacheStatus::from_headers(response.headers()).unwrap();
    response.body.collect().await.unwrap();
    // The cache adds its member after the origin's.
    let entries = status.entries().to_vec();
    assert_eq!(entries[0].cache(), "Origin");
    entries
}

/// The member that the client's cache added, if any.
fn mine(entries: &[Entry]) -> Option<&Entry> {
    entries.iter().find(|entry| entry.cache() == "whitetext")
}

#[tokio::test]
async fn members_tell_how_the_cache_handled_requests() {
    let base = start().await;
    let cache = MemoryCache::new(1 << 20).cache_status("whitetext").unwrap();
    let client = Client::builder().cache(cache).build();
    let fresh = format!("{base}/fresh");

    let entries = status(&client, Method::GET, &fresh, &[]).await;
    let entry = mine(&entries).unwrap();
    assert_eq!(entry.forward, Some(Forward::UriMiss));
    assert_eq!(entry.stored, Some(true));
    // Request and response times count whole seconds: the exchange may
    // cross one, which ages the response by a second.
    assert!(entry.ttl.is_some_and(|ttl| ttl == 60 || ttl == 59));
    assert!(!entry.hit);

    let entries = status(&client, Method::GET, &fresh, &[]).await;
    let entry = mine(&entries).unwrap();
    assert!(entry.hit);
    assert!(entry.ttl.is_some_and(|ttl| ttl <= 60 && ttl > 0));
    assert_eq!(entry.forward, None);

    let no_cache = [(HeaderName::CACHE_CONTROL, "no-cache")];
    let entries = status(&client, Method::GET, &fresh, &no_cache).await;
    assert_eq!(mine(&entries).unwrap().forward, Some(Forward::Request));

    // A revalidation answered with `304`.
    let etag = format!("{base}/etag");
    status(&client, Method::GET, &etag, &[]).await;
    let entries = status(&client, Method::GET, &etag, &[]).await;
    let entry = mine(&entries).unwrap();
    assert_eq!(entry.forward, Some(Forward::Stale));
    assert_eq!(entry.forward_status, Some(304));

    // Another variant of a stored URI.
    let vary = format!("{base}/vary");
    status(&client, Method::GET, &vary, &[]).await;
    let entries = status(
        &client,
        Method::GET,
        &vary,
        &[(HeaderName::ACCEPT_LANGUAGE, "fr")],
    )
    .await;
    assert_eq!(mine(&entries).unwrap().forward, Some(Forward::VaryMiss));

    // Methods and requests that the cache does not handle.
    let other = format!("{base}/other");
    let entries = status(&client, Method::POST, &other, &[]).await;
    assert_eq!(mine(&entries).unwrap().forward, Some(Forward::Method));
    let range = [(HeaderName::RANGE, "bytes=0-1")];
    let entries = status(&client, Method::GET, &fresh, &range).await;
    assert_eq!(mine(&entries).unwrap().forward, Some(Forward::Bypass));
    // A response that may not be stored.
    let entries = status(&client, Method::GET, &other, &[]).await;
    let entry = mine(&entries).unwrap();
    assert_eq!(entry.stored, Some(false));
    assert_eq!(entry.ttl, None);
}

#[tokio::test]
async fn caches_without_a_name_add_nothing() {
    let base = start().await;
    let client = Client::builder().cache(MemoryCache::new(1 << 20)).build();
    let entries = status(&client, Method::GET, &format!("{base}/fresh"), &[]).await;
    assert_eq!(entries.len(), 1);
}

#[tokio::test]
async fn only_if_cached_answers_get_no_member() {
    let base = start().await;
    let cache = MemoryCache::new(1 << 20).cache_status("whitetext").unwrap();
    let client = Client::builder().cache(cache).build();
    let uri = Uri::from_bytes(format!("{base}/fresh").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    head.headers.append(
        HeaderName::CACHE_CONTROL,
        HeaderValue::from_static("only-if-cached"),
    );
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(!response.headers().contains(HeaderName::CACHE_STATUS));
    assert!(MemoryCache::new(1).cache_status("caché").is_err());
}
