//! The client's cache and targeted cache control (RFC 9213) against the
//! high-level server.

#![cfg(all(feature = "h1", feature = "targeted-cache-control"))]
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

/// Counts the requests that reach the server, which tells CDNs to keep
/// its responses for a minute and other caches not to store them.
async fn start(hits: Arc<AtomicUsize>) -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let hits = hits.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            let mut response = ResponseHead::new(StatusCode::OK);
            response.headers.append(
                HeaderName::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            );
            let cdn = match request.head.path.as_ref().unwrap().path() {
                "/invalid" => "max-age=60.0",
                _ => "max-age=60",
            };
            response
                .headers
                .append(HeaderName::CDN_CACHE_CONTROL, HeaderValue::from_static(cdn));
            Response::new(response, Body::from("data"))
        }
    }));
    format!("http://{addr}")
}

async fn get(client: &Client, uri: &str) {
    let head = RequestHead::from_uri(Method::GET, Uri::from_bytes(uri.as_bytes()).unwrap());
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.body.collect().await.unwrap(), b"data");
}

fn client(options: CacheOptions) -> Client {
    let cache = MemoryCache::new(1 << 20).with_options(options);
    Client::builder().cache(cache).build()
}

#[tokio::test]
async fn a_cache_with_the_field_on_its_target_list_obeys_it() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let options = CacheOptions::shared().targets([HeaderName::CDN_CACHE_CONTROL]);
    let client = client(options);
    let uri = format!("{base}/data");
    get(&client, &uri).await;
    get(&client, &uri).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    // An invalid targeted field falls back to `Cache-Control`.
    let invalid = format!("{base}/invalid");
    get(&client, &invalid).await;
    get(&client, &invalid).await;
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn other_caches_ignore_it() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let client = client(CacheOptions::private());
    let uri = format!("{base}/data");
    get(&client, &uri).await;
    get(&client, &uri).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}
