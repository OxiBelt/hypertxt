//! The client's cache and cache groups (RFC 9875) against the high-level
//! server.

#![cfg(all(feature = "h1", feature = "cache-groups"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use whitetext::client::{Client, MemoryCache};
use whitetext::server::Server;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// Counts the `GET` requests that reach the server. Scripts are in the
/// group `scripts`, styles in `styles`, and everything in `all`; a `POST`
/// to `/vote` invalidates `styles`, and one to `/safe-get` tries to
/// through a `GET`.
async fn start(gets: Arc<AtomicUsize>) -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let gets = gets.clone();
        async move {
            let head = request.head;
            let mut response = ResponseHead::new(StatusCode::OK);
            let mut set = |name: HeaderName, value: &'static str| {
                response
                    .headers
                    .append(name, HeaderValue::from_static(value));
            };
            let path = head.path.as_ref().unwrap().path().to_owned();
            if head.method == Method::GET {
                gets.fetch_add(1, Ordering::SeqCst);
                set(HeaderName::CACHE_CONTROL, "max-age=600");
                match path.as_str() {
                    "/a.js" | "/b.js" => set(HeaderName::CACHE_GROUPS, "\"scripts\""),
                    "/c.css" => set(HeaderName::CACHE_GROUPS, "\"styles\", \"all\""),
                    "/d.css" => set(HeaderName::CACHE_GROUPS, "\"styles\""),
                    "/e.png" => set(HeaderName::CACHE_GROUPS, "\"all\""),
                    "/safe-get" => set(HeaderName::CACHE_GROUP_INVALIDATION, "\"scripts\""),
                    _ => {}
                }
            } else if path == "/vote" {
                set(HeaderName::CACHE_GROUP_INVALIDATION, "\"styles\"");
            }
            Response::new(response, Body::from("data"))
        }
    }));
    format!("http://{addr}")
}

async fn send(client: &Client, method: Method, uri: &str) {
    let head = RequestHead::from_uri(method, Uri::from_bytes(uri.as_bytes()).unwrap());
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    response.body.collect().await.unwrap();
}

/// How many of the `GET`s of `paths` reach the server.
async fn misses(client: &Client, gets: &AtomicUsize, base: &str, paths: &[&str]) -> usize {
    let before = gets.load(Ordering::SeqCst);
    for path in paths {
        send(client, Method::GET, &format!("{base}{path}")).await;
    }
    gets.load(Ordering::SeqCst) - before
}

const ALL: [&str; 5] = ["/a.js", "/b.js", "/c.css", "/d.css", "/e.png"];

#[tokio::test]
async fn invalidating_a_response_invalidates_its_groups_once() {
    let gets = Arc::new(AtomicUsize::new(0));
    let base = start(gets.clone()).await;
    let client = Client::builder().cache(MemoryCache::new(1 << 20)).build();
    assert_eq!(misses(&client, &gets, &base, &ALL).await, 5);
    assert_eq!(misses(&client, &gets, &base, &ALL).await, 0);

    // `/a.js` is invalidated (RFC 9111 §4.4), and with it `/b.js`.
    send(&client, Method::POST, &format!("{base}/a.js")).await;
    assert_eq!(misses(&client, &gets, &base, &["/a.js", "/b.js"]).await, 2);
    assert_eq!(
        misses(&client, &gets, &base, &["/c.css", "/d.css", "/e.png"]).await,
        0
    );

    // `/c.css` takes `/d.css` and `/e.png`, but `/e.png` does not take
    // the rest of `all` with it: no cascade.
    send(&client, Method::DELETE, &format!("{base}/c.css")).await;
    assert_eq!(misses(&client, &gets, &base, &["/a.js", "/b.js"]).await, 0);
    assert_eq!(
        misses(&client, &gets, &base, &["/c.css", "/d.css", "/e.png"]).await,
        3
    );
}

#[tokio::test]
async fn cache_group_invalidation_invalidates_the_groups_it_names() {
    let gets = Arc::new(AtomicUsize::new(0));
    let base = start(gets.clone()).await;
    let client = Client::builder().cache(MemoryCache::new(1 << 20)).build();
    misses(&client, &gets, &base, &ALL).await;

    send(&client, Method::POST, &format!("{base}/vote")).await;
    assert_eq!(
        misses(&client, &gets, &base, &["/c.css", "/d.css"]).await,
        2
    );
    assert_eq!(
        misses(&client, &gets, &base, &["/a.js", "/b.js", "/e.png"]).await,
        0
    );

    // The field is ignored on a response to a safe method.
    misses(&client, &gets, &base, &["/safe-get"]).await;
    assert_eq!(misses(&client, &gets, &base, &["/a.js", "/b.js"]).await, 0);
}

#[tokio::test]
async fn groups_belong_to_one_origin() {
    let gets = Arc::new(AtomicUsize::new(0));
    let one = start(gets.clone()).await;
    let other = start(gets.clone()).await;
    let client = Client::builder().cache(MemoryCache::new(1 << 20)).build();
    misses(&client, &gets, &one, &ALL).await;
    misses(&client, &gets, &other, &ALL).await;

    send(&client, Method::POST, &format!("{one}/vote")).await;
    assert_eq!(
        misses(&client, &gets, &other, &["/c.css", "/d.css"]).await,
        0
    );
    assert_eq!(misses(&client, &gets, &one, &["/c.css", "/d.css"]).await, 2);
}
