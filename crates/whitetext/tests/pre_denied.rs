//! `server::DeclinePurpose` and the client's handling of 419 (Purpose
//! Declined, draft-ietf-httpbis-pre-denied-01).

#![cfg(all(feature = "h1", feature = "pre-denied"))]
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use whitetext::client::Client;
use whitetext::pre_denied;
use whitetext::server::{DeclinePurpose, Server};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

fn request(addr: std::net::SocketAddr, path: &str, purpose: Option<&'static str>) -> Request<Body> {
    let uri = Uri::from_bytes(format!("http://{addr}{path}").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    if let Some(purpose) = purpose {
        head.headers
            .insert(HeaderName::SEC_PURPOSE, HeaderValue::from_static(purpose));
    }
    Request::new(head, Body::empty())
}

#[tokio::test]
async fn prefetches_are_declined_before_the_service() {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let service = DeclinePurpose::prefetch(move |_request: Request<Body>| {
        seen.fetch_add(1, Ordering::SeqCst);
        async { Response::new(ResponseHead::new(StatusCode::OK), Body::from("page")) }
    });
    tokio::spawn(server.serve(service));
    let client = Client::new();

    for purpose in [
        "prefetch",
        "prefetch;prerender",
        "prefetch; anonymous-client-ip",
    ] {
        let response = client
            .request(request(addr, "/next", Some(purpose)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PURPOSE_DECLINED, "{purpose}");
        assert_eq!(
            response.headers().get(HeaderName::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert!(response.body.collect().await.unwrap().is_empty());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Other purposes, invalid fields and no field reach the service.
    for purpose in [Some("preview"), Some("\"prefetch\""), None] {
        let response = client
            .request(request(addr, "/next", purpose))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{purpose:?}");
        assert_eq!(response.body.collect().await.unwrap(), b"page");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn the_decision_sees_the_request() {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let service = DeclinePurpose::new(
        |_request: Request<Body>| async {
            Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
        },
        |purpose, head| {
            purpose.is_prefetch()
                && head
                    .path
                    .as_ref()
                    .is_some_and(|path| path.as_str() == "/heavy")
        },
    );
    tokio::spawn(server.serve(service));
    let client = Client::new();
    let heavy = client
        .request(request(addr, "/heavy", Some("prefetch")))
        .await
        .unwrap();
    assert_eq!(heavy.status(), StatusCode::PURPOSE_DECLINED);
    let light = client
        .request(request(addr, "/light", Some("prefetch")))
        .await
        .unwrap();
    assert_eq!(light.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_client_discards_419_content() {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    // A server that sends content with 419 anyway.
    tokio::spawn(server.serve(|request: Request<Body>| async move {
        if request
            .head
            .path
            .as_ref()
            .is_some_and(|path| path.as_str() == "/declined")
        {
            Response::new(
                pre_denied::declined(),
                Body::from("not for display, discarded"),
            )
        } else {
            Response::new(ResponseHead::new(StatusCode::OK), Body::from("next"))
        }
    }));
    let client = Client::new();
    let mut prefetch = request(addr, "/declined", None);
    pre_denied::mark_prefetch(prefetch.headers_mut());
    let response = client.request(prefetch).await.unwrap();
    assert_eq!(response.status(), StatusCode::PURPOSE_DECLINED);
    assert!(response.body.collect().await.unwrap().is_empty());
    // The client goes on, on a new connection if it had to drop the old one.
    let response = client.request(request(addr, "/", None)).await.unwrap();
    assert_eq!(response.body.collect().await.unwrap(), b"next");
}
