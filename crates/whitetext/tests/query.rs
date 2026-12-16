//! The QUERY method (RFC 10008) through the high-level client and server,
//! over loopback.

#![cfg(all(feature = "h1", feature = "query"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use whitetext::client::Client;
use whitetext::query::AcceptQuery;
use whitetext::server::{Server, query};
use whitetext::{
    Body, HeaderValue, Method, Request, RequestHead, Response, ResponseHead, StatusCode, Uri,
};

/// A resource that takes `text/plain` queries and answers with the
/// method, the media type and the query content.
async fn resource(request: Request<Body>) -> Response<Body> {
    if request.head.method != Method::QUERY {
        return Response::new(
            ResponseHead::new(StatusCode::METHOD_NOT_ALLOWED),
            Body::empty(),
        );
    }
    let accepted = AcceptQuery::parse(b"text/plain").unwrap();
    let media_type = match query::check(&request, Some(&accepted)) {
        Ok(media_type) => media_type,
        Err(refusal) => return refusal,
    };
    let content = request.body.collect().await.unwrap();
    let mut text = format!(
        "{} {}/{} ",
        request.head.method,
        media_type.type_(),
        media_type.subtype()
    )
    .into_bytes();
    text.extend_from_slice(&content);
    Response::new(ResponseHead::new(StatusCode::OK), Body::from(text))
}

/// The protocols to run: HTTP/1.1, and h2c with the `h2` feature.
const HTTP2: &[bool] = if cfg!(feature = "h2") {
    &[false, true]
} else {
    &[false]
};

fn client(http2: bool) -> Client {
    let builder = Client::builder();
    #[cfg(feature = "h2")]
    let builder = builder.http2_prior_knowledge(http2);
    assert!(cfg!(feature = "h2") || !http2);
    builder.build()
}

async fn start(http2: bool) -> String {
    let builder = Server::builder();
    #[cfg(feature = "h2")]
    let builder = builder.http2(http2);
    assert!(cfg!(feature = "h2") || !http2);
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(resource));
    format!("http://{addr}/feed")
}

#[tokio::test]
async fn query_over_http1_and_h2c() {
    for &http2 in HTTP2 {
        let uri = start(http2).await;
        let client = client(http2);
        for _ in 0..2 {
            let response = client
                .query(
                    &uri,
                    HeaderValue::from_static("Text/Plain; charset=utf-8"),
                    "q=foo&limit=10",
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "h2c: {http2}");
            assert_eq!(
                response.body.collect().await.unwrap(),
                b"QUERY text/plain q=foo&limit=10"
            );
        }
    }
}

#[tokio::test]
async fn refused_queries() {
    for &http2 in HTTP2 {
        let uri = start(http2).await;
        let client = client(http2);

        // RFC 10008 §2: no Content-Type is 400.
        let head = RequestHead::from_uri(Method::QUERY, Uri::from_bytes(uri.as_bytes()).unwrap());
        let response = client
            .request(Request::new(head, Body::from("q")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers().get("accept-query").unwrap(),
            "text/plain"
        );

        // RFC 10008 §2.1: a media type the resource does not take is 415.
        let response = client
            .query(
                &uri,
                HeaderValue::from_static("application/sql"),
                "SELECT 1",
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(
            response.headers().get("accept-query").unwrap(),
            "text/plain"
        );
        assert!(response.body.collect().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn queries_are_retried_on_stale_connections() {
    // A server that answers one request per connection and closes without
    // saying so: the second QUERY goes out on a pooled connection the
    // server has closed, and is sent again because QUERY is idempotent.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let queries = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&queries);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut input = Vec::new();
            let mut buf = [0; 1024];
            while !input.ends_with(b"\r\n\r\nq") {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => input.extend_from_slice(&buf[..n]),
                }
            }
            if input.starts_with(b"QUERY ") {
                seen.fetch_add(1, Ordering::SeqCst);
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let client = Client::new();
    for _ in 0..3 {
        let response = client
            .query(
                &format!("http://{addr}/"),
                HeaderValue::from_static("text/plain"),
                "q",
            )
            .await
            .unwrap();
        assert_eq!(response.body.collect().await.unwrap(), b"ok");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(queries.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn query_content_type_is_set() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut input = Vec::new();
        let mut buf = [0; 1024];
        while !input.ends_with(b"\r\n\r\nq=1") {
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            input.extend_from_slice(&buf[..n]);
        }
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        String::from_utf8(input).unwrap()
    });
    let client = Client::new();
    let response = client
        .query(
            &format!("http://{addr}/q"),
            HeaderValue::from_static("application/x-www-form-urlencoded"),
            "q=1",
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let request = peer.await.unwrap();
    assert!(request.starts_with("QUERY /q HTTP/1.1\r\n"), "{request:?}");
    assert!(
        request.contains("\r\ncontent-type: application/x-www-form-urlencoded\r\n"),
        "{request:?}"
    );
    assert!(request.contains("\r\ncontent-length: 3\r\n"), "{request:?}");
}
