//! Optimistic protocol transitions in HTTP/1.1 (RFC 9931) through the
//! high-level server and client, against raw TCP peers over loopback.

#![cfg(feature = "h1")]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use whitetext::client::Client;
use whitetext::server::Server;
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// Starts a server that refuses `CONNECT` with 403 (Forbidden), ignores
/// `Upgrade` and answers anything else with 200; returns its address and
/// the number of requests it served.
async fn start() -> (String, Arc<AtomicUsize>) {
    let served = Arc::new(AtomicUsize::new(0));
    let count = served.clone();
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap().to_string();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let count = count.clone();
        async move {
            count.fetch_add(1, Ordering::SeqCst);
            let status = if request.head.method == Method::CONNECT {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::OK
            };
            Response::new(ResponseHead::new(status), Body::from("ok"))
        }
    }));
    (addr, served)
}

/// Writes `request` and reads until the server closes the connection, which
/// must happen within five seconds.
async fn exchange(addr: &str, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

fn statuses(response: &str) -> Vec<&str> {
    response
        .match_indices("HTTP/1.1 ")
        .map(|(i, _)| &response[i + 9..i + 12])
        .collect()
}

#[tokio::test]
async fn refused_connect_closes_before_smuggled_requests() {
    // RFC 9931 Figure 1, with the client asking to keep the connection.
    let (addr, served) = start().await;
    let response = exchange(
        &addr,
        b"CONNECT no-such-destination.example:443 HTTP/1.1\r\n\
          Host: no-such-destination.example:443\r\nConnection: keep-alive\r\n\r\n\
          POST /upload HTTP/1.1\r\nHost: proxy.example\r\nContent-Length: 2\r\n\r\nhi",
    )
    .await;
    assert_eq!(statuses(&response), ["403"], "{response:?}");
    assert!(response.contains("connection: close\r\n"), "{response:?}");
    assert_eq!(served.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn connect_with_content_is_refused() {
    let (addr, served) = start().await;
    let response = exchange(
        &addr,
        b"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\nContent-Length: 2\r\n\r\nhi\
          GET / HTTP/1.1\r\nHost: h\r\n\r\n",
    )
    .await;
    assert_eq!(statuses(&response), ["400"], "{response:?}");
    assert_eq!(served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn refused_upgrade_keeps_the_connection() {
    let (addr, served) = start().await;
    let response = exchange(
        &addr,
        b"GET /a HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n\
          GET /b HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(statuses(&response), ["200", "200"], "{response:?}");
    assert_eq!(served.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn early_tls_after_a_refused_upgrade_ends_the_connection() {
    // RFC 9931 §6.1: a TLS record is not an HTTP/1.1 request.
    let (addr, served) = start().await;
    let response = exchange(
        &addr,
        b"GET / HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: TLS/1.2\r\n\r\n\
          \x16\x03\x01\x00\x05hello",
    )
    .await;
    assert_eq!(statuses(&response), ["200", "400"], "{response:?}");
    assert_eq!(served.load(Ordering::SeqCst), 1);
}

fn connect_request(addr: &str, body: Body) -> Request<Body> {
    let uri = Uri::from_bytes(format!("http://{addr}").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::CONNECT, uri);
    head.path = None;
    Request::new(head, body)
}

#[tokio::test]
async fn client_refuses_connect_with_content() {
    // The request fails before connecting: the listener accepts nothing.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let client = Client::new();
    let framed = |name, value| {
        let mut request = connect_request(&addr, Body::empty());
        request
            .head
            .headers
            .append(name, HeaderValue::from_static(value));
        request
    };
    for request in [
        connect_request(&addr, Body::from("tunnel data")),
        connect_request(&addr, Body::channel(1).1),
        framed(HeaderName::CONTENT_LENGTH, "0"),
        framed(HeaderName::TRANSFER_ENCODING, "chunked"),
    ] {
        let error = client.request(request).await.unwrap_err();
        match error.kind() {
            ErrorKind::Http1(error) => assert_eq!(
                error.kind(),
                whitetext::h1::ErrorKind::User(whitetext::h1::UserError::InvalidHead)
            ),
            other => panic!("{other:?}"),
        }
    }
    let accept = tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
    assert!(accept.is_err(), "no connection was opened");
}

#[tokio::test]
async fn client_drops_the_connection_after_a_refused_connect() {
    // A proxy that refuses CONNECT without closing (against RFC 9931 §8),
    // then answers anything else on the same connection.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    let status = if buf[..n].starts_with(b"CONNECT ") {
                        "407 Proxy Authentication Required"
                    } else {
                        "200 OK"
                    };
                    let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
                    if stream.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let client = Client::new();
    let response = client
        .request(connect_request(&addr, Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 407);
    response.body.collect().await.unwrap();
    let response = client.get(&format!("http://{addr}/")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.body.collect().await.unwrap();
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn connect_request_head_is_sent_alone() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buf = [0; 1024];
        while !request.ends_with(b"\r\n\r\n") {
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            request.extend_from_slice(&buf[..n]);
        }
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        // Nothing follows the head before the response: no framing field
        // and no content.
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        (String::from_utf8(request).unwrap(), n)
    });
    let client = Client::new();
    let mut request = connect_request(&addr, Body::empty());
    request
        .head
        .headers
        .append(HeaderName::USER_AGENT, HeaderValue::from_static("t"));
    let response = client.request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    drop(response);
    let (head, after) = peer.await.unwrap();
    assert!(
        head.starts_with(&format!("CONNECT {addr} HTTP/1.1\r\n")),
        "{head:?}"
    );
    assert!(
        !head.to_ascii_lowercase().contains("content-length"),
        "{head:?}"
    );
    assert!(
        !head.to_ascii_lowercase().contains("transfer-encoding"),
        "{head:?}"
    );
    assert_eq!(after, 0, "the client closes the refused connection");
}
