//! How the high-level client opens WebSocket connections: the URIs it
//! takes (RFC 6455 §3, §4.1 step 1) and one handshake at a time to each
//! address (§4.1 step 2).

#![cfg(all(feature = "h1", feature = "ws"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use whitetext::ErrorKind;
use whitetext::client::Client;
use whitetext::ws::handshake::accept_key;

const LIMIT: Duration = Duration::from_secs(10);

/// The request head a raw peer reads.
async fn read_head(stream: &mut TcpStream) -> String {
    let mut got = Vec::new();
    let mut buf = [0; 1024];
    while !got.ends_with(b"\r\n\r\n") {
        let n = tokio::time::timeout(LIMIT, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "closed after {:?}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(got).unwrap()
}

/// Accepts the handshake in `head` with a 101 response.
async fn accept(stream: &mut TcpStream, head: &str) {
    let key = head
        .lines()
        .find_map(|line| line.strip_prefix("sec-websocket-key: "))
        .or_else(|| {
            head.lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
        })
        .expect("a key");
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        accept_key(key.trim().as_bytes())
    );
    stream.write_all(response.as_bytes()).await.unwrap();
}

#[tokio::test]
async fn websocket_uris_are_checked() {
    let client = Client::new();
    for uri in [
        // §3: no fragments, not even in an otherwise valid URI.
        "ws://127.0.0.1:1/chat#top",
        "WS://127.0.0.1:1/#",
        "ws://user@127.0.0.1:1/",
        "ws:///chat",
    ] {
        let error = client.websocket(uri).await.unwrap_err();
        assert!(
            matches!(error.kind(), ErrorKind::InvalidUri),
            "{uri}: {error}"
        );
    }
    let error = client.websocket("wss://127.0.0.1:1/").await.unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::UnsupportedScheme),
        "{error}"
    );
}

#[tokio::test]
async fn the_resource_name_follows_section_3() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let mut targets = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let head = read_head(&mut stream).await;
            targets.push(head.lines().next().unwrap().to_owned());
            accept(&mut stream, &head).await;
        }
        targets
    });
    let client = Client::new();
    // Uppercase scheme, empty path, empty query.
    for uri in [
        format!("WS://{addr}?"),
        format!("ws://{addr}/.well-known/x?a"),
    ] {
        let socket = client.websocket(&uri).await.unwrap();
        drop(socket);
    }
    let targets = tokio::time::timeout(LIMIT, peer).await.unwrap().unwrap();
    assert_eq!(targets, ["GET / HTTP/1.1", "GET /.well-known/x?a HTTP/1.1"]);
}

#[tokio::test]
async fn one_handshake_at_a_time_to_an_address() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = Client::new();
    let first = tokio::spawn({
        let client = client.clone();
        async move { client.websocket(&format!("ws://{addr}/1")).await }
    });
    let (mut one, _) = tokio::time::timeout(LIMIT, listener.accept())
        .await
        .unwrap()
        .unwrap();
    let head = read_head(&mut one).await;
    let second = tokio::spawn({
        let client = client.clone();
        async move { client.websocket(&format!("ws://{addr}/2")).await }
    });
    // While the first handshake waits for its response, the second does
    // not even connect.
    let early = tokio::time::timeout(Duration::from_millis(300), listener.accept()).await;
    assert!(early.is_err(), "a second connection while CONNECTING");
    accept(&mut one, &head).await;
    let socket = tokio::time::timeout(LIMIT, first).await.unwrap().unwrap();
    socket.unwrap();
    let (mut two, _) = tokio::time::timeout(LIMIT, listener.accept())
        .await
        .unwrap()
        .unwrap();
    let head = read_head(&mut two).await;
    assert!(head.starts_with("GET /2 "), "{head}");
    accept(&mut two, &head).await;
    tokio::time::timeout(LIMIT, second)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn a_failed_handshake_lets_the_next_one_go() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = Client::new();
    let first = tokio::spawn({
        let client = client.clone();
        async move { client.websocket(&format!("ws://{addr}/1")).await }
    });
    let (mut one, _) = listener.accept().await.unwrap();
    read_head(&mut one).await;
    let second = tokio::spawn({
        let client = client.clone();
        async move { client.websocket(&format!("ws://{addr}/2")).await }
    });
    one.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    let error = tokio::time::timeout(LIMIT, first).await.unwrap().unwrap();
    let error = error.unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::WebSocketHandshake(_)),
        "{error}"
    );
    let (mut two, _) = tokio::time::timeout(LIMIT, listener.accept())
        .await
        .unwrap()
        .unwrap();
    let head = read_head(&mut two).await;
    accept(&mut two, &head).await;
    tokio::time::timeout(LIMIT, second)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
