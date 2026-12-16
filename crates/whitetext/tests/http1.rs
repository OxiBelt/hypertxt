//! The high-level client and server against each other and against raw
//! TCP peers, over loopback.

#![cfg(feature = "h1")]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use whitetext::client::Client;
use whitetext::server::{Server, Service};
use whitetext::{
    Body, ErrorKind, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response,
    ResponseHead, StatusCode, Uri,
};

async fn start(service: impl Service) -> String {
    start_with(Server::builder(), service).await
}

async fn start_with(builder: whitetext::server::Builder, service: impl Service) -> String {
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    format!("http://{addr}")
}

/// Answers with the method, path and body of the request.
async fn echo(request: Request<Body>) -> Response<Body> {
    let (head, body) = request.into_parts();
    let data = body.collect().await.unwrap_or_default();
    let mut text = format!(
        "{} {} ",
        head.method,
        head.path.as_ref().map_or("", |p| p.as_str())
    )
    .into_bytes();
    text.extend_from_slice(&data);
    Response::new(ResponseHead::new(StatusCode::OK), Body::from(text))
}

fn request(method: Method, uri: &str, body: Body) -> Request<Body> {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(method, uri), body)
}

#[tokio::test]
async fn get_and_post() {
    let base = start(echo).await;
    let client = Client::new();
    let response = client.get(&format!("{base}/a?b")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains("date"));
    assert_eq!(response.headers().get("content-length").unwrap(), "9");
    assert_eq!(response.body.collect().await.unwrap(), b"GET /a?b ");

    let response = client
        .request(request(
            Method::POST,
            &format!("{base}/p"),
            Body::from("data"),
        ))
        .await
        .unwrap();
    assert_eq!(response.body.collect().await.unwrap(), b"POST /p data");
}

#[tokio::test]
async fn connections_are_reused() {
    let accepted = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        let config = Server::builder().config();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            let config = config.clone();
            tokio::spawn(async move {
                let _ = whitetext::server::serve_connection(stream, &echo, &config).await;
            });
        }
    });
    let client = Client::new();
    for i in 0..5 {
        let response = client.get(&format!("http://{addr}/{i}")).await.unwrap();
        assert_eq!(
            response.body.collect().await.unwrap(),
            format!("GET /{i} ").as_bytes()
        );
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn streamed_bodies_both_ways() {
    let base = start(|request: Request<Body>| async move {
        let (_, mut body) = request.into_parts();
        let (mut tx, response_body) = Body::channel(1);
        tokio::spawn(async move {
            while let Some(data) = body.data().await {
                let mut data = data.unwrap();
                data.make_ascii_uppercase();
                tx.send_data(data).await.unwrap();
            }
            let mut trailers = HeaderMap::new();
            trailers.append(
                HeaderName::from_static("x-done"),
                HeaderValue::from_static("yes"),
            );
            tx.send_trailers(trailers).await.unwrap();
        });
        Response::new(ResponseHead::new(StatusCode::OK), response_body)
    })
    .await;
    let (mut tx, body) = Body::channel(1);
    tokio::spawn(async move {
        for piece in ["abc", "def", "ghi"] {
            tx.send_data(piece).await.unwrap();
        }
        tx.finish();
    });
    let response = Client::new()
        .request(request(Method::POST, &format!("{base}/"), body))
        .await
        .unwrap();
    assert_eq!(
        response.headers().get("transfer-encoding").unwrap(),
        "chunked"
    );
    let mut body = response.body;
    let mut data = Vec::new();
    while let Some(piece) = body.data().await {
        data.extend(piece.unwrap());
    }
    assert_eq!(data, b"ABCDEFGHI");
    assert_eq!(body.trailers().unwrap().get("x-done").unwrap(), "yes");
}

#[tokio::test]
async fn large_bodies() {
    let base = start(echo).await;
    let payload: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    let response = Client::new()
        .request(request(
            Method::PUT,
            &format!("{base}/big"),
            Body::from(payload.clone()),
        ))
        .await
        .unwrap();
    let data = response.body.collect().await.unwrap();
    assert_eq!(&data[..9], b"PUT /big ");
    assert!(data[9..] == payload[..]);
}

#[tokio::test]
async fn head_requests_get_no_body() {
    let base = start(|_request: Request<Body>| async {
        Response::new(ResponseHead::new(StatusCode::OK), Body::from("ignored"))
    })
    .await;
    let client = Client::new();
    let response = client
        .request(request(Method::HEAD, &format!("{base}/"), Body::empty()))
        .await
        .unwrap();
    assert!(response.body.collect().await.unwrap().is_empty());
    // The connection is still in sync.
    let response = client.get(&format!("{base}/")).await.unwrap();
    assert_eq!(response.body.collect().await.unwrap(), b"ignored");
}

/// Writes `request` on a raw connection and reads until the server closes.
async fn raw_exchange(base: &str, request: &[u8]) -> String {
    let addr = base.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn bad_requests_get_an_error_status() {
    let base = start(echo).await;
    let long_target = format!("GET /{} HTTP/1.1\r\nHost: h\r\n\r\n", "a".repeat(70_000));
    let cases: [(&[u8], &str); 6] = [
        (b"GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 400 Bad Request\r\n"),
        (
            b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 400 Bad Request\r\n",
        ),
        (b"GET / HTTP/2.0\r\nHost: h\r\n\r\n", "HTTP/1.1 505 HTTP Version Not Supported\r\n"),
        (
            b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            "HTTP/1.1 501 Not Implemented\r\n",
        ),
        // A request body without a final `chunked` (RFC 9112 §6.3).
        (
            b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            "HTTP/1.1 400 Bad Request\r\n",
        ),
        (long_target.as_bytes(), "HTTP/1.1 414 URI Too Long\r\n"),
    ];
    for (request, status) in cases {
        let response = raw_exchange(&base, request).await;
        assert!(response.starts_with(status), "{response:?}");
        assert!(response.contains("connection: close\r\n"), "{response:?}");
        // Error responses are dated too (RFC 9110 §6.6.1).
        assert!(response.contains("date: "), "{response:?}");
    }
}

#[tokio::test]
async fn pipelined_requests_are_answered_in_order() {
    let base = start(echo).await;
    let response = raw_exchange(
        &base,
        b"GET /1 HTTP/1.1\r\nHost: h\r\n\r\n\
          POST /2 HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n\r\nx\
          GET /3 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
    )
    .await;
    let first = response.find("GET /1 ").unwrap();
    let second = response.find("POST /2 x").unwrap();
    let third = response.find("GET /3 ").unwrap();
    assert!(first < second && second < third, "{response:?}");
}

#[tokio::test]
async fn slow_heads_are_cut_off() {
    let builder = Server::builder().header_read_timeout(Some(Duration::from_millis(200)));
    let base = start_with(builder, echo).await;
    let addr = base.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    let mut response = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .unwrap();
    assert!(read.is_ok() || response.is_empty());
    assert!(response.is_empty());
}

#[tokio::test]
async fn http10_clients() {
    let base = start(echo).await;
    let response = raw_exchange(&base, b"GET /old HTTP/1.0\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response:?}");
    assert!(response.ends_with("GET /old "), "{response:?}");
}

#[tokio::test]
async fn expect_continue() {
    let base = start(echo).await;
    let addr = base.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"PUT /e HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buf = [0; 64];
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"HTTP/1.1 100 Continue\r\n\r\n");
    stream.write_all(b"ok").await.unwrap();
    let n = stream.read(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf[..n]);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
}

#[tokio::test]
async fn upgrades_are_handed_over() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let builder = Server::builder().on_upgrade(move |upgraded| {
        let _ = tx.send(upgraded);
    });
    let base = start_with(builder, |request: Request<Body>| async move {
        assert_eq!(request.headers().get("upgrade").unwrap(), "x-test");
        let mut head = ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS);
        head.headers
            .append(HeaderName::CONNECTION, HeaderValue::from_static("upgrade"));
        head.headers
            .append(HeaderName::UPGRADE, HeaderValue::from_static("x-test"));
        Response::new(head, Body::empty())
    })
    .await;
    let addr = base.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"GET / HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: x-test\r\n\r\nhello",
        )
        .await
        .unwrap();
    let mut upgraded = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(upgraded.request.headers.get("upgrade").unwrap(), "x-test");
    let mut start = upgraded.read_buf.clone();
    while start.len() < 5 {
        let mut buf = [0; 8];
        let n = upgraded.io.read(&mut buf).await.unwrap();
        start.extend_from_slice(&buf[..n]);
    }
    assert_eq!(start, b"hello");
    upgraded.io.write_all(b"bye").await.unwrap();
    drop(upgraded);
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "{text:?}"
    );
    assert!(text.ends_with("\r\n\r\nbye"), "{text:?}");
}

#[tokio::test]
async fn client_errors() {
    let client = Client::new();
    let error = client.get("https://example.com/").await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::UnsupportedScheme));
    let error = client.get("/relative").await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::InvalidUri));

    // A server that closes in the middle of a body.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0; 1024];
        let _ = stream.read(&mut buf).await.unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
            .await
            .unwrap();
    });
    let response = client.get(&format!("http://{addr}/")).await.unwrap();
    let error = response.body.collect().await.unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::Http1(e) if e.kind() == whitetext::h1::ErrorKind::UnexpectedEof),
        "{error:?}"
    );
}

#[tokio::test]
async fn stale_pooled_connections_are_retried() {
    // A server that answers one request per connection and closes without
    // saying so.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let client = Client::new();
    for _ in 0..3 {
        let response = client.get(&format!("http://{addr}/")).await.unwrap();
        assert_eq!(response.body.collect().await.unwrap(), b"ok");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn non_idempotent_requests_are_not_retried() {
    // Answers the first request of each connection, then reads the second
    // in full and closes without answering. A request may arrive in
    // several reads, so the connection's input is kept whole.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let posts = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&posts);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut buf = vec![0; 4096];
                let mut input = String::new();
                let mut counted = 0;
                let mut answered = false;
                loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    input.push_str(&String::from_utf8_lossy(&buf[..n]));
                    let posts = input.matches("POST").count();
                    seen.fetch_add(posts - counted, Ordering::SeqCst);
                    counted = posts;
                    if answered && input.ends_with("\r\n\r\n2") {
                        return;
                    }
                    if !answered && input.ends_with("\r\n\r\n1") {
                        answered = true;
                        stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .unwrap();
                    }
                }
            });
        }
    });
    let client = Client::new();
    let uri = format!("http://{addr}/");
    client
        .request(request(Method::POST, &uri, Body::from("1")))
        .await
        .unwrap();
    let error = client
        .request(request(Method::POST, &uri, Body::from("2")))
        .await
        .unwrap_err();
    assert!(matches!(
        error.kind(),
        ErrorKind::ConnectionClosed | ErrorKind::Http1(_) | ErrorKind::Io(_)
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(posts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn timeouts_survive_buffered_bytes() {
    let builder = Server::builder()
        .keep_alive_timeout(Some(Duration::from_millis(200)))
        .header_read_timeout(Some(Duration::from_millis(200)));
    let base = start_with(builder, echo).await;
    // A whole request and the first byte of the next one.
    let response = raw_exchange(&base, b"GET / HTTP/1.1\r\nHost: h\r\n\r\nG").await;
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response:?}");

    // A body that arrives after the service answered.
    let base = start_with(
        Server::builder().keep_alive_timeout(Some(Duration::from_millis(200))),
        |_request: Request<Body>| async {
            Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
        },
    )
    .await;
    let addr = base.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    stream.write_all(b"abc").await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
}

#[tokio::test]
async fn interim_service_responses_are_refused() {
    let base = start(|_request: Request<Body>| async {
        Response::new(ResponseHead::new(StatusCode::EARLY_HINTS), Body::empty())
    })
    .await;
    let response = raw_exchange(&base, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").await;
    assert!(
        response.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
        "{response:?}"
    );
}

#[tokio::test]
async fn upgrade_after_a_request_body() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let builder = Server::builder().on_upgrade(move |upgraded| {
        let _ = tx.send(upgraded);
    });
    let base = start_with(builder, |_request: Request<Body>| async {
        let mut head = ResponseHead::new(StatusCode::SWITCHING_PROTOCOLS);
        head.headers
            .append(HeaderName::UPGRADE, HeaderValue::from_static("x"));
        Response::new(head, Body::empty())
    })
    .await;
    let addr = base.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"POST / HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: x\r\nContent-Length: 5\r\n\r\n",
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    stream.write_all(b"12345after").await.unwrap();
    let upgraded = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(b"after".starts_with(&upgraded.read_buf));
}

#[tokio::test]
async fn expect_continue_can_be_refused() {
    let base = start(|_request: Request<Body>| async {
        Response::new(
            ResponseHead::new(StatusCode::EXPECTATION_FAILED),
            Body::empty(),
        )
    })
    .await;
    let response = raw_exchange(
        &base,
        b"PUT / HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 417 Expectation Failed\r\n"),
        "{response:?}"
    );
    assert!(response.contains("connection: close\r\n"));
}

#[tokio::test]
async fn dropped_requests_release_the_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0; 1024];
        let _ = stream.read(&mut buf).await;
        // Never answers; reports when the client closes.
        let n = stream.read(&mut buf).await.unwrap_or(0);
        let _ = tx.send(n);
    });
    let client = Client::new();
    let attempt = tokio::time::timeout(
        Duration::from_millis(100),
        client.get(&format!("http://{addr}/")),
    )
    .await;
    assert!(attempt.is_err());
    let n = tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn dropped_requests_do_not_wait_for_a_stuck_peer() {
    // The peer accepts and never reads, so an endless request body soon
    // fills the socket buffers. Once the request is dropped, the exchange
    // must end and drop the body instead of waiting for the peer.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (mut sender, body) = Body::channel(4);
    let feeder =
        tokio::spawn(async move { while sender.send_data(vec![b'x'; 64 * 1024]).await.is_ok() {} });
    let client = Client::new();
    let send = client.request(request(Method::POST, &format!("{base}/"), body));
    let (accepted, sent) = tokio::join!(listener.accept(), async {
        tokio::time::timeout(Duration::from_millis(300), send).await
    });
    assert!(sent.is_err(), "the request cannot complete");
    let _stream = accepted.unwrap();
    let released = tokio::time::timeout(Duration::from_secs(5), feeder).await;
    assert!(
        released.is_ok(),
        "the exchange still holds the request body"
    );
}

#[test]
fn error_responses_need_no_timer() {
    // Without timeouts the server uses no timer, which a runtime may lack.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let config = Server::builder()
            .header_read_timeout(None)
            .keep_alive_timeout(None)
            .config();
        let (mut client, server) = tokio::io::duplex(4096);
        let serve = async {
            let _ = whitetext::server::serve_connection(server, &echo, &config).await;
        };
        let talk = async {
            client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            response
        };
        let ((), response) = tokio::join!(serve, talk);
        assert!(response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
    });
}
