//! The high-level client speaking HTTP/2 over cleartext (`h2c`) with prior
//! knowledge, against the high-level server and scripted servers.

#![cfg(all(feature = "h1", feature = "h2"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// `whitetext::h2::Config` is non-exhaustive.
#![allow(clippy::field_reassign_with_default)]

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::Barrier;
use whitetext::client::Client;
use whitetext::server::{Server, Service};
use whitetext::{
    Body, ErrorKind, Method, Request, RequestHead, Response, ResponseHead, StatusCode, Uri, Version,
};

async fn start_with(builder: whitetext::server::Builder, service: impl Service) -> String {
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    format!("http://{addr}")
}

async fn start(service: impl Service) -> String {
    start_with(Server::builder(), service).await
}

fn client() -> Client {
    Client::builder().http2_prior_knowledge(true).build()
}

/// Answers with the method, path, version and body of the request.
async fn echo(request: Request<Body>) -> Response<Body> {
    let (head, body) = request.into_parts();
    let data = body.collect().await.unwrap();
    let mut text = format!(
        "{} {} {:?} ",
        head.method,
        head.path.as_ref().map_or("", |p| p.as_str()),
        head.version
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
    let client = client();
    let response = client.get(&format!("{base}/hello?x=1")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.head.version, Version::Http2);
    assert_eq!(
        response.body.collect().await.unwrap(),
        b"GET /hello?x=1 Http2 "
    );
    let response = client
        .request(request(
            Method::POST,
            &format!("{base}/up"),
            Body::from("data"),
        ))
        .await
        .unwrap();
    assert_eq!(
        response.body.collect().await.unwrap(),
        b"POST /up Http2 data"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_share_one_connection_concurrently() {
    // Every handler waits for all the others: they complete only if the
    // requests run at the same time.
    let barrier = Arc::new(Barrier::new(10));
    let base = start(move |_request: Request<Body>| {
        let barrier = Arc::clone(&barrier);
        async move {
            barrier.wait().await;
            Response::new(ResponseHead::new(StatusCode::OK), Body::from("ok"))
        }
    })
    .await;
    let client = client();
    let mut tasks = Vec::new();
    for n in 0..10 {
        let client = client.clone();
        let uri = format!("{base}/{n}");
        tasks.push(tokio::spawn(async move {
            let response = client.get(&uri).await.unwrap();
            response.body.collect().await.unwrap()
        }));
    }
    for task in tasks {
        let body = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, b"ok");
    }
}

#[tokio::test]
async fn requests_wait_for_the_concurrency_limit() {
    let mut config = whitetext::h2::Config::default();
    config.max_concurrent_streams = 2;
    let base = start_with(
        Server::builder().http2_config(config),
        |_request: Request<Body>| async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            Response::new(ResponseHead::new(StatusCode::OK), Body::from("ok"))
        },
    )
    .await;
    let client = client();
    // The first request brings the server's settings.
    client.get(&format!("{base}/")).await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let client = client.clone();
        let uri = format!("{base}/");
        tasks.push(tokio::spawn(async move {
            client
                .get(&uri)
                .await
                .unwrap()
                .body
                .collect()
                .await
                .unwrap()
        }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), b"ok");
    }
}

#[tokio::test]
async fn streamed_bodies_both_ways() {
    let base = start(|request: Request<Body>| async move {
        let (_, mut body) = request.into_parts();
        let (mut tx, response) = Body::channel(2);
        tokio::spawn(async move {
            while let Some(data) = body.data().await {
                tx.send_data(data.unwrap()).await.unwrap();
            }
            tx.finish();
        });
        Response::new(ResponseHead::new(StatusCode::OK), response)
    })
    .await;
    let client = client();
    let (mut tx, body) = Body::channel(2);
    let data: Vec<u8> = (0..2_000_000u32).map(|i| (i % 253) as u8).collect();
    let sent = data.clone();
    tokio::spawn(async move {
        for chunk in sent.chunks(10_000) {
            tx.send_data(chunk.to_vec()).await.unwrap();
        }
        tx.finish();
    });
    let response = client
        .request(request(Method::PUT, &format!("{base}/echo"), body))
        .await
        .unwrap();
    let received = response.body.collect().await.unwrap();
    assert!(received == data);
}

#[tokio::test]
async fn dropped_responses_reset_only_their_stream() {
    let base = start(|request: Request<Body>| async move {
        let big = request.head.path.as_ref().unwrap().path() == "/big";
        let body = if big {
            Body::from(vec![0u8; 5_000_000])
        } else {
            Body::from("small")
        };
        Response::new(ResponseHead::new(StatusCode::OK), body)
    })
    .await;
    let client = client();
    let mut response = client.get(&format!("{base}/big")).await.unwrap();
    response.body.data().await.unwrap().unwrap();
    drop(response);
    let response = client.get(&format!("{base}/small")).await.unwrap();
    assert_eq!(response.body.collect().await.unwrap(), b"small");
}

#[tokio::test]
async fn idle_connections_are_replaced() {
    let base = start_with(
        Server::builder().keep_alive_timeout(Some(Duration::from_millis(100))),
        echo,
    )
    .await;
    let client = client();
    for _ in 0..3 {
        let response = client.get(&format!("{base}/again")).await.unwrap();
        assert_eq!(response.body.collect().await.unwrap(), b"GET /again Http2 ");
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

#[tokio::test]
async fn refused_requests_are_sent_again() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        // The first connection refuses everything with GOAWAY.
        let (mut io, _) = listener.accept().await.unwrap();
        let mut conn = whitetext::h2::Connection::server(whitetext::h2::Config::default());
        conn.go_away().unwrap();
        let mut buf = vec![0; 4096];
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let n = io.read(&mut buf).await.unwrap();
        let _ = conn.recv(&buf[..n]);
        io.write_all(conn.pending_transmit()).await.unwrap();
        // The second is served.
        let (io2, _) = listener.accept().await.unwrap();
        let config = Server::builder().config();
        let _ = whitetext::server::serve_connection(io2, &echo, &config).await;
        drop(io);
    });
    let response = client()
        .request(request(
            Method::POST,
            &format!("http://{addr}/r"),
            Body::from("x"),
        ))
        .await
        .unwrap();
    assert_eq!(response.body.collect().await.unwrap(), b"POST /r Http2 x");
}

#[tokio::test]
async fn http1_only_servers_fail_cleanly() {
    let base = start_with(Server::builder().http2(false), echo).await;
    let result = tokio::time::timeout(Duration::from_secs(10), client().get(&format!("{base}/")))
        .await
        .expect("the request hung");
    let error = result.expect_err("an HTTP/1.1 server cannot answer");
    assert!(
        matches!(
            error.kind(),
            ErrorKind::Http2(_) | ErrorKind::ConnectionClosed | ErrorKind::Io(_)
        ),
        "{error:?}"
    );
}

/// Accepts connections on a new listener and runs `script` on the first,
/// then serves the next ones with `echo` in HTTP/2; returns the base URI
/// and the count of accepted connections.
async fn scripted<F, Fut>(script: F) -> (String, Arc<std::sync::atomic::AtomicUsize>)
where
    F: FnOnce(tokio::net::TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        let (io, _) = listener.accept().await.unwrap();
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        tokio::spawn(script(io));
        loop {
            let (io, _) = listener.accept().await.unwrap();
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let config = Server::builder().config();
                let _ = whitetext::server::serve_connection(io, &echo, &config).await;
            });
        }
    });
    (format!("http://{addr}"), accepted)
}

/// A scripted HTTP/2 server connection.
struct Raw {
    io: tokio::net::TcpStream,
    conn: whitetext::h2::Connection,
}

impl Raw {
    fn new(io: tokio::net::TcpStream, config: whitetext::h2::Config) -> Self {
        Self {
            io,
            conn: whitetext::h2::Connection::server(config),
        }
    }

    async fn flush(&mut self) {
        use tokio::io::AsyncWriteExt;
        let out = self.conn.pending_transmit().to_vec();
        self.io.write_all(&out).await.unwrap();
        self.conn.consume_transmit(out.len());
    }

    /// Closes as a server should: stops writing, then reads until the
    /// client closes too. Dropping the socket instead would answer the
    /// client's late frames with a reset, and on some platforms (Windows)
    /// a reset discards what the client received but has not read yet.
    async fn linger(mut self) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = self.io.shutdown().await;
        let mut buf = vec![0; 16 * 1024];
        let drain = async { while matches!(self.io.read(&mut buf).await, Ok(n) if n > 0) {} };
        let _ = tokio::time::timeout(Duration::from_secs(5), drain).await;
    }

    /// The next request's stream; `None` at the end of input.
    async fn request(&mut self) -> Option<whitetext::h2::frame::StreamId> {
        use tokio::io::AsyncReadExt;
        loop {
            while let Some(event) = self.conn.poll_event() {
                if let whitetext::h2::Event::Request { stream_id, .. } = event {
                    return Some(stream_id);
                }
            }
            self.flush().await;
            let mut buf = vec![0; 16 * 1024];
            let n = self.io.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                return None;
            }
            self.conn.recv(&buf[..n]).ok()?;
        }
    }
}

async fn complete_response_then_close(goaway: bool, keep_open: bool) {
    let (base, _) = scripted(move |io| async move {
        let mut raw = Raw::new(io, whitetext::h2::Config::default());
        let id = raw.request().await.unwrap();
        let head = ResponseHead::new(StatusCode::OK);
        raw.conn.send_response(id, &head, false).unwrap();
        for _ in 0..8 {
            raw.conn.send_data(id, &[7; 8000], false).unwrap();
        }
        raw.conn.send_data(id, &[], true).unwrap();
        if goaway {
            raw.conn.go_away().unwrap();
        }
        raw.flush().await;
        if keep_open {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        raw.linger().await;
    })
    .await;
    let response = client().get(&format!("{base}/")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(response.body.collect().await.unwrap().len(), 64_000);
}

#[tokio::test]
async fn complete_responses_survive_the_connection_end() {
    complete_response_then_close(true, false).await;
    complete_response_then_close(false, false).await;
    complete_response_then_close(true, true).await;
}

#[tokio::test]
async fn failed_request_bodies_let_the_connection_go_idle() {
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
    let (base, _) = scripted(move |io| async move {
        let mut raw = Raw::new(io, whitetext::h2::Config::default());
        raw.request().await.unwrap();
        // The client resets the stream, then closes when idle.
        while raw.request().await.is_some() {}
        let _ = closed_tx.send(());
    })
    .await;
    let client = Client::builder()
        .http2_prior_knowledge(true)
        .idle_timeout(Duration::from_millis(100))
        .build();
    let (mut tx, body) = Body::channel(1);
    tx.send_data("start").await.unwrap();
    let request = request(Method::POST, &format!("{base}/"), body);
    let pending = tokio::spawn(async move { client.request(request).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(tx);
    let result = pending.await.unwrap();
    assert!(matches!(
        result.unwrap_err().kind(),
        ErrorKind::BodyIncomplete
    ));
    tokio::time::timeout(Duration::from_secs(3), closed_rx)
        .await
        .expect("the client kept the connection")
        .unwrap();
}

#[tokio::test]
async fn queued_requests_move_on_at_goaway() {
    let (base, accepted) = scripted(move |io| async move {
        let mut config = whitetext::h2::Config::default();
        config.max_concurrent_streams = 1;
        let mut raw = Raw::new(io, config);
        let id = raw.request().await.unwrap();
        raw.conn
            .send_response(id, &ResponseHead::new(StatusCode::OK), false)
            .unwrap();
        raw.flush().await;
        // Requests queue up behind the never-ending stream.
        tokio::time::sleep(Duration::from_millis(300)).await;
        raw.conn.go_away().unwrap();
        raw.flush().await;
        tokio::time::sleep(Duration::from_secs(10)).await;
    })
    .await;
    let client = client();
    let first = client.get(&format!("{base}/first")).await.unwrap();
    let mut tasks = Vec::new();
    for n in 0..100 {
        let client = client.clone();
        let uri = format!("{base}/{n}");
        tasks.push(tokio::spawn(async move {
            client
                .get(&uri)
                .await
                .unwrap()
                .body
                .collect()
                .await
                .unwrap()
        }));
    }
    for (n, task) in tasks.into_iter().enumerate() {
        let body = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("a queued request hung")
            .unwrap();
        assert_eq!(body, format!("GET /{n} Http2 ").as_bytes());
    }
    drop(first);
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn first_requests_share_one_connection() {
    let (base, accepted) = scripted(|io| async move {
        let config = Server::builder().config();
        let _ = whitetext::server::serve_connection(io, &echo, &config).await;
    })
    .await;
    let client = client();
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let client = client.clone();
        let uri = format!("{base}/");
        tasks.push(tokio::spawn(async move { client.get(&uri).await.unwrap() }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
}
