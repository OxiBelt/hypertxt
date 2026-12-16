//! The high-level server speaking HTTP/2 over cleartext (`h2c`), driven
//! by the low-level `whitetext-h2` client over loopback.

#![cfg(all(feature = "h1", feature = "h2"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use whitetext::h2::frame::StreamId;
use whitetext::h2::{Config, Connection, Event};
use whitetext::server::{Server, Service};
use whitetext::{
    Authority, Body, HeaderMap, HeaderName, HeaderValue, Method, PathAndQuery, Request,
    RequestHead, Response, ResponseHead, Scheme, StatusCode, Version,
};

async fn start_with(builder: whitetext::server::Builder, service: impl Service) -> String {
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    addr.to_string()
}

async fn start(service: impl Service) -> String {
    start_with(Server::builder(), service).await
}

/// Answers with the method, path, version and body of the request, and
/// its `x-echo` trailer if any.
async fn echo(request: Request<Body>) -> Response<Body> {
    let (head, mut body) = request.into_parts();
    let mut data = Vec::new();
    let mut trailer = None;
    while let Some(frame) = body.frame().await {
        match frame.unwrap() {
            whitetext::Frame::Data(d) => data.extend_from_slice(&d),
            whitetext::Frame::Trailers(t) => trailer = t.get("x-echo").cloned(),
        }
    }
    let mut text = format!(
        "{} {} {:?} ",
        head.method,
        head.path.as_ref().map_or("", |p| p.as_str()),
        head.version
    )
    .into_bytes();
    text.extend_from_slice(&data);
    let mut response = ResponseHead::new(StatusCode::OK);
    if let Some(value) = trailer {
        response
            .headers
            .append(HeaderName::from_static("x-echo"), value);
    }
    Response::new(response, Body::from(text))
}

fn head(method: Method, path: &str) -> RequestHead {
    let mut head = RequestHead::new(method, PathAndQuery::from_bytes(path.as_bytes()).unwrap());
    head.scheme = Some(Scheme::HTTP);
    head.authority = Some(Authority::from_bytes(b"localhost").unwrap());
    head
}

/// What a stream received.
#[derive(Debug, Default)]
struct Received {
    status: Option<StatusCode>,
    headers: HeaderMap,
    body: Vec<u8>,
    trailers: HeaderMap,
    done: bool,
    reset: bool,
}

/// A low-level HTTP/2 client over a socket.
struct Peer {
    io: TcpStream,
    conn: Connection,
    streams: BTreeMap<StreamId, Received>,
    goaway: bool,
}

impl Peer {
    async fn connect(addr: &str) -> Self {
        Self::with(
            TcpStream::connect(addr).await.unwrap(),
            Connection::client(Config::default()),
        )
    }

    fn with(io: TcpStream, conn: Connection) -> Self {
        Self {
            io,
            conn,
            streams: BTreeMap::new(),
            goaway: false,
        }
    }

    async fn flush(&mut self) {
        let out = self.conn.pending_transmit().to_vec();
        self.io.write_all(&out).await.unwrap();
        self.conn.consume_transmit(out.len());
    }

    /// Sends, reads and handles events once; false at the end of input.
    async fn turn(&mut self) -> bool {
        self.flush().await;
        let mut buf = vec![0; 32 * 1024];
        let n = tokio::time::timeout(Duration::from_secs(10), self.io.read(&mut buf))
            .await
            .expect("peer timed out")
            .unwrap_or(0);
        if n == 0 {
            return false;
        }
        self.conn.recv(&buf[..n]).unwrap();
        while let Some(event) = self.conn.poll_event() {
            match event {
                Event::Response {
                    stream_id,
                    head,
                    end_stream,
                } => {
                    let r = self.streams.entry(stream_id).or_default();
                    r.status = Some(head.status);
                    r.headers = head.headers;
                    r.done = end_stream;
                }
                Event::Data {
                    stream_id,
                    data,
                    end_stream,
                } => {
                    self.conn.release_capacity(stream_id, data.len());
                    let r = self.streams.entry(stream_id).or_default();
                    r.body.extend_from_slice(&data);
                    r.done |= end_stream;
                }
                Event::Trailers {
                    stream_id,
                    trailers,
                } => {
                    let r = self.streams.entry(stream_id).or_default();
                    r.trailers = trailers;
                    r.done = true;
                }
                Event::Reset { stream_id, .. } => {
                    let r = self.streams.entry(stream_id).or_default();
                    r.reset = true;
                    r.done = true;
                }
                Event::GoAway { .. } => self.goaway = true,
                _ => {}
            }
        }
        true
    }

    /// Runs until every stream in `ids` is done.
    async fn wait(&mut self, ids: &[StreamId]) {
        while !ids
            .iter()
            .all(|id| self.streams.get(id).is_some_and(|r| r.done))
        {
            assert!(self.turn().await, "connection closed early");
        }
    }

    async fn send(&mut self, head: &RequestHead, body: &[u8]) -> StreamId {
        let id = self.conn.send_request(head, body.is_empty()).unwrap();
        let mut sent = 0;
        while !body.is_empty() && sent < body.len() {
            sent += self.conn.send_data(id, &body[sent..], true).unwrap();
            if sent < body.len() {
                assert!(self.turn().await);
            }
        }
        id
    }
}

#[tokio::test]
async fn prior_knowledge_requests() {
    let addr = start(echo).await;
    let mut peer = Peer::connect(&addr).await;
    let get = peer.send(&head(Method::GET, "/hello?x=1"), b"").await;
    let post = peer.send(&head(Method::POST, "/up"), b"payload").await;
    peer.wait(&[get, post]).await;
    let r = &peer.streams[&get];
    assert_eq!(r.status, Some(StatusCode::OK));
    assert_eq!(r.body, b"GET /hello?x=1 Http2 ");
    assert_eq!(r.headers.get("content-length").unwrap(), "21");
    assert!(r.headers.contains(HeaderName::DATE));
    assert_eq!(peer.streams[&post].body, b"POST /up Http2 payload");
}

#[tokio::test]
async fn requests_are_multiplexed() {
    let addr = start(|request: Request<Body>| async move {
        // Each answer waits for the request after it, so they can only
        // complete if they run at the same time.
        let n: u64 = request.head.path.as_ref().unwrap().path()[1..]
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200 - n * 10)).await;
        Response::new(ResponseHead::new(StatusCode::OK), Body::from(n.to_string()))
    })
    .await;
    let mut peer = Peer::connect(&addr).await;
    let mut ids = Vec::new();
    for n in 0..10 {
        ids.push(peer.send(&head(Method::GET, &format!("/{n}")), b"").await);
    }
    let started = std::time::Instant::now();
    peer.wait(&ids).await;
    assert!(started.elapsed() < Duration::from_millis(1500));
    for (n, id) in ids.iter().enumerate() {
        assert_eq!(peer.streams[id].body, n.to_string().as_bytes());
    }
}

#[tokio::test]
async fn large_bodies_follow_flow_control() {
    let addr = start(|request: Request<Body>| async move {
        // Streams the request body back as it arrives.
        let (_, mut body) = request.into_parts();
        let (mut tx, response) = Body::channel(2);
        tokio::spawn(async move {
            while let Some(data) = body.data().await {
                tx.send_data(data.unwrap()).await.unwrap();
            }
            let mut trailers = HeaderMap::new();
            trailers.append(
                HeaderName::from_static("x-done"),
                HeaderValue::from_static("yes"),
            );
            tx.send_trailers(trailers).await.unwrap();
        });
        Response::new(ResponseHead::new(StatusCode::OK), response)
    })
    .await;
    let mut peer = Peer::connect(&addr).await;
    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    let id = peer.send(&head(Method::PUT, "/big"), &data).await;
    peer.wait(&[id]).await;
    let r = &peer.streams[&id];
    assert_eq!(r.body.len(), data.len());
    assert!(r.body == data);
    assert_eq!(r.trailers.get("x-done").unwrap(), "yes");
    assert!(!r.headers.contains(HeaderName::CONTENT_LENGTH));
}

#[tokio::test]
async fn head_and_no_content_responses() {
    let addr = start(|request: Request<Body>| async move {
        let status = if request.head.method == Method::HEAD {
            StatusCode::OK
        } else {
            StatusCode::NO_CONTENT
        };
        Response::new(ResponseHead::new(status), Body::from("ignored"))
    })
    .await;
    let mut peer = Peer::connect(&addr).await;
    let a = peer.send(&head(Method::HEAD, "/"), b"").await;
    let b = peer.send(&head(Method::DELETE, "/"), b"").await;
    peer.wait(&[a, b]).await;
    assert_eq!(peer.streams[&a].status, Some(StatusCode::OK));
    assert!(peer.streams[&a].body.is_empty());
    assert_eq!(peer.streams[&b].status, Some(StatusCode::NO_CONTENT));
    assert!(peer.streams[&b].body.is_empty());
}

#[tokio::test]
async fn invalid_service_responses_become_500() {
    let addr = start(|_request: Request<Body>| async move {
        Response::new(ResponseHead::new(StatusCode::CONTINUE), Body::empty())
    })
    .await;
    let mut peer = Peer::connect(&addr).await;
    let id = peer.send(&head(Method::GET, "/"), b"").await;
    peer.wait(&[id]).await;
    assert_eq!(
        peer.streams[&id].status,
        Some(StatusCode::INTERNAL_SERVER_ERROR)
    );

    // A content-length that the body cannot match (RFC 9113 §8.1.1).
    let addr = start(|_request: Request<Body>| async move {
        let mut head = ResponseHead::new(StatusCode::OK);
        head.headers
            .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_static("10"));
        Response::new(head, Body::from("abc"))
    })
    .await;
    let mut peer = Peer::connect(&addr).await;
    let id = peer.send(&head(Method::GET, "/"), b"").await;
    peer.wait(&[id]).await;
    assert_eq!(
        peer.streams[&id].status,
        Some(StatusCode::INTERNAL_SERVER_ERROR)
    );
}

#[tokio::test]
async fn failing_bodies_reset_the_stream() {
    let addr = start(|_request: Request<Body>| async move {
        let (tx, body) = Body::channel(1);
        tokio::spawn(async move {
            let mut tx = tx;
            tx.send_data("partial").await.unwrap();
            drop(tx);
        });
        Response::new(ResponseHead::new(StatusCode::OK), body)
    })
    .await;
    let mut peer = Peer::connect(&addr).await;
    let id = peer.send(&head(Method::GET, "/"), b"").await;
    peer.wait(&[id]).await;
    assert!(peer.streams[&id].reset);
    // The connection still serves other requests.
    let next = peer.send(&head(Method::GET, "/"), b"").await;
    peer.wait(&[next]).await;
}

/// Sends an HTTP/1.1 request and returns the socket and the response head
/// with what followed it.
async fn h1_request(addr: &str, request: &str) -> (TcpStream, String, Vec<u8>) {
    let mut io = TcpStream::connect(addr).await.unwrap();
    io.write_all(request.as_bytes()).await.unwrap();
    let mut input = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), io.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0, "closed: {:?}", String::from_utf8_lossy(&input));
        input.extend_from_slice(&buf[..n]);
        if let Some(at) = input.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = input.split_off(at + 4);
            return (io, String::from_utf8(input).unwrap(), rest);
        }
    }
}

#[tokio::test]
async fn upgrade_from_http1() {
    let addr = start(echo).await;
    let config = Config::default();
    let request = format!(
        "GET /up HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade, HTTP2-Settings\r\n\
         Upgrade: h2c\r\nHTTP2-Settings: {}\r\n\r\n",
        config.upgrade_settings()
    );
    let (io, head101, rest) = h1_request(&addr, &request).await;
    assert!(head101.starts_with("HTTP/1.1 101 "), "{head101}");
    assert!(head101.to_ascii_lowercase().contains("upgrade: h2c"));
    let mut upgrade = head(Method::GET, "/up");
    upgrade.version = Version::Http11;
    let mut peer = Peer::with(io, Connection::client_upgraded(config, &upgrade));
    peer.conn.recv(&rest).unwrap();
    let one = StreamId::new(1).unwrap();
    peer.wait(&[one]).await;
    assert_eq!(peer.streams[&one].body, b"GET /up Http2 ");
    // The connection goes on in HTTP/2.
    let next = peer.send(&head(Method::POST, "/next"), b"x").await;
    peer.wait(&[next]).await;
    assert_eq!(peer.streams[&next].body, b"POST /next Http2 x");
}

#[tokio::test]
async fn upgrades_with_content_stay_in_http1() {
    let addr = start(echo).await;
    let request = format!(
        "POST /up HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade, HTTP2-Settings\r\n\
         Upgrade: h2c\r\nHTTP2-Settings: {}\r\nContent-Length: 4\r\n\r\nbody",
        Config::default().upgrade_settings()
    );
    let (mut io, head, mut rest) = h1_request(&addr, &request).await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    // The body may arrive after the head, in another read.
    let expected = b"POST /up Http11 body";
    let mut buf = [0; 4096];
    while rest.len() < expected.len() {
        let n = tokio::time::timeout(Duration::from_secs(5), io.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0, "closed: {:?}", String::from_utf8_lossy(&rest));
        rest.extend_from_slice(&buf[..n]);
    }
    assert!(
        rest.starts_with(expected),
        "{:?}",
        String::from_utf8_lossy(&rest)
    );
}

#[tokio::test]
async fn http2_can_be_turned_off() {
    let addr = start_with(Server::builder().http2(false), echo).await;
    let mut io = TcpStream::connect(&addr).await.unwrap();
    io.write_all(whitetext::h2::frame::PREFACE).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), io.read_to_end(&mut response)).await;
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 "), "{text:?}");

    let request = format!(
        "GET /up HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade, HTTP2-Settings\r\n\
         Upgrade: h2c\r\nHTTP2-Settings: {}\r\n\r\n",
        Config::default().upgrade_settings()
    );
    let (_io, head, _) = h1_request(&addr, &request).await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
}

#[tokio::test]
async fn idle_connections_are_closed() {
    let builder = Server::builder().keep_alive_timeout(Some(Duration::from_millis(200)));
    let addr = start_with(builder, echo).await;
    let mut peer = Peer::connect(&addr).await;
    let id = peer.send(&head(Method::GET, "/"), b"").await;
    peer.wait(&[id]).await;
    while peer.turn().await {}
    assert!(peer.goaway);
}

#[tokio::test]
async fn protocol_errors_close_the_connection() {
    let addr = start(echo).await;
    let mut io = TcpStream::connect(&addr).await.unwrap();
    io.write_all(whitetext::h2::frame::PREFACE).await.unwrap();
    // A DATA frame as the first frame instead of SETTINGS.
    io.write_all(&[0, 0, 1, 0, 0, 0, 0, 0, 1, b'x'])
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), io.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    // The server's SETTINGS, then GOAWAY (type 7).
    assert!(
        response
            .windows(4)
            .any(|w| w[3] == 7 && w[0..3] == [0, 0, 8])
    );
}

#[tokio::test]
async fn unread_request_bodies_are_stopped() {
    let addr = start(|_request: Request<Body>| async move {
        Response::new(ResponseHead::new(StatusCode::OK), Body::from("early"))
    })
    .await;
    let mut peer = Peer::connect(&addr).await;
    let id = peer
        .conn
        .send_request(&head(Method::POST, "/"), false)
        .unwrap();
    // More than the stream window: the rest cannot be sent until the
    // server reads, which it never does.
    let data = vec![0; 200_000];
    let mut sent = peer.conn.send_data(id, &data, true).unwrap();
    while !peer.streams.get(&id).is_some_and(|r| r.done) {
        assert!(peer.turn().await);
        if let Ok(n) = peer.conn.send_data(id, &data[sent..], true) {
            sent += n;
        }
    }
    let r = &peer.streams[&id];
    assert_eq!(r.body, b"early");
    assert!(sent < data.len());
    // The connection still serves other requests.
    let next = peer.send(&head(Method::GET, "/"), b"").await;
    peer.wait(&[next]).await;
}

#[tokio::test]
async fn cancelled_requests_drop_their_handler() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let addr = start(move |request: Request<Body>| {
        let tx = tx.clone();
        async move {
            if request.head.path.as_ref().unwrap().path() == "/slow" {
                struct Guard(tokio::sync::mpsc::UnboundedSender<()>);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        let _ = self.0.send(());
                    }
                }
                // Reports the drop of the handler through the channel.
                let _guard = Guard(tx);
                std::future::pending::<()>().await;
            }
            Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
        }
    })
    .await;
    let mut peer = Peer::connect(&addr).await;
    let slow = peer.send(&head(Method::GET, "/slow"), b"").await;
    let fast = peer.send(&head(Method::GET, "/fast"), b"").await;
    peer.wait(&[fast]).await;
    peer.conn
        .reset_stream(slow, whitetext::h2::frame::ErrorCode::CANCEL)
        .unwrap();
    peer.flush().await;
    let dropped = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
    assert!(matches!(dropped, Ok(Some(()))), "{dropped:?}");
}

#[tokio::test]
async fn bodies_dropped_elsewhere_stop_the_request() {
    let addr = start(|request: Request<Body>| async move {
        let (_, body) = request.into_parts();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(body);
        });
        Response::new(ResponseHead::new(StatusCode::OK), Body::from("early"))
    })
    .await;
    let mut peer = Peer::connect(&addr).await;
    let id = peer
        .conn
        .send_request(&head(Method::POST, "/"), false)
        .unwrap();
    peer.conn.send_data(id, b"some", false).unwrap();
    // The response ends, then the request is reset once its body is gone.
    while !peer.streams.get(&id).is_some_and(|r| r.reset) {
        assert!(peer.turn().await, "connection closed early");
    }
    assert_eq!(peer.streams[&id].body, b"early");
}
