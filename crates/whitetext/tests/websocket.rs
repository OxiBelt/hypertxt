//! WebSocket connections (RFC 6455) between the high-level client and
//! server, over HTTP/1.1 and `h2c` (RFC 8441), and against raw TCP peers.

#![cfg(all(feature = "h1", feature = "ws"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use whitetext::client::Client;
use whitetext::server::{Server, Service};
use whitetext::websocket::{Accept, CloseCode, Config, Event, Message, Options, WebSocket};
use whitetext::ws::handshake::HandshakeError;
use whitetext::{
    Body, ErrorKind, Method, Request, RequestHead, Response, ResponseHead, StatusCode, Uri,
};

const LIMIT: Duration = Duration::from_secs(10);

async fn start_with(builder: whitetext::server::Builder, service: impl Service) -> String {
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    format!("{addr}")
}

async fn start(service: impl Service) -> String {
    start_with(Server::builder(), service).await
}

/// Accepts WebSockets on `/echo`, choosing the last subprotocol offered,
/// and sends every message back until the client closes. A text message
/// `close` makes the server close with 4000, and `protocol` asks for the
/// subprotocol. Other requests get 404.
async fn echo(request: Request<Body>) -> Response<Body> {
    let path = request.head.path.as_ref().map(|p| p.path().to_owned());
    if path.as_deref() != Some("/echo") || !Accept::is_websocket(&request.head) {
        return Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty());
    }
    let accept = match Accept::read(request) {
        Ok(accept) => accept.config(small()),
        Err(refusal) => return refusal,
    };
    let protocol = accept.protocols().last().map(String::from);
    let (response, upgrade) = accept.accept(protocol.as_deref()).unwrap();
    tokio::spawn(async move {
        let mut socket = upgrade.await.unwrap();
        while let Some(Ok(event)) = socket.recv().await {
            match event {
                Event::Message(Message::Text(text)) if text == "close" => {
                    socket
                        .close(Some((CloseCode::new(4000), "bye")))
                        .await
                        .unwrap();
                }
                Event::Message(Message::Text(text)) if text == "protocol" => {
                    let text = socket.protocol().unwrap_or("none").to_owned();
                    socket.send_text(text).await.unwrap();
                }
                Event::Message(message) => {
                    if socket.send(message).await.is_err() {
                        return;
                    }
                }
                _ => {}
            }
        }
    });
    response
}

/// The server's limits: messages of at most 64 octets.
fn small() -> Config {
    let mut config = Config::default();
    config.max_message_size = 64;
    config
}

#[cfg(feature = "extended-connect")]
fn h2c_client() -> Client {
    Client::builder().http2_prior_knowledge(true).build()
}

async fn next(socket: &mut WebSocket) -> Event {
    tokio::time::timeout(LIMIT, socket.recv())
        .await
        .expect("an event in time")
        .expect("an event")
        .expect("no error")
}

/// Sends text and binary messages and a ping, then closes.
async fn exchange(mut socket: WebSocket) {
    socket.send_text("hello").await.unwrap();
    assert_eq!(
        next(&mut socket).await,
        Event::Message(Message::Text("hello".into()))
    );
    socket.send_binary(vec![0, 1, 2, 255]).await.unwrap();
    assert_eq!(
        next(&mut socket).await,
        Event::Message(Message::Binary(vec![0, 1, 2, 255]))
    );
    socket.ping(b"are you there".to_vec()).await.unwrap();
    assert_eq!(
        next(&mut socket).await,
        Event::Pong(b"are you there".to_vec())
    );
    socket
        .close(Some((CloseCode::NORMAL, "done")))
        .await
        .unwrap();
    // The answer echoes the code (§5.5.1).
    assert_eq!(
        next(&mut socket).await,
        Event::Close {
            code: CloseCode::NORMAL,
            reason: String::new()
        }
    );
    assert!(socket.recv().await.is_none());
    // Nothing more can be sent.
    let error = socket.send_text("late").await.unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::WebSocketSend(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn http1_messages_both_ways() {
    let addr = start(echo).await;
    let socket = Client::new()
        .websocket(&format!("ws://{addr}/echo"))
        .await
        .unwrap();
    assert_eq!(socket.protocol(), None);
    exchange(socket).await;
}

#[tokio::test]
async fn http_uris_work_too() {
    let addr = start(echo).await;
    let socket = Client::new()
        .websocket(&format!("http://{addr}/echo"))
        .await
        .unwrap();
    exchange(socket).await;
}

#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn h2c_messages_both_ways() {
    let addr = start_with(Server::builder().extended_connect(true), echo).await;
    let client = h2c_client();
    let socket = client
        .websocket(&format!("ws://{addr}/echo"))
        .await
        .unwrap();
    exchange(socket).await;
    // Two at once on the same connection.
    let a = client
        .websocket(&format!("ws://{addr}/echo"))
        .await
        .unwrap();
    let b = client
        .websocket(&format!("ws://{addr}/echo"))
        .await
        .unwrap();
    tokio::join!(exchange(a), exchange(b));
}

#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn h2c_needs_the_server_to_enable_it() {
    let addr = start(echo).await;
    let error = h2c_client()
        .websocket(&format!("ws://{addr}/echo"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.kind(),
            ErrorKind::Http2Send(whitetext::h2::SendError::ExtendedConnectDisabled)
        ),
        "{error:?}"
    );
}

async fn subprotocols(client: Client, addr: &str) {
    let uri = Uri::from_bytes(format!("ws://{addr}/echo").as_bytes()).unwrap();
    let head = RequestHead::from_uri(Method::GET, uri);
    let options = Options::default().protocols(["chat", "superchat"]);
    let (mut socket, response) = client.websocket_with(head, options).await.unwrap();
    assert_eq!(socket.protocol(), Some("superchat"));
    assert_eq!(
        response.headers.get("sec-websocket-protocol").unwrap(),
        "superchat"
    );
    socket.send_text("protocol").await.unwrap();
    assert_eq!(
        next(&mut socket).await,
        Event::Message(Message::Text("superchat".into()))
    );
}

#[tokio::test]
async fn http1_subprotocols() {
    let addr = start(echo).await;
    subprotocols(Client::new(), &addr).await;
}

#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn h2c_subprotocols() {
    let addr = start_with(Server::builder().extended_connect(true), echo).await;
    subprotocols(h2c_client(), &addr).await;
}

#[tokio::test]
async fn refusals_fail_the_handshake() {
    let addr = start(echo).await;
    let error = Client::new()
        .websocket(&format!("ws://{addr}/elsewhere"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.kind(),
            ErrorKind::WebSocketHandshake(HandshakeError::Status(StatusCode::NOT_FOUND))
        ),
        "{error:?}"
    );
    let error = Client::new()
        .websocket(&format!("wss://{addr}/echo"))
        .await
        .unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::UnsupportedScheme));
}

async fn server_closes(client: Client, addr: &str) {
    let mut socket = client
        .websocket(&format!("ws://{addr}/echo"))
        .await
        .unwrap();
    socket.send_text("close").await.unwrap();
    assert_eq!(
        next(&mut socket).await,
        Event::Close {
            code: CloseCode::new(4000),
            reason: "bye".into()
        }
    );
    assert!(socket.recv().await.is_none());
}

#[tokio::test]
async fn http1_server_closes() {
    let addr = start(echo).await;
    server_closes(Client::new(), &addr).await;
}

#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn h2c_server_closes() {
    let addr = start_with(Server::builder().extended_connect(true), echo).await;
    server_closes(h2c_client(), &addr).await;
}

#[tokio::test]
async fn too_big_messages_fail_the_connection() {
    let addr = start(echo).await;
    let mut socket = Client::new()
        .websocket(&format!("ws://{addr}/echo"))
        .await
        .unwrap();
    socket.send_binary(vec![7; 64]).await.unwrap();
    assert_eq!(
        next(&mut socket).await,
        Event::Message(Message::Binary(vec![7; 64]))
    );
    socket.send_binary(vec![7; 65]).await.unwrap();
    match next(&mut socket).await {
        Event::Close { code, .. } => assert_eq!(code, CloseCode::MESSAGE_TOO_BIG),
        event => panic!("{event:?}"),
    }
    assert!(socket.recv().await.is_none());
}

#[tokio::test]
async fn vanishing_peers_are_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut output = accept_raw(&mut stream).await;
        output.extend_from_slice(&[0x81, 2, b'h', b'i']);
        stream.write_all(&output).await.unwrap();
        // Gone without a close frame, closing gracefully so that no reset
        // drops the frame (Windows).
        stream.shutdown().await.unwrap();
        let _ = stream.read_to_end(&mut Vec::new()).await;
    });
    let mut socket = Client::new()
        .websocket(&format!("ws://{addr}/"))
        .await
        .unwrap();
    assert_eq!(
        next(&mut socket).await,
        Event::Message(Message::Text("hi".into()))
    );
    let error = tokio::time::timeout(LIMIT, socket.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::ConnectionClosed),
        "{error:?}"
    );
    assert!(socket.recv().await.is_none());
}

#[tokio::test]
async fn dropping_the_client_closes_normally() {
    let (tx, mut rx) = mpsc::channel(1);
    let service = move |request: Request<Body>| {
        let tx = tx.clone();
        async move {
            let (response, upgrade) = Accept::read(request).unwrap().accept(None).unwrap();
            tokio::spawn(async move {
                let mut socket = upgrade.await.unwrap();
                while let Some(event) = socket.recv().await {
                    tx.send(event.unwrap()).await.unwrap();
                }
            });
            response
        }
    };
    let addr = start(service).await;
    let socket = Client::new()
        .websocket(&format!("ws://{addr}/"))
        .await
        .unwrap();
    socket.send_text("last").await.unwrap();
    drop(socket);
    let message = tokio::time::timeout(LIMIT, rx.recv()).await.unwrap();
    assert_eq!(message, Some(Event::Message(Message::Text("last".into()))));
    let close = tokio::time::timeout(LIMIT, rx.recv()).await.unwrap();
    assert_eq!(
        close,
        Some(Event::Close {
            code: CloseCode::NORMAL,
            reason: String::new()
        })
    );
}

#[tokio::test]
async fn split_halves() {
    let addr = start(echo).await;
    let socket = Client::new()
        .websocket(&format!("ws://{addr}/echo"))
        .await
        .unwrap();
    let (sender, mut receiver) = socket.split();
    let writer = tokio::spawn(async move {
        for i in 0..100 {
            sender.send_text(format!("{i}")).await.unwrap();
        }
        sender
    });
    for i in 0..100 {
        let event = tokio::time::timeout(LIMIT, receiver.recv()).await.unwrap();
        assert_eq!(
            event.unwrap().unwrap(),
            Event::Message(Message::Text(format!("{i}")))
        );
    }
    let sender = writer.await.unwrap();
    sender.close(None).await.unwrap();
    let event = tokio::time::timeout(LIMIT, receiver.recv()).await.unwrap();
    assert!(matches!(event, Some(Ok(Event::Close { .. }))), "{event:?}");
}

/// A raw client's handshake for `path`, with frames right behind it.
fn raw_handshake(addr: &str, version: &str) -> Vec<u8> {
    format!(
        "GET /echo HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: {version}\r\n\r\n"
    )
    .into_bytes()
}

/// A masked text frame.
fn masked_text(text: &str) -> Vec<u8> {
    let key = [1, 2, 3, 4];
    let mut frame = vec![0x81, 0x80 | u8::try_from(text.len()).unwrap()];
    frame.extend_from_slice(&key);
    frame.extend(text.bytes().enumerate().map(|(i, b)| b ^ key[i % 4]));
    frame
}

async fn read_until(stream: &mut TcpStream, end: &[u8]) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = [0; 1024];
    while !got.windows(end.len()).any(|w| w == end) {
        let n = tokio::time::timeout(LIMIT, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "closed after {:?}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
    }
    got
}

#[tokio::test]
async fn frames_right_behind_the_handshake() {
    let addr = start(echo).await;
    let mut stream = TcpStream::connect(&addr).await.unwrap();
    let mut input = raw_handshake(&addr, "13");
    input.extend(masked_text("early"));
    stream.write_all(&input).await.unwrap();
    let got = read_until(&mut stream, b"early").await;
    let text = String::from_utf8_lossy(&got);
    assert!(text.starts_with("HTTP/1.1 101 "), "{text}");
    // RFC 6455 §1.3's example key.
    assert!(
        text.contains("sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"),
        "{text}"
    );
    assert!(got.ends_with(&[0x81, 5, b'e', b'a', b'r', b'l', b'y']));
}

#[tokio::test]
async fn other_versions_get_426() {
    let addr = start(echo).await;
    let mut stream = TcpStream::connect(&addr).await.unwrap();
    stream.write_all(&raw_handshake(&addr, "8")).await.unwrap();
    let got = read_until(&mut stream, b"\r\n\r\n").await;
    let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
    assert!(text.starts_with("http/1.1 426 "), "{text}");
    assert!(text.contains("sec-websocket-version: 13\r\n"), "{text}");
}

#[tokio::test]
async fn bad_accept_keys_fail_the_client() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_until(&mut stream, b"\r\n\r\n").await;
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                  Connection: Upgrade\r\nSec-WebSocket-Accept: wrong=\r\n\r\n",
            )
            .await
            .unwrap();
    });
    let error = Client::new()
        .websocket(&format!("ws://{addr}/"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.kind(),
            ErrorKind::WebSocketHandshake(HandshakeError::InvalidAccept)
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn applications_that_do_not_read_hold_the_peer_back() {
    let (keep_tx, mut keep_rx) = mpsc::channel(1);
    let service = move |request: Request<Body>| {
        let keep_tx = keep_tx.clone();
        async move {
            let (response, upgrade) = Accept::read(request).unwrap().accept(None).unwrap();
            tokio::spawn(async move {
                // Holds the connection without reading it.
                keep_tx.send(upgrade.await.unwrap()).await.unwrap();
            });
            response
        }
    };
    let addr = start(service).await;
    let socket = Client::new()
        .websocket(&format!("ws://{addr}/"))
        .await
        .unwrap();
    let _server_socket = keep_rx.recv().await.unwrap();
    let message = vec![0; 256 * 1024];
    for sent in 0..400 {
        let send = socket.send_binary(message.clone());
        if tokio::time::timeout(Duration::from_secs(1), send)
            .await
            .is_err()
        {
            // The events, the commands and the socket buffers are full.
            assert!(sent > 16, "blocked after {sent} messages");
            return;
        }
    }
    panic!("100 MiB went to a peer that does not read");
}

/// An application that drops its socket while the peer does not read: the
/// task gives up after `CLOSE_TIMEOUT` rather than wait forever.
#[tokio::test(start_paused = true)]
async fn abandoned_connections_end_even_if_the_peer_does_not_read() {
    let service = |request: Request<Body>| async move {
        let (response, upgrade) = Accept::read(request).unwrap().accept(None).unwrap();
        tokio::spawn(async move {
            let socket = upgrade.await.unwrap();
            let message = vec![0; 1 << 20];
            while tokio::time::timeout(Duration::from_secs(1), socket.send_binary(message.clone()))
                .await
                .is_ok_and(|sent| sent.is_ok())
            {}
            // Dropped while the output is backed up.
        });
        response
    };
    // No timers but the WebSocket's, since paused time jumps to them.
    let builder = Server::builder()
        .header_read_timeout(None)
        .keep_alive_timeout(None);
    let addr = start_with(builder, service).await;
    let mut stream = TcpStream::connect(&addr).await.unwrap();
    stream.write_all(&raw_handshake(&addr, "13")).await.unwrap();
    tokio::time::sleep(whitetext::websocket::CLOSE_TIMEOUT * 3).await;
    // Real time again, so that waiting for loopback I/O moves no clock.
    tokio::time::resume();
    // The task gave up: the data ends without the close frame, which
    // queued behind it.
    let mut got = Vec::new();
    let _ = tokio::time::timeout(LIMIT, stream.read_to_end(&mut got))
        .await
        .expect("the task ended");
    let close = [0x88, 2, 0x03, 0xe8];
    assert!(!got.ends_with(&close), "the task waited for the peer");
}

/// Reads a client's handshake from `stream` and returns the 101 response
/// that accepts it.
async fn accept_raw(stream: &mut TcpStream) -> Vec<u8> {
    let head = read_until(stream, b"\r\n\r\n").await;
    let head = String::from_utf8(head).unwrap();
    let key = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("sec-websocket-key")
                .then_some(value.trim())
        })
        .unwrap();
    let accept = whitetext::ws::handshake::accept_key(key.as_bytes());
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    )
    .into_bytes()
}

/// A close behind output that the peer does not read still ends within
/// `CLOSE_TIMEOUT`.
#[tokio::test]
async fn closing_behind_unread_output_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (done_tx, mut done_rx) = mpsc::channel::<()>(1);
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let response = accept_raw(&mut stream).await;
        stream.write_all(&response).await.unwrap();
        // Never reads again, until the test ends.
        done_rx.recv().await;
    });
    let socket = Client::new()
        .websocket(&format!("ws://{addr}/"))
        .await
        .unwrap();
    // From here on only the WebSocket has timers, which paused time
    // jumps to.
    tokio::time::pause();
    let message = vec![0; 1 << 20];
    while tokio::time::timeout(Duration::from_secs(1), socket.send_binary(message.clone()))
        .await
        .is_ok()
    {}
    let (sender, mut socket) = socket.split();
    // A send that waits for room when the close comes fails rather than
    // go out after the close frame.
    let racer = {
        let sender = sender.clone();
        tokio::spawn(async move { sender.send_text("racing").await })
    };
    tokio::task::yield_now().await;
    assert!(!racer.is_finished());
    // Queued behind the messages, which the peer does not read.
    // Paused time makes these limits pass at once if nothing ends.
    let limit = whitetext::websocket::CLOSE_TIMEOUT * 2;
    tokio::time::timeout(limit, sender.close(None))
        .await
        .expect("close does not wait")
        .unwrap();
    let raced = tokio::time::timeout(limit, racer).await.unwrap().unwrap();
    assert!(raced.is_err(), "the racing message was accepted");
    let started = tokio::time::Instant::now();
    let error = tokio::time::timeout(limit, socket.recv())
        .await
        .expect("the deadline ends the connection")
        .unwrap()
        .unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Timeout), "{error:?}");
    assert!(socket.recv().await.is_none());
    // The deadline ended it, to the timer's millisecond.
    let limit = whitetext::websocket::CLOSE_TIMEOUT + Duration::from_millis(10);
    assert!(started.elapsed() <= limit, "{:?}", started.elapsed());
    // Nothing more is sent.
    let error = sender.send_text("late").await.unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::WebSocketSend(_)),
        "{error:?}"
    );
    drop(done_tx);
}
