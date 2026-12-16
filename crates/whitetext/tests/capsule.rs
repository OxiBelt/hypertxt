//! Capsule Protocol tunnels (RFC 9297) between the high-level client and
//! server, over HTTP/1.1 `Upgrade` and `h2c` extended `CONNECT`, and
//! against raw TCP peers.

#![cfg(all(feature = "h1", feature = "capsule"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use whitetext::capsule::{Accept, Capsule, CapsuleError, Config, DATAGRAM, Event, Tunnel};
use whitetext::client::Client;
use whitetext::server::{Server, Service};
use whitetext::{
    Body, ErrorKind, HeaderName, Method, Request, RequestHead, Response, ResponseHead, StatusCode,
    Uri,
};

const LIMIT: Duration = Duration::from_secs(10);
const TOKEN: &str = "example-echo";

async fn start_with(builder: whitetext::server::Builder, service: impl Service) -> String {
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    format!("{addr}")
}

async fn start(service: impl Service) -> String {
    start_with(Server::builder(), service).await
}

/// Accepts tunnels of [`TOKEN`] on `/echo` and sends every capsule back
/// until the client ends its stream, then ends its own. A skipped capsule
/// is answered with a capsule of type 0x99 holding its length. Other
/// paths get 404.
async fn echo(request: Request<Body>) -> Response<Body> {
    let path = request.head.path.as_ref().map(|p| p.path().to_owned());
    if path.as_deref() != Some("/echo") {
        return Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty());
    }
    let accept = match Accept::read(request, TOKEN) {
        Ok(accept) => accept.config(Config::default().max_value_len(64)),
        Err(refusal) => return refusal,
    };
    let (response, upgrade) = accept.accept();
    tokio::spawn(async move {
        let mut tunnel = upgrade.await.unwrap();
        while let Some(Ok(event)) = tunnel.recv().await {
            let capsule = match event {
                Event::Capsule(capsule) => capsule,
                Event::Skipped { length, .. } => {
                    Capsule::new(0x99, length.to_string().into_bytes())
                }
            };
            if tunnel.send(&capsule).await.is_err() {
                return;
            }
        }
        tunnel.finish().await.unwrap();
    });
    response
}

fn head(addr: &str, path: &str) -> RequestHead {
    let uri = Uri::from_bytes(format!("http://{addr}{path}").as_bytes()).unwrap();
    RequestHead::from_uri(Method::GET, uri)
}

async fn open(client: &Client, addr: &str) -> (Tunnel, ResponseHead) {
    tokio::time::timeout(
        LIMIT,
        client.open_tunnel(head(addr, "/echo"), TOKEN, Config::default()),
    )
    .await
    .unwrap()
    .unwrap()
}

async fn recv(tunnel: &mut Tunnel) -> Option<Event> {
    tokio::time::timeout(LIMIT, tunnel.recv())
        .await
        .unwrap()
        .map(Result::unwrap)
}

/// Datagrams, an unknown capsule and an oversized one go back and forth,
/// and both ends finish cleanly.
async fn exchange(mut tunnel: Tunnel) {
    tunnel.send_datagram(b"\x00hello").await.unwrap();
    tunnel
        .send(&Capsule::new(0x2a, b"unknown".to_vec()))
        .await
        .unwrap();
    tunnel.send_datagram(&[7; 100]).await.unwrap();
    let Some(Event::Capsule(first)) = recv(&mut tunnel).await else {
        panic!("no datagram");
    };
    assert_eq!(first.capsule_type, DATAGRAM);
    assert_eq!(first.value, b"\x00hello");
    assert_eq!(
        recv(&mut tunnel).await,
        Some(Event::Capsule(Capsule::new(0x2a, b"unknown".to_vec())))
    );
    assert_eq!(
        recv(&mut tunnel).await,
        Some(Event::Capsule(Capsule::new(0x99, b"100".to_vec())))
    );
    tunnel.finish().await.unwrap();
    assert_eq!(recv(&mut tunnel).await, None);
    assert!(tunnel.send_datagram(b"late").await.is_err());
}

#[tokio::test]
async fn http1_upgrade_both_ways() {
    let addr = start(echo).await;
    let (tunnel, response) = open(&Client::new(), &addr).await;
    assert_eq!(response.status, StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(response.headers.get("upgrade").unwrap(), TOKEN);
    assert_eq!(response.headers.get("capsule-protocol").unwrap(), "?1");
    exchange(tunnel).await;
}

#[tokio::test]
async fn split_halves_run_apart() {
    let addr = start(echo).await;
    let (tunnel, _) = open(&Client::new(), &addr).await;
    let (mut sender, mut receiver) = tunnel.split();
    let send = tokio::spawn(async move {
        for i in 0..50u8 {
            sender.send_datagram(&[i; 32]).await.unwrap();
        }
        sender.finish().await.unwrap();
    });
    for i in 0..50u8 {
        let event = tokio::time::timeout(LIMIT, receiver.recv()).await.unwrap();
        let Some(Ok(Event::Capsule(capsule))) = event else {
            panic!("{event:?}");
        };
        assert_eq!(capsule.value, [i; 32]);
    }
    assert!(receiver.recv().await.is_none());
    send.await.unwrap();
}

#[tokio::test]
async fn refusals_carry_the_response() {
    let addr = start(echo).await;
    let error = Client::new()
        .open_tunnel(head(&addr, "/other"), TOKEN, Config::default())
        .await
        .unwrap_err();
    let ErrorKind::TunnelRefused(response) = error.kind() else {
        panic!("{error:?}");
    };
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    // A token the service does not serve: an HTTP/1.1 request without it.
    let error = Client::new()
        .open_tunnel(head(&addr, "/echo"), "other-token", Config::default())
        .await
        .unwrap_err();
    let ErrorKind::TunnelRefused(response) = error.kind() else {
        panic!("{error:?}");
    };
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    // The refusal closes the connection.
    assert_eq!(
        response.headers.get(HeaderName::CONNECTION).unwrap(),
        "close"
    );
}

#[tokio::test]
async fn invalid_tokens_are_refused_before_sending() {
    let error = Client::new()
        .open_tunnel(head("127.0.0.1:9", "/echo"), "bad token", Config::default())
        .await
        .unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::InvalidUri), "{error:?}");
}

#[tokio::test]
async fn accept_reads_only_its_carriers() {
    let request = |method: Method, fields: &[(&str, &str)]| {
        let mut head = head("example.com", "/echo");
        head.method = method;
        for (name, value) in fields {
            head.headers.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                whitetext::HeaderValue::from_bytes(value.as_bytes()).unwrap(),
            );
        }
        Request::new(head, Body::empty())
    };
    let upgrade = [("connection", "Upgrade"), ("upgrade", "Example-Echo")];
    let ok = request(Method::GET, &upgrade);
    assert!(Accept::is_upgrade(&ok.head, TOKEN));
    assert!(Accept::read(ok, TOKEN).is_ok());
    for refused in [
        request(Method::POST, &upgrade),
        request(Method::GET, &[("upgrade", TOKEN)]),
        request(Method::GET, &[("connection", "upgrade")]),
        request(
            Method::GET,
            &[
                ("connection", "upgrade"),
                ("upgrade", TOKEN),
                ("content-length", "0"),
            ],
        ),
    ] {
        let response = Accept::read(refused, TOKEN).unwrap_err();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let response = Accept::read(request(Method::GET, &upgrade), "bad token").unwrap_err();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_response_comes_before_capsules() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_head(&mut stream).await;
        let lower = request.to_ascii_lowercase();
        assert!(lower.starts_with("get /echo http/1.1\r\n"), "{request}");
        assert!(lower.contains("\r\nupgrade: example-echo\r\n"), "{request}");
        assert!(lower.contains("\r\ncapsule-protocol: ?1\r\n"), "{request}");
        // Nothing follows the request before the response.
        let mut extra = [0; 1];
        let early = tokio::time::timeout(Duration::from_millis(100), stream.read(&mut extra)).await;
        assert!(early.is_err(), "the client sent data before the response");
        // The response, and a datagram in the same segment.
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n\
                  Upgrade: example-echo\r\n\r\n\x00\x02hi",
            )
            .await
            .unwrap();
        let mut capsule = [0; 4];
        stream.read_exact(&mut capsule).await.unwrap();
        assert_eq!(&capsule, b"\x00\x02ok");
        // A capsule cut short by the end of the stream.
        stream.write_all(b"\x00\x05ab").await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let (mut tunnel, _) = Client::new()
        .open_tunnel(head(&addr, "/echo"), TOKEN, Config::default())
        .await
        .unwrap();
    assert_eq!(
        recv(&mut tunnel).await,
        Some(Event::Capsule(Capsule::datagram(b"hi".to_vec())))
    );
    tunnel.send_datagram(b"ok").await.unwrap();
    let error = tunnel.recv().await.unwrap().unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::Capsule(CapsuleError::Truncated)),
        "{error:?}"
    );
    assert!(tunnel.recv().await.is_none());
    peer.await.unwrap();
}

#[tokio::test]
async fn a_101_for_another_protocol_fails() {
    for response in [
        &b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: other\r\n\r\n"[..],
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n\
          Upgrade: example-echo, other\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n\
          Upgrade: example-echo\r\nContent-Type: text/plain\r\n\r\n",
        // `Upgrade` without the `upgrade` connection option.
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: example-echo\r\n\r\n",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_head(&mut stream).await;
            stream.write_all(response).await.unwrap();
            stream
        });
        let error = Client::new()
            .open_tunnel(head(&addr, "/echo"), TOKEN, Config::default())
            .await
            .unwrap_err();
        assert!(
            matches!(error.kind(), ErrorKind::Capsule(CapsuleError::Malformed)),
            "{error:?}"
        );
        drop(peer.await.unwrap());
    }
}

#[tokio::test]
async fn raw_http1_client_against_the_server() {
    let addr = start(echo).await;
    let mut stream = TcpStream::connect(&addr).await.unwrap();
    // The request and a first capsule in one segment: the server reads
    // the capsule once the request is done.
    stream
        .write_all(
            b"GET /echo HTTP/1.1\r\nHost: x\r\nConnection: upgrade\r\n\
              Upgrade: example-echo\r\nCapsule-Protocol: ?1\r\n\r\n\x00\x01a",
        )
        .await
        .unwrap();
    let response = read_head(&mut stream).await.to_ascii_lowercase();
    assert!(response.starts_with("http/1.1 101 "), "{response}");
    assert!(
        response.contains("\r\nupgrade: example-echo\r\n"),
        "{response}"
    );
    assert!(
        response.contains("\r\ncapsule-protocol: ?1\r\n"),
        "{response}"
    );
    let mut capsule = [0; 3];
    stream.read_exact(&mut capsule).await.unwrap();
    assert_eq!(&capsule, b"\x00\x01a");
    stream.shutdown().await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(LIMIT, stream.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(rest.is_empty());
}

/// Reads up to the end of a header section, byte by byte so that nothing
/// after it is consumed.
async fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0; 1];
        let n = tokio::time::timeout(LIMIT, stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 1, "connection closed inside the header section");
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

#[cfg(feature = "extended-connect")]
fn h2c_client() -> Client {
    Client::builder().http2_prior_knowledge(true).build()
}

#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn h2c_extended_connect_both_ways() {
    let addr = start_with(Server::builder().extended_connect(true), echo).await;
    let client = h2c_client();
    let (tunnel, response) = open(&client, &addr).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.headers.get("capsule-protocol").unwrap(), "?1");
    exchange(tunnel).await;
    // Two at once on the same connection.
    let (a, _) = open(&client, &addr).await;
    let (b, _) = open(&client, &addr).await;
    tokio::join!(exchange(a), exchange(b));
}

#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn h2c_refusals_carry_the_response() {
    let addr = start_with(Server::builder().extended_connect(true), echo).await;
    let error = h2c_client()
        .open_tunnel(head(&addr, "/other"), TOKEN, Config::default())
        .await
        .unwrap_err();
    let ErrorKind::TunnelRefused(response) = error.kind() else {
        panic!("{error:?}");
    };
    assert_eq!(response.status, StatusCode::NOT_FOUND);
}
