//! UDP proxying (RFC 9298) between the high-level client and
//! `server::UdpProxy`, over HTTP/1.1 and `h2c`, to UDP peers on loopback.

#![cfg(all(feature = "h1", feature = "connect-udp"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;
use whitetext::capsule::{Capsule, Config};
use whitetext::client::Client;
use whitetext::connect_udp::{DatagramError, Target, Template, UdpTunnel};
use whitetext::proxy_status::{ErrorType, ProxyStatus};
use whitetext::server::{Server, UdpProxy};
use whitetext::{
    Body, ErrorKind, Method, Request, RequestHead, Response, ResponseHead, StatusCode,
};

const LIMIT: Duration = Duration::from_secs(10);

type NotFound = std::future::Ready<Response<Body>>;

fn not_found(_: Request<Body>) -> NotFound {
    std::future::ready(Response::new(
        ResponseHead::new(StatusCode::IM_USED),
        Body::empty(),
    ))
}

/// A proxy on loopback that allows loopback destinations, and its
/// template.
async fn start_with(builder: whitetext::server::Builder) -> Template {
    start_proxy(builder, |proxy| {
        proxy.allow(|addr| addr.ip().is_loopback() && addr.is_ipv4() && addr.port() != 9)
    })
    .await
}

/// A proxy on loopback configured by `configure`, and its template.
async fn start_proxy(
    builder: whitetext::server::Builder,
    configure: impl FnOnce(
        UdpProxy<fn(Request<Body>) -> NotFound>,
    ) -> UdpProxy<fn(Request<Body>) -> NotFound>,
) -> Template {
    let listener = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let template = Template::parse(&format!(
        "http://{addr}/.well-known/masque/udp/{{target_host}}/{{target_port}}/"
    ))
    .unwrap();
    let service: fn(Request<Body>) -> NotFound = not_found;
    let proxy = configure(UdpProxy::new(template.clone(), service).name("proxy.test"));
    tokio::spawn(listener.serve(proxy));
    template
}

async fn start() -> Template {
    start_with(Server::builder()).await
}

/// A UDP peer that sends every datagram back, prefixed with `echo:`.
async fn echo_peer() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0; 65536];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = socket.send_to(&reply, from).await;
        }
    });
    addr
}

async fn recv(tunnel: &mut UdpTunnel) -> Option<Vec<u8>> {
    tokio::time::timeout(LIMIT, tunnel.recv())
        .await
        .unwrap()
        .map(Result::unwrap)
}

async fn round_trips(mut tunnel: UdpTunnel) {
    for payload in [&b"hello"[..], b"", &[7; 1400]] {
        tunnel.send(payload).await.unwrap();
        let mut expected = b"echo:".to_vec();
        expected.extend_from_slice(payload);
        assert_eq!(recv(&mut tunnel).await.unwrap(), expected);
    }
    tunnel.finish().await.unwrap();
    // The proxy ends its stream once the client ended its own.
    assert_eq!(recv(&mut tunnel).await, None);
}

fn target(addr: SocketAddr) -> Target {
    addr.to_string().parse().unwrap()
}

#[tokio::test]
async fn http1_round_trips() {
    let template = start().await;
    let peer = echo_peer().await;
    let tunnel = Client::new()
        .connect_udp(&template, &target(peer))
        .await
        .unwrap();
    round_trips(tunnel).await;
}

#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn h2c_round_trips() {
    let template = start_with(Server::builder().extended_connect(true)).await;
    let peer = echo_peer().await;
    let client = Client::builder().http2_prior_knowledge(true).build();
    let a = client.connect_udp(&template, &target(peer)).await.unwrap();
    let b = client.connect_udp(&template, &target(peer)).await.unwrap();
    tokio::join!(round_trips(a), round_trips(b));
}

#[tokio::test]
async fn names_are_resolved() {
    let template = start().await;
    let peer = echo_peer().await;
    let target: Target = format!("localhost:{}", peer.port()).parse().unwrap();
    let tunnel = Client::new().connect_udp(&template, &target).await;
    // `localhost` may resolve to `::1` first, where nothing listens: the
    // tunnel opens either way.
    let mut tunnel = tunnel.unwrap();
    tunnel.finish().await.unwrap();
}

fn refusal(error: whitetext::Error) -> Box<ResponseHead> {
    match error.into_kind() {
        ErrorKind::TunnelRefused(head) => head,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn prohibited_destinations_are_reported() {
    let template = start().await;
    for target in [
        "192.0.2.1:53",
        "127.0.0.1:9",
        "0.0.0.0:53",
        "255.255.255.255:53",
    ] {
        let error = Client::new()
            .connect_udp(&template, &target.parse().unwrap())
            .await
            .unwrap_err();
        let head = refusal(error);
        assert_eq!(head.status, StatusCode::BAD_GATEWAY);
        let status = ProxyStatus::from_headers(&head.headers).unwrap();
        let member = &status.members()[0];
        assert_eq!(member.name(), "proxy.test");
        assert_eq!(member.error(), Some(ErrorType::DestinationIpProhibited));
        assert_eq!(
            head.headers.get(whitetext::HeaderName::CONNECTION).unwrap(),
            "close"
        );
    }
}

#[tokio::test]
async fn mapped_addresses_are_checked_as_ipv4() {
    // The allow rule of `start` takes IPv4 loopback only: a mapped address
    // reaches it as IPv4, and the socket connects to IPv4.
    let template = start().await;
    let peer = echo_peer().await;
    let mapped: Target = format!("[::ffff:127.0.0.1]:{}", peer.port())
        .parse()
        .unwrap();
    let tunnel = Client::new().connect_udp(&template, &mapped).await.unwrap();
    round_trips(tunnel).await;
}

#[tokio::test]
async fn loopback_is_refused_by_default() {
    let template = start_proxy(Server::builder(), |proxy| proxy).await;
    let peer = echo_peer().await;
    for target in [
        peer.to_string(),
        format!("[::ffff:127.0.0.1]:{}", peer.port()),
        format!("[::1]:{}", peer.port()),
        "169.254.169.254:53".to_owned(),
        "[fe80::1]:53".to_owned(),
    ] {
        let error = Client::new()
            .connect_udp(&template, &target.parse().unwrap())
            .await
            .unwrap_err();
        let head = refusal(error);
        let status = ProxyStatus::from_headers(&head.headers).unwrap();
        assert_eq!(
            status.members()[0].error(),
            Some(ErrorType::DestinationIpProhibited),
            "{target}"
        );
    }
}

#[tokio::test]
async fn datagrams_too_long_for_the_proxy_are_dropped() {
    let template = start_proxy(Server::builder(), |proxy| {
        proxy
            .allow(|addr| addr.ip().is_loopback())
            .config(Config::default().max_value_len(100))
    })
    .await;
    let peer = echo_peer().await;
    let mut tunnel = Client::new()
        .connect_udp(&template, &target(peer))
        .await
        .unwrap();
    tunnel.send(&[1; 200]).await.unwrap();
    tunnel.send(b"short").await.unwrap();
    assert_eq!(recv(&mut tunnel).await.unwrap(), b"echo:short");
    tunnel.finish().await.unwrap();
    assert_eq!(recv(&mut tunnel).await, None);

    // One too long for any UDP payload aborts the stream (RFC 9298 §5).
    let uri = template.expand(&target(peer)).unwrap();
    let (mut raw, _) = Client::new()
        .open_tunnel(
            RequestHead::from_uri(Method::GET, uri),
            "connect-udp",
            Config::default(),
        )
        .await
        .unwrap();
    raw.send(&Capsule::datagram(vec![0; 65_530])).await.unwrap();
    // The proxy drops the connection: an end or a reset, not a capsule.
    let end = tokio::time::timeout(LIMIT, raw.recv()).await.unwrap();
    assert!(!matches!(end, Some(Ok(_))), "{end:?}");
}

#[tokio::test]
async fn other_requests_reach_the_service() {
    let template = start().await;
    let authority = template.authority().as_str().to_owned();
    // A plain request.
    let uri = whitetext::Uri::from_bytes(format!("http://{authority}/").as_bytes()).unwrap();
    let response = Client::new()
        .request(Request::new(
            RequestHead::from_uri(Method::GET, uri),
            Body::empty(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::IM_USED);
    // A connect-udp request outside the template.
    let uri = whitetext::Uri::from_bytes(format!("http://{authority}/udp/x/1").as_bytes()).unwrap();
    let error = Client::new()
        .open_tunnel(
            RequestHead::from_uri(Method::GET, uri),
            "connect-udp",
            Config::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(refusal(error).status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn unreachable_targets_close_the_tunnel() {
    let template = start().await;
    // A port where nothing listens: the ICMP error closes the tunnel.
    let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let mut tunnel = Client::new()
        .connect_udp(&template, &format!("127.0.0.1:{port}").parse().unwrap())
        .await
        .unwrap();
    tunnel.send(b"anyone?").await.unwrap();
    // A second payload in case the first went out before the error.
    let _ = tunnel.send(b"anyone?").await;
    assert_eq!(recv(&mut tunnel).await, None);
}

#[tokio::test]
async fn payloads_are_bounded() {
    let template = start().await;
    let peer = echo_peer().await;
    let mut tunnel = Client::new()
        .connect_udp(&template, &target(peer))
        .await
        .unwrap();
    let error = tunnel.send(&vec![0; 65_528]).await.unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::Datagram(DatagramError::TooLong)),
        "{error:?}"
    );
    tunnel.send(b"still open").await.unwrap();
    assert_eq!(recv(&mut tunnel).await.unwrap(), b"echo:still open");

    // A peer that sends one anyway gets its stream aborted.
    let uri = template.expand(&target(peer)).unwrap();
    let (mut raw, _) = Client::new()
        .open_tunnel(
            RequestHead::from_uri(Method::GET, uri),
            "connect-udp",
            Config::default(),
        )
        .await
        .unwrap();
    let mut datagram = vec![0];
    datagram.extend_from_slice(&vec![1; 65_528]);
    raw.send(&Capsule::datagram(datagram)).await.unwrap();
    let end = tokio::time::timeout(LIMIT, raw.recv()).await.unwrap();
    assert!(end.is_none(), "{end:?}");
}

/// A UDP peer that, once a datagram arrives, sends datagrams of `size`
/// bytes back for two seconds.
async fn flood_peer(size: usize) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0; 65536];
        let Ok((_, from)) = socket.recv_from(&mut buf).await else {
            return;
        };
        let payload = vec![7; size];
        let until = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < until {
            let _ = socket.send_to(&payload, from).await;
            tokio::time::sleep(Duration::from_micros(200)).await;
        }
    });
    addr
}

#[tokio::test]
async fn finishing_waits_for_a_payload_being_written() {
    // Only payloads larger than one write to the connection leave a
    // capsule half written. Some systems (macOS by default) refuse UDP
    // datagrams that large; the test needs them.
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let to_self = probe.local_addr().unwrap();
    if let Err(error) = probe.send_to(&[0; 60_000], to_self).await {
        eprintln!("skipped: 60,000-byte UDP datagrams are refused ({error})");
        return;
    }
    let template = start().await;
    let peer = flood_peer(60_000).await;
    let mut tunnel = Client::new()
        .connect_udp(&template, &target(peer))
        .await
        .unwrap();
    tunnel.send(b"go").await.unwrap();
    // Unread payloads fill the connection, so the proxy is in the middle
    // of writing one when the client ends its side.
    tokio::time::sleep(Duration::from_millis(500)).await;
    tunnel.finish().await.unwrap();
    let mut received = 0;
    loop {
        match tokio::time::timeout(LIMIT, tunnel.recv()).await.unwrap() {
            Some(Ok(payload)) => {
                assert_eq!(payload.len(), 60_000);
                received += 1;
            }
            Some(Err(error)) => panic!("after {received} payloads: {error:?}"),
            None => break,
        }
    }
    assert!(received > 0);
}
