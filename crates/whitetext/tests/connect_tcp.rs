//! TCP proxying (CONNECT-TCP, draft-ietf-httpbis-connect-tcp-18) between
//! the high-level client and `server::TcpProxy`, over HTTP/1.1 and `h2c`,
//! to TCP peers on loopback.

#![cfg(all(feature = "h1", feature = "connect-tcp"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use whitetext::client::Client;
use whitetext::connect_tcp::{Target, TcpTunnel, Template, Token};
use whitetext::proxy_status::{ErrorType, ProxyStatus};
use whitetext::server::{Server, TcpProxy};
use whitetext::{Body, ErrorKind, HeaderName, Request, Response, ResponseHead, StatusCode};

const LIMIT: Duration = Duration::from_secs(10);

type NotFound = std::future::Ready<Response<Body>>;

fn not_found(_: Request<Body>) -> NotFound {
    std::future::ready(Response::new(
        ResponseHead::new(StatusCode::IM_USED),
        Body::empty(),
    ))
}

type Proxy = TcpProxy<fn(Request<Body>) -> NotFound>;

/// A proxy on loopback configured by `configure`, and its template.
async fn start_proxy(
    builder: whitetext::server::Builder,
    configure: impl FnOnce(Proxy) -> Proxy,
) -> Template {
    let listener = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let template = Template::parse(&format!(
        "http://{addr}/.well-known/masque/tcp/{{target_host}}/{{target_port}}/"
    ))
    .unwrap();
    let service: fn(Request<Body>) -> NotFound = not_found;
    let proxy = configure(TcpProxy::new(template.clone(), service).name("proxy.test"));
    tokio::spawn(listener.serve(proxy));
    template
}

/// A proxy on loopback that allows IPv4 loopback destinations.
async fn start_with(builder: whitetext::server::Builder) -> Template {
    start_proxy(builder, |proxy| {
        proxy.allow(|addr| addr.ip().is_loopback() && addr.is_ipv4())
    })
    .await
}

async fn start() -> Template {
    start_with(Server::builder()).await
}

/// A TCP peer that sends back what it receives, prefixed with `echo:`, and
/// closes its side once the other did.
async fn echo_peer() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let _ = tcp.write_all(b"echo:").await;
                let mut buf = vec![0; 64 * 1024];
                loop {
                    match tcp.read(&mut buf).await {
                        Ok(0) => {
                            let _ = tcp.shutdown().await;
                            return;
                        }
                        Ok(n) => {
                            if tcp.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
            });
        }
    });
    addr
}

/// A TCP peer whose single connection the test gets.
async fn peer() -> (SocketAddr, tokio::sync::oneshot::Receiver<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let _ = tx.send(tcp);
        }
    });
    (addr, rx)
}

fn target(addr: SocketAddr) -> Target {
    addr.to_string().parse().unwrap()
}

/// Everything the tunnel receives until the peer's `FINAL_DATA`.
async fn read_to_end(tunnel: &mut TcpTunnel) -> Vec<u8> {
    let mut all = Vec::new();
    loop {
        match tokio::time::timeout(LIMIT, tunnel.recv()).await.unwrap() {
            Some(payload) => all.extend_from_slice(&payload.unwrap()),
            None => return all,
        }
    }
}

async fn round_trip(mut tunnel: TcpTunnel, size: usize) {
    let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let (mut sender, mut receiver) = {
        tunnel.send(b"hello ").await.unwrap();
        tunnel.split()
    };
    let send = async {
        sender.send(&payload).await.unwrap();
        // A TCP FIN for the peer, which then closes its side too.
        sender.finish().await.unwrap();
    };
    let receive = async {
        let mut all = Vec::new();
        while let Some(piece) = tokio::time::timeout(LIMIT, receiver.recv()).await.unwrap() {
            all.extend_from_slice(&piece.unwrap());
        }
        all
    };
    let ((), received) = tokio::join!(send, receive);
    let mut expected = b"echo:hello ".to_vec();
    expected.extend_from_slice(&payload);
    assert_eq!(received.len(), expected.len());
    assert!(received == expected);
}

#[tokio::test]
async fn http1_round_trips() {
    let template = start().await;
    let echo = echo_peer().await;
    for size in [0, 5, 1 << 20] {
        let tunnel = Client::new()
            .connect_tcp(&template, &target(echo))
            .await
            .unwrap();
        round_trip(tunnel, size).await;
    }
}

#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn h2c_round_trips() {
    let template = start_with(Server::builder().extended_connect(true)).await;
    let echo = echo_peer().await;
    let client = Client::builder().http2_prior_knowledge(true).build();
    let a = client.connect_tcp(&template, &target(echo)).await.unwrap();
    let b = client.connect_tcp(&template, &target(echo)).await.unwrap();
    tokio::join!(round_trip(a, 1 << 20), round_trip(b, 100));
}

#[tokio::test]
async fn the_interop_token_works() {
    let template = start().await;
    let echo = echo_peer().await;
    let tunnel = Client::new()
        .connect_tcp_with(&template, &target(echo), Token::Interop)
        .await
        .unwrap();
    round_trip(tunnel, 10).await;
}

#[tokio::test]
async fn names_are_resolved() {
    let template = start().await;
    let echo = echo_peer().await;
    let name: Target = format!("localhost:{}", echo.port()).parse().unwrap();
    // `localhost` may resolve to `::1` first, which the proxy does not
    // allow: the IPv4 address is used.
    let tunnel = Client::new().connect_tcp(&template, &name).await.unwrap();
    round_trip(tunnel, 3).await;
}

#[tokio::test]
async fn half_closes_pass_both_ways() {
    let template = start().await;
    let (addr, accepted) = peer().await;
    let mut tunnel = Client::new()
        .connect_tcp(&template, &target(addr))
        .await
        .unwrap();
    let mut tcp = accepted.await.unwrap();
    // The target speaks first and closes its side: FIN, then FINAL_DATA.
    tcp.write_all(b"banner").await.unwrap();
    tcp.shutdown().await.unwrap();
    assert_eq!(read_to_end(&mut tunnel).await, b"banner");
    // The client's side stays open until it finishes.
    tunnel.send(b"late").await.unwrap();
    tunnel.finish().await.unwrap();
    let mut got = Vec::new();
    tokio::time::timeout(LIMIT, tcp.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"late");
}

/// Whether `tcp` sees a reset rather than a clean end.
async fn is_reset(tcp: &mut TcpStream) -> bool {
    let mut buf = [0; 64];
    loop {
        match tokio::time::timeout(LIMIT, tcp.read(&mut buf))
            .await
            .unwrap()
        {
            Ok(0) => return false,
            Ok(_) => {}
            Err(error) => return error.kind() == std::io::ErrorKind::ConnectionReset,
        }
    }
}

async fn resets_pass_both_ways(client: Client, template: Template) {
    // The target resets: the client's tunnel fails instead of ending.
    let (addr, accepted) = peer().await;
    let mut tunnel = client.connect_tcp(&template, &target(addr)).await.unwrap();
    let tcp = accepted.await.unwrap();
    tcp.set_zero_linger().unwrap();
    drop(tcp);
    let end = tokio::time::timeout(LIMIT, tunnel.recv()).await.unwrap();
    assert!(matches!(end, Some(Err(_))), "{end:?}");

    // The client aborts: the target sees a reset, not a FIN.
    let (addr, accepted) = peer().await;
    let mut tunnel = client.connect_tcp(&template, &target(addr)).await.unwrap();
    let mut tcp = accepted.await.unwrap();
    tunnel.send(b"partial").await.unwrap();
    let mut buf = [0; 7];
    tcp.read_exact(&mut buf).await.unwrap();
    tunnel.abort();
    assert!(is_reset(&mut tcp).await);
}

#[tokio::test]
async fn http1_resets_pass_both_ways() {
    resets_pass_both_ways(Client::new(), start().await).await;
}

#[cfg(feature = "extended-connect")]
#[tokio::test]
async fn h2c_resets_pass_both_ways() {
    let template = start_with(Server::builder().extended_connect(true)).await;
    let client = Client::builder().http2_prior_knowledge(true).build();
    resets_pass_both_ways(client, template).await;
}

#[tokio::test]
async fn a_tunnel_relays_a_local_connection() {
    let template = start().await;
    let echo = echo_peer().await;
    let tunnel = Client::new()
        .connect_tcp(&template, &target(echo))
        .await
        .unwrap();
    let (local_addr, accepted) = peer().await;
    let mut local = TcpStream::connect(local_addr).await.unwrap();
    let relay = tokio::spawn(tunnel.relay(accepted.await.unwrap()));
    local.write_all(b"via relay").await.unwrap();
    local.shutdown().await.unwrap();
    let mut got = Vec::new();
    tokio::time::timeout(LIMIT, local.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"echo:via relay");
    drop(local);
    tokio::time::timeout(LIMIT, relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

fn refusal(error: whitetext::Error) -> Box<ResponseHead> {
    match error.into_kind() {
        ErrorKind::TunnelRefused(head) => head,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn prohibited_destinations_are_reported() {
    let template = start_proxy(Server::builder(), |proxy| proxy).await;
    let echo = echo_peer().await;
    for target in [
        echo.to_string(),
        format!("[::ffff:127.0.0.1]:{}", echo.port()),
        "[::1]:80".to_owned(),
        "169.254.169.254:80".to_owned(),
        "0.0.0.0:80".to_owned(),
        "[ff02::1]:80".to_owned(),
    ] {
        let error = Client::new()
            .connect_tcp(&template, &target.parse().unwrap())
            .await
            .unwrap_err();
        let head = refusal(error);
        assert_eq!(head.status, StatusCode::FORBIDDEN, "{target}");
        let status = ProxyStatus::from_headers(&head.headers).unwrap();
        let member = &status.members()[0];
        assert_eq!(member.name(), "proxy.test");
        assert_eq!(member.error(), Some(ErrorType::DestinationIpProhibited));
        assert_eq!(head.headers.get(HeaderName::CONNECTION).unwrap(), "close");
    }
}

#[tokio::test]
async fn unknown_names_are_reported() {
    let template = start().await;
    let target: Target = "name.invalid:80".parse().unwrap();
    let head = refusal(
        Client::new()
            .connect_tcp(&template, &target)
            .await
            .unwrap_err(),
    );
    assert_eq!(head.status, StatusCode::BAD_GATEWAY);
    let status = ProxyStatus::from_headers(&head.headers).unwrap();
    assert_eq!(status.members()[0].error(), Some(ErrorType::DnsError));
}

/// The heads a raw HTTP/1.1 CONNECT-TCP request gets, up to the 101.
async fn upgrade_heads(template: &Template) -> String {
    let echo = echo_peer().await;
    let uri = template.expand(&target(echo)).unwrap();
    let mut tcp = TcpStream::connect(template.authority().as_str())
        .await
        .unwrap();
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: connect-tcp\r\n\
         Capsule-Protocol: ?1\r\n\r\n",
        uri.path_and_query().as_str(),
        template.authority().as_str()
    );
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0; 1];
    loop {
        tokio::time::timeout(LIMIT, tcp.read_exact(&mut byte))
            .await
            .unwrap()
            .unwrap();
        head.push(byte[0]);
        let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
        if text.ends_with("\r\n\r\n") && text.contains(" 101 ") {
            return text;
        }
    }
}

#[tokio::test]
async fn success_responses_carry_proxy_status() {
    let text = upgrade_heads(&start().await).await;
    // 100 (Continue) once the request is accepted, then 101 (§4.3).
    assert!(text.starts_with("http/1.1 100 continue\r\n\r\n"), "{text}");
    assert!(
        text.contains("http/1.1 101 switching protocols\r\n"),
        "{text}"
    );
    assert!(text.contains("upgrade: connect-tcp\r\n"), "{text}");
    assert!(text.contains("proxy-status: proxy.test"), "{text}");
}

#[tokio::test]
async fn continue_can_be_turned_off() {
    let template = start_proxy(Server::builder(), |proxy| {
        proxy
            .allow(|addr| addr.ip().is_loopback() && addr.is_ipv4())
            .send_continue(false)
    })
    .await;
    let text = upgrade_heads(&template).await;
    assert!(
        text.starts_with("http/1.1 101 switching protocols\r\n"),
        "{text}"
    );
}

#[tokio::test]
async fn requests_outside_the_template_are_not_found() {
    let template = start().await;
    let other = Template::parse(&format!(
        "http://{}/elsewhere/{{target_host}}/{{target_port}}/",
        template.authority().as_str()
    ))
    .unwrap();
    let head = refusal(
        Client::new()
            .connect_tcp(&other, &"192.0.2.1:80".parse().unwrap())
            .await
            .unwrap_err(),
    );
    assert_eq!(head.status, StatusCode::NOT_FOUND);
    // Not shown to probes (§5.1), and not cached (§3.4.3).
    assert!(head.headers.get(HeaderName::PROXY_STATUS).is_none());
    assert_eq!(
        head.headers.get(HeaderName::CACHE_CONTROL).unwrap(),
        "no-store"
    );
}

#[tokio::test]
async fn other_requests_reach_the_service() {
    let template = start().await;
    let uri = format!("http://{}/", template.authority().as_str());
    let response = Client::new().get(&uri).await.unwrap();
    assert_eq!(response.status(), StatusCode::IM_USED);
}

/// Whether `tcp`, which already read the peer's FIN, gets reset: reading
/// returns the FIN again, so this waits for the error instead. Windows
/// reports none for an RST after a FIN, nor does the relay see one there.
#[cfg(not(windows))]
async fn is_reset_after_fin(tcp: &TcpStream) -> bool {
    let ready = tokio::time::timeout(LIMIT, tcp.ready(tokio::io::Interest::ERROR)).await;
    ready.is_ok() && tcp.take_error().unwrap().is_some()
}

#[cfg(not(windows))]
async fn resets_after_a_fin_pass_both_ways(client: Client, template: Template) {
    // The client finishes, then aborts: the target reads the FIN, then
    // gets a reset without writing anything (Figure 9).
    let (addr, accepted) = peer().await;
    let mut tunnel = client.connect_tcp(&template, &target(addr)).await.unwrap();
    let mut tcp = accepted.await.unwrap();
    tunnel.finish().await.unwrap();
    let mut buf = [0; 1];
    let read = tokio::time::timeout(LIMIT, tcp.read(&mut buf))
        .await
        .unwrap();
    assert_eq!(read.unwrap(), 0);
    tunnel.abort();
    assert!(is_reset_after_fin(&tcp).await);

    // The target closes its side, then resets: the tunnel gets
    // FINAL_DATA, then the abrupt end.
    let (addr, accepted) = peer().await;
    let mut tunnel = client.connect_tcp(&template, &target(addr)).await.unwrap();
    let mut tcp = accepted.await.unwrap();
    tcp.shutdown().await.unwrap();
    let end = tokio::time::timeout(LIMIT, tunnel.recv()).await.unwrap();
    assert!(end.is_none(), "{end:?}");
    tcp.set_zero_linger().unwrap();
    drop(tcp);
    let closed = tokio::time::timeout(LIMIT, tunnel.closed()).await.unwrap();
    assert!(closed.is_err());
}

#[cfg(not(windows))]
#[tokio::test]
async fn http1_resets_after_a_fin_pass_both_ways() {
    resets_after_a_fin_pass_both_ways(Client::new(), start().await).await;
}

#[cfg(all(feature = "extended-connect", not(windows)))]
#[tokio::test]
async fn h2c_resets_after_a_fin_pass_both_ways() {
    let template = start_with(Server::builder().extended_connect(true)).await;
    let client = Client::builder().http2_prior_knowledge(true).build();
    resets_after_a_fin_pass_both_ways(client, template).await;
}
