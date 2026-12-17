//! The proxy and tunnel scenarios (`tests/e2e/proxy.py`).
//!
//! `proxy-server <protocol> <port>` runs the whitetext intermediaries one
//! behind the other, each passing what is not for it to the next:
//!
//! - `server::DetectCdnLoop` for the CDN identifier [`ID`] (RFC 8586):
//!   a request whose `CDN-Loop` already names it gets 502 with
//!   `Proxy-Status: whitetext-e2e; error=proxy_loop_detected`;
//! - `server::WellKnownRoutes` (RFC 8615): `GET` of
//!   `/.well-known/`[`WELL_KNOWN`] gets [`WELL_KNOWN_BODY`], other methods
//!   405;
//! - `server::UdpProxy` (RFC 9298) with the default template: UDP tunnels
//!   to the echo peer of the container, `127.0.0.1:`[`UDP_ECHO_PORT`],
//!   which sends every datagram back prefixed with `echo:`; other
//!   destinations are prohibited;
//! - `server::TcpProxy` (draft-ietf-httpbis-connect-tcp-18) with the
//!   default template: TCP tunnels to the echo peer of the container,
//!   `127.0.0.1:`[`TCP_ECHO_PORT`], which sends `echo:` and then every
//!   byte back, and closes its side once the client closed its own; other
//!   destinations are prohibited (403). Under [`NO_CONTINUE`] the same
//!   template gets no 100 (Continue), for nginx, which takes it for the
//!   final response (`peer/nginx.conf`);
//! - the routes of [`answer`]: `GET /forwarded` answers with the
//!   `Forwarded` field it got (RFC 7239), parsed and written back, one
//!   element per line; `GET /unreachable` forwards the request to a host
//!   that does not resolve and answers with the client's error as
//!   `Proxy-Status` (RFC 9209); `POST /gateway` takes a binary request
//!   (RFC 9292, `message/bhttp`), sends it with `Client::send_binary` and
//!   answers with the binary response.
//!
//! `udp-client <protocol> <template> <target>` opens a UDP tunnel through
//! the proxy of `template` to `target`, sends [`crate::BODY`] and prints
//! the echo, a newline and the HTTP version of the tunnel (`1.1` or `2`).
//!
//! `tcp-client <protocol> <template> <target>` opens a TCP tunnel through
//! the proxy of `template` to `target`, sends [`crate::BODY`] and
//! `FINAL_DATA`, and reads until the peer's `FINAL_DATA`; then it asks the
//! same proxy for a prohibited destination, [`PROHIBITED`]. It prints the
//! echo, a line with the refusal's status and `Proxy-Status` error, and
//! the HTTP version.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use whitetext::bhttp::{self, BinaryMessage, Framing};
use whitetext::cdn_loop::CdnInfo;
use whitetext::client::Client;
use whitetext::connect_tcp;
use whitetext::connect_udp::{Target, Template};
use whitetext::forwarded::Forwarded;
use whitetext::proxy_status::ProxyStatus;
use whitetext::server::{DetectCdnLoop, Server, Service, TcpProxy, UdpProxy, WellKnownRoutes};
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, Response, ResponseHead, StatusCode,
    proxy_status,
};

/// The CDN and proxy identifier of the peer, in `CDN-Loop` and
/// `Proxy-Status`.
pub(crate) const ID: &str = "whitetext-e2e";
/// The registered name of the peer's well-known URI.
pub(crate) const WELL_KNOWN: &str = "whitetext-e2e";
/// The document at that URI.
pub(crate) const WELL_KNOWN_BODY: &str = "whitetext-e2e well-known\n";
/// The port of the UDP echo peer on the proxy's loopback.
pub(crate) const UDP_ECHO_PORT: u16 = 9000;
/// The port of the TCP echo peer on the proxy's loopback.
pub(crate) const TCP_ECHO_PORT: u16 = 9001;
/// The path prefix of the TCP proxy that sends no 100 (Continue).
const NO_CONTINUE: &str = "/no-continue";
/// A destination the TCP proxy refuses.
const PROHIBITED: &str = "127.0.0.1:9";
/// A host that never resolves (RFC 6761 §6.4).
const UNREACHABLE: &str = "http://unreachable.invalid/";
/// The largest binary message the gateway takes or returns.
const MAX_MESSAGE: usize = 64 * 1024;
/// How long the UDP and TCP clients wait for their echo.
const UDP_TIMEOUT: Duration = Duration::from_secs(10);

/// Runs the proxy server of `protocol` on `port` until it fails.
pub(crate) async fn server(h2c: bool, port: u16) -> ExitCode {
    let echo = match UdpSocket::bind(("127.0.0.1", UDP_ECHO_PORT)).await {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!("cannot bind the UDP echo peer: {error}");
            return ExitCode::FAILURE;
        }
    };
    tokio::spawn(udp_echo(echo));
    let tcp_echo_listener = match TcpListener::bind(("127.0.0.1", TCP_ECHO_PORT)).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("cannot bind the TCP echo peer: {error}");
            return ExitCode::FAILURE;
        }
    };
    tokio::spawn(tcp_echo(tcp_echo_listener));
    let service = match service(port) {
        Ok(service) => service,
        Err(error) => {
            eprintln!("cannot build the proxy: {error}");
            return ExitCode::FAILURE;
        }
    };
    let server = Server::builder()
        .http2(h2c)
        .extended_connect(h2c)
        .bind(("0.0.0.0", port))
        .await;
    let server = match server {
        Ok(server) => server,
        Err(error) => {
            eprintln!("cannot listen on port {port}: {error}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("proxy listening on port {port}");
    match server.serve(service).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("server failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn service(port: u16) -> Result<impl Service, String> {
    // The template's authority names the proxy; requests are matched by
    // path and query only, so the name the client used does not matter.
    let template = Template::parse(&format!(
        "http://whitetext-proxy:{port}/.well-known/masque/udp/{{target_host}}/{{target_port}}/"
    ))
    .map_err(|error| error.to_string())?;
    let tcp_proxy = |prefix: &str| {
        let template = connect_tcp::Template::parse(&format!(
            "http://whitetext-proxy:{port}{prefix}/.well-known/masque/tcp/{{target_host}}/{{target_port}}/"
        ))
        .map_err(|error| error.to_string())?;
        Ok::<_, String>(
            TcpProxy::new(template, answer)
                .name(ID)
                .allow(|addr: SocketAddr| addr.ip().is_loopback() && addr.port() == TCP_ECHO_PORT),
        )
    };
    let proxies = Arc::new((tcp_proxy("")?, tcp_proxy(NO_CONTINUE)?.send_continue(false)));
    // A CONNECT-TCP request outside a proxy's template gets 404 from it,
    // so the path picks the proxy.
    let tcp = move |request: Request<Body>| {
        let proxies = Arc::clone(&proxies);
        async move {
            let quiet = request
                .head
                .path
                .as_ref()
                .is_some_and(|path| path.path().starts_with(NO_CONTINUE));
            if quiet {
                proxies.1.call(request).await
            } else {
                proxies.0.call(request).await
            }
        }
    };
    let udp = UdpProxy::new(template, tcp)
        .name(ID)
        .allow(|addr: SocketAddr| addr.ip().is_loopback() && addr.port() == UDP_ECHO_PORT);
    let routes = WellKnownRoutes::new(udp)
        .document(WELL_KNOWN, "text/plain", WELL_KNOWN_BODY)
        .map_err(|error| error.to_string())?;
    let info = CdnInfo::new(ID).map_err(|error| error.to_string())?;
    Ok(DetectCdnLoop::new(info, routes))
}

/// Sends every datagram back to its sender, prefixed with `echo:`.
async fn udp_echo(socket: UdpSocket) {
    let mut buf = vec![0; 65536];
    loop {
        let Ok((n, from)) = socket.recv_from(&mut buf).await else {
            return;
        };
        let mut reply = b"echo:".to_vec();
        reply.extend_from_slice(&buf[..n]);
        let _ = socket.send_to(&reply, from).await;
    }
}

/// Serves each TCP connection: `echo:`, then every byte back, and a FIN
/// once the client sent its own.
async fn tcp_echo(listener: TcpListener) {
    loop {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        tokio::spawn(echo_connection(tcp));
    }
}

async fn echo_connection(mut tcp: TcpStream) {
    if tcp.write_all(b"echo:").await.is_err() {
        return;
    }
    let mut buf = vec![0; 16 * 1024];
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
}

/// The routes behind the intermediaries.
async fn answer(request: Request<Body>) -> Response<Body> {
    let path = request.head.path.as_ref().map(|p| p.path().to_owned());
    eprintln!(
        "{} {} {}",
        request.method(),
        path.as_deref().unwrap_or(""),
        request.head.version
    );
    match (request.method(), path.as_deref()) {
        (&Method::GET, Some("/forwarded")) => forwarded(&request),
        (&Method::GET, Some("/unreachable")) => match Client::new().get(UNREACHABLE).await {
            Ok(_) => text(
                StatusCode::INTERNAL_SERVER_ERROR,
                "reached the unreachable\n",
            ),
            Err(error) => proxy_status::error_response(ID, &error),
        },
        (&Method::POST, Some("/gateway")) => gateway(request).await,
        _ => text(StatusCode::NOT_FOUND, "not found\n"),
    }
}

fn text(status: StatusCode, body: &'static str) -> Response<Body> {
    let mut head = ResponseHead::new(status);
    head.headers.insert(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    Response::new(head, Body::full(body))
}

/// The `Forwarded` field of the request, one element per line as
/// whitetext writes it, or 400 when it is missing or malformed.
fn forwarded(request: &Request<Body>) -> Response<Body> {
    match Forwarded::from_headers(&request.head.headers) {
        Ok(field) if !field.is_empty() => {
            let mut body = String::new();
            for element in field.elements() {
                let value = element.to_header_value();
                body.push_str(&String::from_utf8_lossy(value.as_bytes()));
                body.push('\n');
            }
            let mut head = ResponseHead::new(StatusCode::OK);
            head.headers.insert(
                HeaderName::CONTENT_TYPE,
                HeaderValue::from_static("text/plain"),
            );
            Response::new(head, Body::full(body))
        }
        Ok(_) => text(StatusCode::BAD_REQUEST, "no Forwarded field\n"),
        Err(_) => text(StatusCode::BAD_REQUEST, "malformed Forwarded field\n"),
    }
}

/// Sends the binary request in the content and answers with the binary
/// response; a malformed request gets 400, a failed exchange the client's
/// error as `Proxy-Status`.
async fn gateway(request: Request<Body>) -> Response<Body> {
    let content = match request.body.collect_limited(MAX_MESSAGE).await {
        Ok(content) => content,
        Err(_) => return text(StatusCode::CONTENT_TOO_LARGE, "message too large\n"),
    };
    let Ok(BinaryMessage::Request(binary)) = bhttp::decode(&content) else {
        return text(StatusCode::BAD_REQUEST, "not a binary request\n");
    };
    let response = match Client::new().send_binary(binary, MAX_MESSAGE).await {
        Ok(response) => response,
        Err(error) => return proxy_status::error_response(ID, &error),
    };
    let mut bytes = Vec::new();
    if response.encode(Framing::KnownLength, &mut bytes).is_err() {
        return text(StatusCode::BAD_GATEWAY, "cannot encode the response\n");
    }
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers.insert(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static(bhttp::MEDIA_TYPE),
    );
    Response::new(head, Body::full(bytes))
}

/// Opens a UDP tunnel, sends [`crate::BODY`] and prints the echo and the
/// HTTP version.
pub(crate) async fn udp_client(h2c: bool, template: &str, target: &str) -> ExitCode {
    let (template, target) = match (Template::parse(template), target.parse::<Target>()) {
        (Ok(template), Ok(target)) => (template, target),
        _ => {
            eprintln!("invalid template or target");
            return ExitCode::FAILURE;
        }
    };
    let client = Client::builder().http2_prior_knowledge(h2c).build();
    let exchange = async {
        let mut tunnel = client
            .connect_udp(&template, &target)
            .await
            .map_err(|error| format!("tunnel refused: {error}"))?;
        tunnel
            .send(crate::BODY.as_bytes())
            .await
            .map_err(|error| format!("cannot send: {error}"))?;
        let echo = tunnel
            .recv()
            .await
            .ok_or("the tunnel closed")?
            .map_err(|error| format!("cannot receive: {error}"))?;
        tunnel
            .finish()
            .await
            .map_err(|error| format!("cannot finish: {error}"))?;
        Ok::<_, String>(echo)
    };
    match tokio::time::timeout(UDP_TIMEOUT, exchange).await {
        Err(_) => {
            eprintln!("no echo within {UDP_TIMEOUT:?}");
            ExitCode::FAILURE
        }
        Ok(Err(error)) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
        Ok(Ok(echo)) => {
            let version = if h2c { "2" } else { "1.1" };
            print!("{}\n{version}", String::from_utf8_lossy(&echo));
            ExitCode::SUCCESS
        }
    }
}

/// Opens a TCP tunnel, sends [`crate::BODY`] and `FINAL_DATA`, reads until
/// the peer's `FINAL_DATA`, then asks for [`PROHIBITED`]; prints the echo,
/// the refusal and the HTTP version.
pub(crate) async fn tcp_client(h2c: bool, template: &str, target: &str) -> ExitCode {
    let parsed = (
        connect_tcp::Template::parse(template),
        target.parse::<Target>(),
        PROHIBITED.parse::<Target>(),
    );
    let (Ok(template), Ok(target), Ok(prohibited)) = parsed else {
        eprintln!("invalid template or target");
        return ExitCode::FAILURE;
    };
    let client = Client::builder().http2_prior_knowledge(h2c).build();
    let exchange = async {
        let mut tunnel = client
            .connect_tcp(&template, &target)
            .await
            .map_err(|error| format!("tunnel refused: {error}"))?;
        tunnel
            .send(crate::BODY.as_bytes())
            .await
            .map_err(|error| format!("cannot send: {error}"))?;
        tunnel
            .finish()
            .await
            .map_err(|error| format!("cannot finish: {error}"))?;
        let mut echo = Vec::new();
        while let Some(payload) = tunnel.recv().await {
            let payload = payload.map_err(|error| format!("cannot receive: {error}"))?;
            echo.extend_from_slice(&payload);
        }
        let refusal = match client.connect_tcp(&template, &prohibited).await {
            Ok(_) => return Err(format!("{PROHIBITED} was not refused")),
            Err(error) => match error.into_kind() {
                ErrorKind::TunnelRefused(head) => head,
                other => return Err(format!("{PROHIBITED}: {other:?}")),
            },
        };
        let error = ProxyStatus::from_headers(&refusal.headers)
            .ok()
            .and_then(|status| status.members().first().and_then(|m| m.error()))
            .map_or_else(|| "none".to_owned(), |e| e.as_str().to_owned());
        Ok::<_, String>((echo, refusal.status, error))
    };
    match tokio::time::timeout(UDP_TIMEOUT, exchange).await {
        Err(_) => {
            eprintln!("no echo within {UDP_TIMEOUT:?}");
            ExitCode::FAILURE
        }
        Ok(Err(error)) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
        Ok(Ok((echo, status, error))) => {
            let version = if h2c { "2" } else { "1.1" };
            print!(
                "{}\n{} {error}\n{version}",
                String::from_utf8_lossy(&echo),
                status.as_u16()
            );
            ExitCode::SUCCESS
        }
    }
}
