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

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use tokio::net::UdpSocket;
use whitetext::bhttp::{self, BinaryMessage, Framing};
use whitetext::cdn_loop::CdnInfo;
use whitetext::client::Client;
use whitetext::connect_udp::{Target, Template};
use whitetext::forwarded::Forwarded;
use whitetext::server::{DetectCdnLoop, Server, Service, UdpProxy, WellKnownRoutes};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, Response, ResponseHead, StatusCode,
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
/// A host that never resolves (RFC 6761 §6.4).
const UNREACHABLE: &str = "http://unreachable.invalid/";
/// The largest binary message the gateway takes or returns.
const MAX_MESSAGE: usize = 64 * 1024;
/// How long the UDP client waits for its echo.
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
    let udp = UdpProxy::new(template, answer)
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
