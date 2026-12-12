//! The hypertxt peer of the Docker end-to-end tests (`tests/e2e/`).
//!
//! The harness runs this binary in a container as an HTTP client or server
//! against other implementations:
//!
//! - `capabilities`: the protocols the peer can run, one per line, in the
//!   harness's names. The harness runs the hypertxt scenarios of these
//!   protocols and keeps the others pending (`tests/e2e/README.md`);
//! - `version`: the peer's version;
//! - `client <protocol> <url>`: sends `GET <url>` and prints the body of a
//!   2xx response, a newline and the HTTP version of the response (`1.1`
//!   or `2`), as the harness runs curl with
//!   `--write-out '\n%{http_version}'`. With `h2c` the client uses HTTP/2
//!   prior knowledge;
//! - `server <protocol> <port>`: answers `GET` and `HEAD` for any path on
//!   `port` with [`BODY`] until it is stopped. With `http/1.1` the server
//!   speaks HTTP/1.1 only; with `h2c` it also accepts the HTTP/2 preface
//!   and `Upgrade: h2c`;
//! - `semantics-client <protocol> <base>` and
//!   `semantics-server <protocol> <port>`: conditional requests, ranges,
//!   redirects, negotiation and caching ([`semantics`]).
//!
//! The WebSocket capabilities are `ws` (RFC 6455 over HTTP/1.1) and
//! `ws-h2c` (RFC 8441 over `h2c` with prior knowledge). Their client takes
//! a `ws://` URL and prints the server's greeting in the same shape, the
//! HTTP version being that of the handshake's response; their server also
//! accepts WebSocket handshakes, as [`websocket`] describes, and answers
//! other requests like the `http/1.1` or `h2c` server.

mod semantics;
mod websocket;

use std::process::ExitCode;
use std::time::Duration;

use hypertxt::client::Client;
use hypertxt::server::Server;
use hypertxt::{
    Body, HeaderName, HeaderValue, Method, Request, Response, ResponseHead, StatusCode,
};

/// Protocols this peer can run, in the harness's names (`http/1.1` over
/// TCP, `h2c`, the WebSocket ones `ws` and `ws-h2c`, and the TLS ones
/// `http/1.1-tls` and `h2`).
const CAPABILITIES: &[&str] = &["http/1.1", "h2c", "ws", "ws-h2c"];

/// The capability of HTTP/2 over cleartext TCP.
const H2C: &str = "h2c";

/// The capability of WebSockets over HTTP/1.1 (RFC 6455).
const WS: &str = "ws";

/// The capability of WebSockets over `h2c` (RFC 8441).
const WS_H2C: &str = "ws-h2c";

/// The body the server answers with, the same as the harness's peers.
const BODY: &str = "hypertxt-e2e\n";

/// The longest response body the client reads.
const MAX_BODY: usize = 1 << 20;

/// How long the client waits for the whole exchange.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

const USAGE: &str = "usage: hypertxt-e2e <capabilities | version | \
                     client <protocol> <url> | server <protocol> <port> | \
                     semantics-client <protocol> <base> | \
                     semantics-server <protocol> <port>>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["capabilities"] => {
            for protocol in CAPABILITIES {
                println!("{protocol}");
            }
            ExitCode::SUCCESS
        }
        ["version"] => {
            println!("hypertxt-e2e {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["client", protocol, url] => match check_protocol(protocol) {
            Ok(()) if [WS, WS_H2C].contains(protocol) => {
                runtime(websocket::client(*protocol == WS_H2C, url))
            }
            Ok(()) => runtime(client(protocol, url)),
            Err(code) => code,
        },
        ["server", protocol, port] => {
            if let Err(code) = check_protocol(protocol) {
                return code;
            }
            let Ok(port) = port.parse::<u16>() else {
                eprintln!("invalid port `{port}`\n{USAGE}");
                return ExitCode::from(2);
            };
            runtime(server(protocol, port))
        }
        ["semantics-client", protocol, base] => match check_protocol(protocol) {
            Ok(()) => runtime(report(semantics::client(protocol, base))),
            Err(code) => code,
        },
        ["semantics-server", protocol, port] => {
            if let Err(code) = check_protocol(protocol) {
                return code;
            }
            let Ok(port) = port.parse::<u16>() else {
                eprintln!("invalid port `{port}`\n{USAGE}");
                return ExitCode::from(2);
            };
            runtime(report(semantics::server(protocol, port)))
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// The exit code of a scenario command, printing its failure.
async fn report(task: impl Future<Output = Result<(), String>>) -> ExitCode {
    match task.await {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("FAIL {failure}");
            ExitCode::FAILURE
        }
    }
}

/// Refuses a protocol the peer cannot run.
fn check_protocol(protocol: &str) -> Result<(), ExitCode> {
    if CAPABILITIES.contains(&protocol) {
        Ok(())
    } else {
        eprintln!("unsupported protocol `{protocol}`");
        Err(ExitCode::from(2))
    }
}

/// Runs `task` on a single-threaded Tokio runtime.
fn runtime(task: impl Future<Output = ExitCode>) -> ExitCode {
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime.block_on(task),
        Err(error) => {
            eprintln!("cannot start the runtime: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn client(protocol: &str, url: &str) -> ExitCode {
    let client = Client::builder()
        .http2_prior_knowledge(protocol == H2C)
        .build();
    let exchange = async {
        let response = client.get(url).await?;
        let status = response.status();
        let version = response.head.version;
        let body = response.body.collect_limited(MAX_BODY).await?;
        Ok::<_, hypertxt::Error>((status, version, body))
    };
    match tokio::time::timeout(CLIENT_TIMEOUT, exchange).await {
        Err(_) => {
            eprintln!("no response within {CLIENT_TIMEOUT:?}");
            ExitCode::FAILURE
        }
        Ok(Err(error)) => {
            eprintln!("request failed: {error}");
            ExitCode::FAILURE
        }
        Ok(Ok((status, version, body))) => {
            if !status.is_success() {
                eprintln!("{version} {status}");
                return ExitCode::FAILURE;
            }
            let body = String::from_utf8_lossy(&body);
            let version = version.as_str().trim_start_matches("HTTP/");
            print!("{body}\n{version}");
            ExitCode::SUCCESS
        }
    }
}

async fn server(protocol: &str, port: u16) -> ExitCode {
    let server = Server::builder()
        .http2(protocol == H2C || protocol == WS_H2C)
        .extended_connect(protocol == WS_H2C)
        .bind(("0.0.0.0", port))
        .await;
    let server = match server {
        Ok(server) => server,
        Err(error) => {
            eprintln!("cannot listen on port {port}: {error}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("listening on port {port} ({protocol})");
    let served = if protocol == WS || protocol == WS_H2C {
        server.serve(websocket::answer).await
    } else {
        server.serve(answer).await
    };
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("server failed: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Answers `GET` and `HEAD` with [`BODY`] and any other method with 405.
async fn answer(request: Request<Body>) -> Response<Body> {
    eprintln!(
        "{} {} {}",
        request.method(),
        request.head.path.as_ref().map_or("", |path| path.as_str()),
        request.head.version,
    );
    if request.method() != &Method::GET && request.method() != &Method::HEAD {
        let mut head = ResponseHead::new(StatusCode::METHOD_NOT_ALLOWED);
        head.headers.insert(
            HeaderName::from_static("allow"),
            HeaderValue::from_static("GET, HEAD"),
        );
        return Response::new(head, Body::empty());
    }
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers.insert(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    Response::new(head, Body::full(BODY))
}
