//! The whitetext peer of the Docker end-to-end tests (`tests/e2e/`).
//!
//! The harness runs this binary in a container as an HTTP client or server
//! against other implementations:
//!
//! - `capabilities`: the protocols the peer can run, one per line, in the
//!   harness's names. The harness runs the whitetext scenarios of these
//!   protocols and keeps the others pending (`tests/e2e/README.md`);
//! - `version`: the peer's version;
//! - `client <protocol> <url>`: sends `GET <url>` and prints the body of a
//!   2xx response, a newline and the HTTP version of the response (`1.1`
//!   or `2`), as the harness runs curl with
//!   `--write-out '\n%{http_version}'`. With `h2c` the client uses HTTP/2
//!   prior knowledge;
//! - `query <protocol> <url>`: as `client`, but sends a `QUERY` request
//!   (RFC 10008) with [`BODY`] as its `text/plain` content;
//! - `incremental <protocol> <url>`: as `client`, but sends a `POST` marked
//!   `Incremental: ?1` (RFC 10036) whose content is [`BODY`] in two
//!   pieces, and sends the second piece only once the server echoed the
//!   first, so the exchange fails unless both directions move content
//!   while the request is open;
//! - `fields <protocol> <url>`: sends `GET <url>` and prints what the
//!   `whitetext` parsers read from the header fields of a 2xx response
//!   (the header-field scenarios of [`fields`]), followed by what
//!   `client` prints;
//! - `server <protocol> <port>`: answers `GET` and `HEAD` for any path on
//!   `port` with [`BODY`], adding the fields of [`fields::add`] for
//!   [`fields::PATH`], `QUERY` with `text/plain` content with that
//!   content, and a `POST` marked `Incremental: ?1` by echoing each piece
//!   of its content as it arrives, until it is stopped. Its responses advertise
//!   `Accept-Query: text/plain`. With `http/1.1` the server
//!   speaks HTTP/1.1 only; with `h2c` it also accepts the HTTP/2 preface
//!   and `Upgrade: h2c`. It sends 103 (Early Hints) before its answer to
//!   `GET /hints` ([`hints`]);
//! - `hints <protocol> <url>`: as `client`, but prints the interim
//!   responses first ([`hints`]);
//! - `dav-server <protocol> <port> <root>` and
//!   `dav-client <protocol> <url> <profile>`: WebDAV ([`webdav`]);
//! - `caldav-server <protocol> <port> <root>`: CalDAV, CardDAV,
//!   collection synchronization and scheduling ([`groupware`]), with
//!   the clients `caldav-client <protocol> <base> <peer>` ([`caldav`]),
//!   `carddav-client <protocol> <base> <peer>` ([`carddav`]) and
//!   `schedule-client <protocol> <base>` ([`schedule`]);
//! - `proxy-server <protocol> <port>` and
//!   `udp-client <protocol> <template> <target>`: the proxy and tunnel
//!   scenarios ([`proxy`]);
//! - `semantics-client <protocol> <base>` and
//!   `semantics-server <protocol> <port>`: conditional requests, ranges,
//!   redirects, negotiation and caching ([`semantics`]);
//! - `auth-client <protocol> <scheme> <url> <secret>` and
//!   `auth-server <protocol> <port> <host>`: HTTP authentication
//!   ([`auth`]);
//! - `drafts-client <protocol> <base> <all | upload>` and
//!   `drafts-server <protocol> <port>`: resumable uploads,
//!   `Unencoded-Digest`, `No-Vary-Search` and 419 (Purpose Declined)
//!   ([`drafts`]).
//!
//! `capabilities` also names the extensions of [`FEATURES`] after the
//! protocols, which the harness runs over each of them.
//!
//! The WebSocket capabilities are `ws` (RFC 6455 over HTTP/1.1) and
//! `ws-h2c` (RFC 8441 over `h2c` with prior knowledge). Their client takes
//! a `ws://` URL and prints the server's greeting in the same shape, the
//! HTTP version being that of the handshake's response; their server also
//! accepts WebSocket handshakes, as [`websocket`] describes, and answers
//! other requests like the `http/1.1` or `h2c` server.

mod auth;
mod caldav;
mod carddav;
mod drafts;
mod fields;
mod groupware;
mod hints;
mod proxy;
mod schedule;
mod semantics;
mod webdav;
mod websocket;

use std::process::ExitCode;
use std::time::Duration;

use whitetext::client::Client;
use whitetext::query::AcceptQuery;
use whitetext::server::{Server, query};
use whitetext::{
    Body, HeaderMap, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri, incremental,
};

/// Protocols this peer can run, in the harness's names (`http/1.1` over
/// TCP, `h2c`, the WebSocket ones `ws` and `ws-h2c`, and the TLS ones
/// `http/1.1-tls` and `h2`).
const CAPABILITIES: &[&str] = &["http/1.1", "h2c", "ws", "ws-h2c"];

/// Extensions this peer can run over its protocols, in the harness's
/// names (`tests/e2e/groupware.py`): CalDAV (RFC 4791), CardDAV (RFC 6352),
/// collection synchronization (RFC 6578) and CalDAV scheduling (RFC
/// 6638), each as client and as server.
const FEATURES: &[&str] = &["caldav", "carddav", "webdav-sync", "caldav-scheduling"];

/// The capability of HTTP/2 over cleartext TCP.
const H2C: &str = "h2c";

/// The capability of WebSockets over HTTP/1.1 (RFC 6455).
const WS: &str = "ws";

/// The capability of WebSockets over `h2c` (RFC 8441).
const WS_H2C: &str = "ws-h2c";

/// The body the server answers with, the same as the harness's peers.
const BODY: &str = "whitetext-e2e\n";

/// The longest response body the client reads.
const MAX_BODY: usize = 1 << 20;

/// The media type of QUERY content that the server takes and the client
/// sends.
const QUERY_TYPE: &str = "text/plain";

/// How long the client waits for the whole exchange.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

const USAGE: &str = "usage: whitetext-e2e <capabilities | version | \
                     client <protocol> <url> | query <protocol> <url> | \
                     incremental <protocol> <url> | \
                     fields <protocol> <url> | \
                     server <protocol> <port> | hints <protocol> <url> | \
                     dav-client <protocol> <url> <basic | class2> | \
                     dav-server <protocol> <port> <root> | \
                     caldav-server <protocol> <port> <root> | \
                     caldav-client <protocol> <base> <whitetext | radicale> | \
                     carddav-client <protocol> <base> <whitetext | radicale> | \
                     schedule-client <protocol> <base> | \
                     semantics-client <protocol> <base> | \
                     semantics-server <protocol> <port> | \
                     auth-client <protocol> <scheme> <url> <secret> | \
                     auth-server <protocol> <port> <host> | \
                     drafts-client <protocol> <base> <all | upload> | \
                     drafts-server <protocol> <port>>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["capabilities"] => {
            for name in CAPABILITIES.iter().chain(FEATURES) {
                println!("{name}");
            }
            ExitCode::SUCCESS
        }
        ["version"] => {
            println!("whitetext-e2e {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["client", protocol, url] => match check_protocol(protocol) {
            Ok(()) if [WS, WS_H2C].contains(protocol) => {
                runtime(websocket::client(*protocol == WS_H2C, url))
            }
            Ok(()) => runtime(client(protocol, url, Output::Body)),
            Err(code) => code,
        },
        ["hints", protocol, url] => match check_protocol(protocol) {
            Ok(()) => runtime(client(protocol, url, Output::Hints)),
            Err(code) => code,
        },
        ["query", protocol, url] => match check_protocol(protocol) {
            Ok(()) => runtime(client(protocol, url, Output::Query)),
            Err(code) => code,
        },
        ["incremental", protocol, url] => match check_protocol(protocol) {
            Ok(()) => runtime(client(protocol, url, Output::Incremental)),
            Err(code) => code,
        },
        ["fields", protocol, url] => match check_protocol(protocol) {
            Ok(()) => runtime(client(protocol, url, Output::Fields)),
            Err(code) => code,
        },
        ["server", protocol, port] => {
            match check_protocol(protocol).and_then(|()| parse_port(port)) {
                Ok(port) => runtime(server(protocol, port)),
                Err(code) => code,
            }
        }
        ["dav-client", protocol, url, profile] => {
            if let Err(code) = check_protocol(protocol) {
                return code;
            }
            let Some(profile) = webdav::Profile::parse(profile) else {
                eprintln!("unknown profile `{profile}`\n{USAGE}");
                return ExitCode::from(2);
            };
            runtime(dav_client(protocol, url, profile))
        }
        ["dav-server", protocol, port, root] => {
            match check_protocol(protocol).and_then(|()| parse_port(port)) {
                Ok(port) => runtime(dav_server(protocol, port, root)),
                Err(code) => code,
            }
        }
        ["caldav-server", protocol, port, root] => {
            match check_proxy_protocol(protocol).and_then(|()| parse_port(port)) {
                Ok(port) => runtime(report(async {
                    groupware::server(*protocol == H2C, port, root)
                        .await
                        .map_err(|error| format!("groupware server failed: {error}"))
                })),
                Err(code) => code,
            }
        }
        [
            command @ ("caldav-client" | "carddav-client"),
            protocol,
            base,
            peer,
        ] => {
            if let Err(code) = check_proxy_protocol(protocol) {
                return code;
            }
            let Some(peer) = groupware::Peer::parse(peer) else {
                eprintln!("unknown peer `{peer}`\n{USAGE}");
                return ExitCode::from(2);
            };
            let http2 = *protocol == H2C;
            runtime(steps(async move |passed: &mut Vec<&'static str>| {
                if *command == "caldav-client" {
                    caldav::client(http2, base, peer, passed).await
                } else {
                    carddav::client(http2, base, peer, passed).await
                }
            }))
        }
        ["schedule-client", protocol, base] => match check_proxy_protocol(protocol) {
            Ok(()) => runtime(steps(async |passed: &mut Vec<&'static str>| {
                schedule::client(*protocol == H2C, base, passed).await
            })),
            Err(code) => code,
        },
        ["proxy-server", protocol, port] => {
            match check_proxy_protocol(protocol).and_then(|()| parse_port(port)) {
                Ok(port) => runtime(proxy::server(*protocol == H2C, port)),
                Err(code) => code,
            }
        }
        ["udp-client", protocol, template, target] => match check_proxy_protocol(protocol) {
            Ok(()) => runtime(proxy::udp_client(*protocol == H2C, template, target)),
            Err(code) => code,
        },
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
        ["auth-client", protocol, scheme, url, secret] => {
            if let Err(code) = check_protocol(protocol) {
                return code;
            }
            let Some(scheme) = auth::Scheme::parse(scheme) else {
                eprintln!("unknown scheme `{scheme}`\n{USAGE}");
                return ExitCode::from(2);
            };
            runtime(async {
                match auth::client(protocol, scheme, url, secret).await {
                    Ok(output) => {
                        print!("{output}");
                        ExitCode::SUCCESS
                    }
                    Err(failure) => {
                        eprintln!("{failure}");
                        ExitCode::FAILURE
                    }
                }
            })
        }
        ["auth-server", protocol, port, host] => {
            match check_protocol(protocol).and_then(|()| parse_port(port)) {
                Ok(port) => runtime(report(auth::server(protocol, port, host))),
                Err(code) => code,
            }
        }
        ["drafts-client", protocol, base, set] => match check_proxy_protocol(protocol) {
            Ok(()) => runtime(report(drafts::client(*protocol == H2C, base, set))),
            Err(code) => code,
        },
        ["drafts-server", protocol, port] => {
            match check_proxy_protocol(protocol).and_then(|()| parse_port(port)) {
                Ok(port) => runtime(report(drafts::server(*protocol == H2C, port))),
                Err(code) => code,
            }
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

/// Runs the steps of a client command, then prints the name of each step
/// that passed, one per line, and the failure, if any.
async fn steps<F>(run: F) -> ExitCode
where
    F: AsyncFnOnce(&mut Vec<&'static str>) -> Result<(), webdav::Failure>,
{
    let mut passed = Vec::new();
    let result = run(&mut passed).await;
    for step in passed {
        println!("{step}");
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("{failure}");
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

/// The proxy and groupware scenarios run over `http/1.1` and `h2c` only.
fn check_proxy_protocol(protocol: &str) -> Result<(), ExitCode> {
    check_protocol(protocol)?;
    if protocol == WS || protocol == WS_H2C {
        eprintln!("no proxy or groupware scenarios over {protocol}");
        return Err(ExitCode::from(2));
    }
    Ok(())
}

fn parse_port(port: &str) -> Result<u16, ExitCode> {
    port.parse().map_err(|_| {
        eprintln!("invalid port `{port}`\n{USAGE}");
        ExitCode::from(2)
    })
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

/// What the client prints of a response.
#[derive(Clone, Copy)]
enum Output {
    /// The body, a newline and the HTTP version.
    Body,
    /// What [`Output::Body`] prints, of a `QUERY` request with [`BODY`]
    /// as its content.
    Query,
    /// What [`Output::Body`] prints, of an incremental `POST`
    /// ([`incremental_exchange`]).
    Incremental,
    /// The summary of the header fields ([`fields::summary`]), then
    /// what [`Output::Body`] prints.
    Fields,
    /// The interim responses ([`hints::Received::lines`]), then what
    /// [`Output::Body`] prints.
    Hints,
}

async fn client(protocol: &str, url: &str, output: Output) -> ExitCode {
    let client = Client::builder()
        .http2_prior_knowledge(protocol == H2C)
        .build();
    let received = hints::Received::default();
    let exchange = async {
        if let Output::Incremental = output {
            let (status, version, body) = incremental_exchange(&client, url)
                .await
                .map_err(|error| format!("request failed: {error}"))?;
            return Ok((status, version, HeaderMap::new(), body));
        }
        let response = match output {
            Output::Hints => hints::get(&client, url, &received).await?,
            Output::Query => client
                .query(url, HeaderValue::from_static(QUERY_TYPE), BODY)
                .await
                .map_err(|error| format!("request failed: {error}"))?,
            Output::Body | Output::Fields | Output::Incremental => client
                .get(url)
                .await
                .map_err(|error| format!("request failed: {error}"))?,
        };
        let status = response.status();
        let version = response.head.version;
        let headers: HeaderMap = match output {
            Output::Body | Output::Hints | Output::Query | Output::Incremental => HeaderMap::new(),
            Output::Fields => response.head.headers.clone(),
        };
        let body = response
            .body
            .collect_limited(MAX_BODY)
            .await
            .map_err(|error| format!("request failed: {error}"))?;
        Ok::<_, String>((status, version, headers, body))
    };
    match tokio::time::timeout(CLIENT_TIMEOUT, exchange).await {
        Err(_) => {
            eprintln!("no response within {CLIENT_TIMEOUT:?}");
            ExitCode::FAILURE
        }
        Ok(Err(error)) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
        Ok(Ok((status, version, headers, body))) => {
            if !status.is_success() {
                eprintln!("{version} {status}");
                return ExitCode::FAILURE;
            }
            let summary = match output {
                Output::Body | Output::Query | Output::Incremental => String::new(),
                Output::Hints => received.lines(),
                Output::Fields => match fields::summary(&headers) {
                    Ok(summary) => summary,
                    Err(error) => {
                        eprintln!("{error}");
                        return ExitCode::FAILURE;
                    }
                },
            };
            let body = String::from_utf8_lossy(&body);
            let version = version.as_str().trim_start_matches("HTTP/");
            print!("{summary}{body}\n{version}");
            ExitCode::SUCCESS
        }
    }
}

async fn dav_client(protocol: &str, url: &str, profile: webdav::Profile) -> ExitCode {
    let mut passed = Vec::new();
    let result = webdav::client(protocol == H2C, url, profile, &mut passed).await;
    for step in passed {
        println!("{step}");
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("{failure}");
            ExitCode::FAILURE
        }
    }
}

async fn dav_server(protocol: &str, port: u16, root: &str) -> ExitCode {
    match webdav::server(protocol == H2C, port, root).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("WebDAV server failed: {error}");
            ExitCode::FAILURE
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

/// Answers `GET` and `HEAD` with [`BODY`] (and the fields of
/// [`fields::add`] for [`fields::PATH`]), `QUERY` with its content, an
/// incremental `POST` with an echo, and any other method with 405; `GET
/// /hints` gets 103 (Early Hints) first.
async fn answer(request: Request<Body>) -> Response<Body> {
    eprintln!(
        "{} {} {}",
        request.method(),
        request.head.path.as_ref().map_or("", |path| path.as_str()),
        request.head.version,
    );
    let accepted = AcceptQuery::parse(QUERY_TYPE.as_bytes()).ok();
    let mut response = if request.method() == &Method::QUERY {
        query_answer(request, accepted.as_ref()).await
    } else if request.method() == &Method::POST
        && incremental::wants_incremental(&request.head.headers)
    {
        incremental_echo(request)
    } else if request.method() == &Method::GET || request.method() == &Method::HEAD {
        if request.method() == &Method::GET {
            hints::send(&request).await;
        }
        get_answer(&request)
    } else {
        let mut head = ResponseHead::new(StatusCode::METHOD_NOT_ALLOWED);
        head.headers.insert(
            HeaderName::from_static("allow"),
            HeaderValue::from_static("GET, HEAD, QUERY, POST"),
        );
        Response::new(head, Body::empty())
    };
    // RFC 10008 §3: Accept-Query signals support for QUERY and the query
    // formats the resource takes; the field applies to every response.
    if let Some(value) = accepted.and_then(|accepted| accepted.to_header_value().ok()) {
        response
            .head
            .headers
            .insert(HeaderName::ACCEPT_QUERY, value);
    }
    response
}

/// The answer to `GET` and `HEAD`.
fn get_answer(request: &Request<Body>) -> Response<Body> {
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers.insert(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    let path = request.head.path.as_ref().map(|p| p.path());
    if path == Some(fields::PATH)
        && let Err(error) = fields::add(&mut head.headers)
    {
        eprintln!("cannot write the fields: {error}");
        return Response::new(
            ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR),
            Body::empty(),
        );
    }
    Response::new(head, Body::full(BODY))
}

/// Answers a QUERY request (RFC 10008) with its content, which must be
/// `text/plain`.
async fn query_answer(request: Request<Body>, accepted: Option<&AcceptQuery>) -> Response<Body> {
    if let Err(refusal) = query::check(&request, accepted) {
        return refusal;
    }
    match request.body.collect_limited(MAX_BODY).await {
        Ok(content) => {
            let mut head = ResponseHead::new(StatusCode::OK);
            head.headers.insert(
                HeaderName::CONTENT_TYPE,
                HeaderValue::from_static(QUERY_TYPE),
            );
            Response::new(head, Body::full(content))
        }
        Err(_) => Response::new(
            ResponseHead::new(StatusCode::CONTENT_TOO_LARGE),
            Body::empty(),
        ),
    }
}

/// Sends [`BODY`] in two pieces in an incremental `POST`, the second once
/// the first came back, and returns the status, version and echoed body.
async fn incremental_exchange(
    client: &Client,
    url: &str,
) -> Result<(StatusCode, whitetext::Version, Vec<u8>), whitetext::Error> {
    let uri = Uri::from_bytes(url.as_bytes())
        .map_err(|_| whitetext::Error::from(whitetext::ErrorKind::InvalidUri))?;
    let mut head = RequestHead::from_uri(Method::POST, uri);
    head.headers
        .insert(HeaderName::INCREMENTAL, incremental::header_value(true));
    let (mut sender, content) = Body::channel(1);
    let (first, second) = BODY.split_at(BODY.len() / 2);
    sender.send_data(first).await?;
    let response = client.request(Request::new(head, content)).await?;
    let status = response.status();
    let version = response.head.version;
    let mut body = response.body;
    let mut echoed = Vec::new();
    while echoed.len() < first.len() {
        match body.data().await {
            Some(data) => echoed.extend_from_slice(&data?),
            None => break,
        }
    }
    sender.send_data(second).await?;
    sender.finish();
    echoed.extend_from_slice(&body.collect_limited(MAX_BODY).await?);
    Ok((status, version, echoed))
}

/// Answers an incremental `POST` (RFC 10036) with its content, each piece
/// sent on as soon as it arrives, in a response marked `Incremental: ?1`.
fn incremental_echo(request: Request<Body>) -> Response<Body> {
    let (mut sender, body) = Body::channel(1);
    let mut content = request.body;
    tokio::spawn(async move {
        let mut total = 0;
        while let Some(data) = content.data().await {
            let Ok(data) = data else { return };
            total += data.len();
            if total > MAX_BODY || sender.send_data(data).await.is_err() {
                return;
            }
        }
        sender.finish();
    });
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers.insert(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    head.headers
        .insert(HeaderName::INCREMENTAL, incremental::header_value(true));
    Response::new(head, body)
}
