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
//! - `query <protocol> <url>`: as `client`, but sends a `QUERY` request
//!   (RFC 10008) with [`BODY`] as its `text/plain` content;
//! - `incremental <protocol> <url>`: as `client`, but sends a `POST` marked
//!   `Incremental: ?1` (RFC 10036) whose content is [`BODY`] in two
//!   pieces, and sends the second piece only once the server echoed the
//!   first, so the exchange fails unless both directions move content
//!   while the request is open;
//! - `server <protocol> <port>`: answers `GET` and `HEAD` for any path on
//!   `port` with [`BODY`], `QUERY` with `text/plain` content with that
//!   content, and a `POST` marked `Incremental: ?1` by echoing each piece
//!   of its content as it arrives, until it is stopped. Its responses advertise
//!   `Accept-Query: text/plain`. With `http/1.1` the server speaks HTTP/1.1
//!   only; with `h2c` it also accepts the HTTP/2 preface and
//!   `Upgrade: h2c`.

use std::process::ExitCode;
use std::time::Duration;

use hypertxt::client::Client;
use hypertxt::query::AcceptQuery;
use hypertxt::server::{Server, query};
use hypertxt::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri, incremental,
};

/// Protocols this peer can run, in the harness's names (`http/1.1` over
/// TCP, `h2c`, and the TLS ones `http/1.1-tls` and `h2`).
const CAPABILITIES: &[&str] = &["http/1.1", "h2c"];

/// The capability of HTTP/2 over cleartext TCP.
const H2C: &str = "h2c";

/// The body the server answers with, the same as the harness's peers.
const BODY: &str = "hypertxt-e2e\n";

/// The longest response body the client reads.
const MAX_BODY: usize = 1 << 20;

/// How long the client waits for the whole exchange.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

/// The media type of QUERY content that the server takes and the client
/// sends.
const QUERY_TYPE: &str = "text/plain";

const USAGE: &str = "usage: hypertxt-e2e <capabilities | version | \
                     client <protocol> <url> | query <protocol> <url> | \
                     incremental <protocol> <url> | server <protocol> <port>>";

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
            Ok(()) => runtime(client(protocol, url, Method::GET)),
            Err(code) => code,
        },
        ["query", protocol, url] => match check_protocol(protocol) {
            Ok(()) => runtime(client(protocol, url, Method::QUERY)),
            Err(code) => code,
        },
        ["incremental", protocol, url] => match check_protocol(protocol) {
            Ok(()) => runtime(client(protocol, url, Method::POST)),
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
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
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

async fn client(protocol: &str, url: &str, method: Method) -> ExitCode {
    let client = Client::builder()
        .http2_prior_knowledge(protocol == H2C)
        .build();
    let exchange = async {
        if method == Method::POST {
            return incremental_exchange(&client, url).await;
        }
        let response = if method == Method::QUERY {
            client
                .query(url, HeaderValue::from_static(QUERY_TYPE), BODY)
                .await?
        } else {
            client.get(url).await?
        };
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

/// Sends [`BODY`] in two pieces in an incremental `POST`, the second once
/// the first came back, and returns the status, version and echoed body.
async fn incremental_exchange(
    client: &Client,
    url: &str,
) -> Result<(StatusCode, hypertxt::Version, Vec<u8>), hypertxt::Error> {
    let uri = Uri::from_bytes(url.as_bytes())
        .map_err(|_| hypertxt::Error::from(hypertxt::ErrorKind::InvalidUri))?;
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

async fn server(protocol: &str, port: u16) -> ExitCode {
    let server = Server::builder()
        .http2(protocol == H2C)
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
    match server.serve(answer).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("server failed: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Answers `GET` and `HEAD` with [`BODY`], `QUERY` with its content, and
/// any other method with 405.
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
        let mut head = ResponseHead::new(StatusCode::OK);
        head.headers.insert(
            HeaderName::CONTENT_TYPE,
            HeaderValue::from_static("text/plain"),
        );
        Response::new(head, Body::full(BODY))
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
