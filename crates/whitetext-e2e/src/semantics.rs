//! HTTP semantics and caching scenarios (RFC 9110, RFC 9111): conditional
//! requests, ranges, redirects, content negotiation and the client cache.
//!
//! - `semantics-server <protocol> <port>` serves [`FILE`] with validators,
//!   preconditions and ranges, [`REDIRECT`] to it, [`NEGOTIATE`], which
//!   offers JSON and plain text, and the caching extension routes
//!   ([`crate::caching`]);
//! - `semantics-client <protocol> <base>` runs the client checks against
//!   a server that has [`FILE`] and [`REDIRECT`] (the suites' servers and
//!   the semantics server), and prints a `PASS` or `FAIL` line per check;
//!   it fails when any check failed.

use std::time::Duration;

use whitetext::client::{Client, MemoryCache};
use whitetext::conditional::{Preconditions, Validators};
use whitetext::date::HttpDate;
use whitetext::etag::EntityTag;
use whitetext::media_type::MediaType;
use whitetext::server::{Server, check_preconditions, choose_media_type, respond_with_ranges};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

use crate::{BODY, H2C, MAX_BODY};

/// A static file with validators on every server of the scenarios.
pub(crate) const FILE: &str = "/e2e.txt";
/// Redirects to [`FILE`] with 301.
pub(crate) const REDIRECT: &str = "/redirect";
/// Offers `application/json` and `text/plain`.
pub(crate) const NEGOTIATE: &str = "/negotiate";

/// The entity tag and modification time of [`FILE`] on the semantics
/// server.
const ETAG: &str = "e2e-1";
const LAST_MODIFIED: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z

/// How long the client waits for all checks.
const TIMEOUT: Duration = Duration::from_secs(30);

/// A failed check: what was expected and what came.
type Failure = String;

/// Runs the client checks against `base` (scheme and authority) and
/// prints a line per passed check.
pub(crate) async fn client(protocol: &str, base: &str) -> Result<(), Failure> {
    let checks = async {
        let h2 = protocol == H2C;
        let results = [
            ("conditional", conditional(h2, base).await),
            ("range", range(h2, base).await),
            ("redirect", redirect(h2, base).await),
            ("cache", cache(h2, base).await),
        ];
        let mut failed = Vec::new();
        for (name, result) in results {
            match result {
                Ok(()) => println!("PASS {name}"),
                Err(failure) => {
                    println!("FAIL {name}: {failure}");
                    failed.push(name);
                }
            }
        }
        if failed.is_empty() {
            Ok(())
        } else {
            Err(format!("checks failed: {}", failed.join(", ")))
        }
    };
    tokio::time::timeout(TIMEOUT, checks)
        .await
        .map_err(|_| format!("no result within {TIMEOUT:?}"))?
}

fn builder(h2: bool) -> whitetext::client::Builder {
    Client::builder().http2_prior_knowledge(h2)
}

/// `GET base + path` with `fields`; the response and its body.
async fn get(
    client: &Client,
    base: &str,
    path: &str,
    fields: &[(HeaderName, &[u8])],
) -> Result<(Response<Body>, Vec<u8>), Failure> {
    let url = format!("{base}{path}");
    let uri = Uri::from_bytes(url.as_bytes()).map_err(|_| format!("invalid URL {url}"))?;
    let mut head = RequestHead::from_uri(Method::GET, uri);
    for (name, value) in fields {
        let value = HeaderValue::from_bytes(value).map_err(|_| "invalid field".to_owned())?;
        head.headers.append(name.clone(), value);
    }
    let mut response = client
        .request(Request::new(head, Body::empty()))
        .await
        .map_err(|error| format!("GET {path}: {error}"))?;
    let body = std::mem::replace(&mut response.body, Body::empty())
        .collect_limited(MAX_BODY)
        .await
        .map_err(|error| format!("GET {path}: {error}"))?;
    Ok((response, body))
}

fn expect_status(what: &str, response: &Response<Body>, status: StatusCode) -> Result<(), Failure> {
    if response.status() == status {
        Ok(())
    } else {
        Err(format!("{what}: {}, expected {status}", response.status()))
    }
}

fn field<'a>(response: &'a Response<Body>, name: &HeaderName) -> Option<&'a [u8]> {
    response.headers().get(name).map(HeaderValue::as_bytes)
}

/// The validators of [`FILE`] answer `If-None-Match` and
/// `If-Modified-Since` with 304 (RFC 9110 §13).
async fn conditional(h2: bool, base: &str) -> Result<(), Failure> {
    let client = builder(h2).build();
    let (response, body) = get(&client, base, FILE, &[]).await?;
    expect_status("GET", &response, StatusCode::OK)?;
    if body != BODY.as_bytes() {
        return Err(format!("GET: body {body:?}"));
    }
    let etag = field(&response, &HeaderName::ETAG)
        .ok_or("GET: no ETag")?
        .to_vec();
    let (response, body) = get(&client, base, FILE, &[(HeaderName::IF_NONE_MATCH, &etag)]).await?;
    expect_status("If-None-Match", &response, StatusCode::NOT_MODIFIED)?;
    if !body.is_empty() {
        return Err("If-None-Match: a 304 with content".to_owned());
    }
    // Another tag does not match.
    let other: &[u8] = b"\"other\"";
    let (response, _) = get(&client, base, FILE, &[(HeaderName::IF_NONE_MATCH, other)]).await?;
    expect_status("If-None-Match (other tag)", &response, StatusCode::OK)?;
    let (response, _) = get(&client, base, FILE, &[]).await?;
    let modified = field(&response, &HeaderName::LAST_MODIFIED)
        .ok_or("GET: no Last-Modified")?
        .to_vec();
    let (response, _) = get(
        &client,
        base,
        FILE,
        &[(HeaderName::IF_MODIFIED_SINCE, &modified)],
    )
    .await?;
    expect_status("If-Modified-Since", &response, StatusCode::NOT_MODIFIED)?;
    // A date before the modification is not.
    let before: &[u8] = b"Thu, 01 Jan 1970 00:00:01 GMT";
    let (response, _) = get(
        &client,
        base,
        FILE,
        &[(HeaderName::IF_MODIFIED_SINCE, before)],
    )
    .await?;
    expect_status("If-Modified-Since (earlier)", &response, StatusCode::OK)
}

/// One range is a 206 with `Content-Range` (RFC 9110 §14).
async fn range(h2: bool, base: &str) -> Result<(), Failure> {
    let client = builder(h2).build();
    let (response, body) = get(&client, base, FILE, &[(HeaderName::RANGE, b"bytes=0-3")]).await?;
    expect_status("Range", &response, StatusCode::PARTIAL_CONTENT)?;
    let expected = format!("bytes 0-3/{}", BODY.len());
    if field(&response, &HeaderName::CONTENT_RANGE) != Some(expected.as_bytes()) {
        return Err(format!(
            "Range: Content-Range {:?}, expected {expected}",
            field(&response, &HeaderName::CONTENT_RANGE).map(String::from_utf8_lossy)
        ));
    }
    if body != BODY.as_bytes()[..4] {
        return Err(format!("Range: body {body:?}"));
    }
    Ok(())
}

/// [`REDIRECT`] is a 301 to [`FILE`], which the client follows when
/// asked to (RFC 9110 §15.4).
async fn redirect(h2: bool, base: &str) -> Result<(), Failure> {
    let (response, _) = get(&builder(h2).build(), base, REDIRECT, &[]).await?;
    expect_status(
        "redirect not followed",
        &response,
        StatusCode::MOVED_PERMANENTLY,
    )?;
    let location = field(&response, &HeaderName::LOCATION).unwrap_or_default();
    if !location.ends_with(FILE.as_bytes()) {
        return Err(format!(
            "redirect: Location {:?}",
            String::from_utf8_lossy(location)
        ));
    }
    let client = builder(h2).follow_redirects(5).build();
    let (response, body) = get(&client, base, REDIRECT, &[]).await?;
    expect_status("redirect followed", &response, StatusCode::OK)?;
    if body != BODY.as_bytes() {
        return Err(format!("redirect: body {body:?}"));
    }
    Ok(())
}

/// A second `GET` of [`FILE`] comes from the client's cache, fresh or
/// revalidated, which `Age` shows (RFC 9111 §4, §5.1).
async fn cache(h2: bool, base: &str) -> Result<(), Failure> {
    let cache = MemoryCache::new(1 << 20);
    let client = builder(h2).cache(cache.clone()).build();
    let (response, _) = get(&client, base, FILE, &[]).await?;
    expect_status("first GET", &response, StatusCode::OK)?;
    // `Age` must come from the cache, not from the origin.
    if field(&response, &HeaderName::AGE).is_some() {
        return Err("first GET: the origin sends Age".to_owned());
    }
    if cache.is_empty() {
        return Err("first GET: not stored".to_owned());
    }
    let (response, body) = get(&client, base, FILE, &[]).await?;
    expect_status("second GET", &response, StatusCode::OK)?;
    if body != BODY.as_bytes() {
        return Err(format!("second GET: body {body:?}"));
    }
    if field(&response, &HeaderName::AGE).is_none() {
        return Err("second GET: not served from the cache (no Age)".to_owned());
    }
    Ok(())
}

/// Serves the semantics routes on `port` until stopped.
pub(crate) async fn server(protocol: &str, port: u16) -> Result<(), Failure> {
    let server = Server::builder()
        .http2(protocol == H2C)
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("semantics server on port {port} ({protocol})");
    crate::caching::start();
    server
        .serve(answer)
        .await
        .map_err(|error| format!("server failed: {error}"))
}

async fn answer(request: Request<Body>) -> Response<Body> {
    let path = request
        .head
        .path
        .as_ref()
        .map_or("", |path| path.path())
        .to_owned();
    eprintln!("{} {path} {}", request.method(), request.head.version);
    match path.as_str() {
        FILE => file(&request.head),
        REDIRECT => {
            let mut head = ResponseHead::new(StatusCode::MOVED_PERMANENTLY);
            head.headers
                .append(HeaderName::LOCATION, HeaderValue::from_static(FILE));
            Response::new(head, Body::empty())
        }
        NEGOTIATE => negotiate(&request.head),
        path if path.starts_with(crate::caching::PREFIX) => {
            crate::caching::answer(&request.head, path)
        }
        _ => Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty()),
    }
}

/// [`BODY`] with an entity tag and a modification time, honouring
/// preconditions and ranges.
fn file(request: &RequestHead) -> Response<Body> {
    let (Ok(etag), Some(modified)) = (
        EntityTag::strong(ETAG),
        HttpDate::from_unix_secs(LAST_MODIFIED),
    ) else {
        return Response::new(
            ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR),
            Body::empty(),
        );
    };
    let mut ok = ResponseHead::new(StatusCode::OK);
    ok.headers.append(HeaderName::ETAG, etag.to_header_value());
    ok.headers
        .append(HeaderName::LAST_MODIFIED, modified.to_header_value());
    ok.headers.append(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    let preconditions = Preconditions::from_headers(&request.headers);
    // With the response date, a date `If-Range` can apply (RFC 9110
    // §13.1.5).
    let current = Validators::new()
        .etag(&etag)
        .last_modified(modified)
        .date(whitetext::clock::now());
    if let Some(response) = check_preconditions(request, &preconditions, &current, &ok) {
        return response;
    }
    respond_with_ranges(
        request,
        &preconditions,
        &current,
        ok,
        BODY.as_bytes().to_vec(),
    )
}

/// JSON or plain text, as `Accept` prefers, or 406.
fn negotiate(request: &RequestHead) -> Response<Body> {
    let (Ok(json), Ok(text)) = (
        MediaType::parse(MediaType::APPLICATION_JSON.as_bytes()),
        MediaType::parse(MediaType::TEXT_PLAIN.as_bytes()),
    ) else {
        return Response::new(
            ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR),
            Body::empty(),
        );
    };
    let available = [json, text];
    let index = match choose_media_type(request, &available) {
        Ok(index) => index,
        Err(response) => return response,
    };
    let (content_type, body) = match available.get(index).map(MediaType::essence) {
        Some(MediaType::APPLICATION_JSON) => ("application/json", "{\"e2e\":true}"),
        _ => ("text/plain", "e2e"),
    };
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers.append(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static(content_type),
    );
    head.headers
        .append(HeaderName::VARY, HeaderValue::from_static("accept"));
    Response::new(head, Body::from(body))
}
