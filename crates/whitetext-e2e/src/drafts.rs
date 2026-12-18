//! The Internet-Draft scenarios: resumable uploads
//! (draft-ietf-httpbis-resumable-upload-16), `Unencoded-Digest`
//! (draft-ietf-httpbis-unencoded-digest-05), `No-Vary-Search`
//! (draft-ietf-httpbis-no-vary-search-11) and 419 (Purpose Declined,
//! draft-ietf-httpbis-pre-denied-01).
//!
//! `drafts-server <protocol> <port>` serves, behind
//! [`DeclinePurpose::prefetch`] and [`ResumableUploads`] (upload resources
//! under `/uploads`):
//!
//! - `POST`/`PUT /files`: the target of uploads, answering 201 with
//!   `<n> bytes <checksum>` for the representation it got;
//! - `GET /digest`: [`BODY`] with the integrity fields that
//!   `Want-*-Digest` ask for; `POST /digest`: checks the request's
//!   integrity fields and answers `verified` or 400;
//! - `GET /search`: a response numbered by a counter, fresh for a minute,
//!   with `No-Vary-Search: params=("utm")`;
//! - `OPTIONS`: 204; any other `GET`: [`BODY`].
//!
//! `drafts-client <protocol> <base> <all | upload>` checks them from the
//! whitetext client and prints `PASS <check>` or `FAIL <check>: <why>` for
//! each; `upload` runs the upload checks only (through a reverse proxy).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use whitetext::client::{Client, MemoryCache, UploadOptions};
use whitetext::integrity::Integrity;
use whitetext::resumable_upload::upload_complete;
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::digest_fields::IntegrityField;
use whitetext::server::{DeclinePurpose, ResumableUploads, Server};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri, pre_denied,
};

use crate::BODY;

/// How long the client may take for all its checks.
const TIMEOUT: Duration = Duration::from_secs(60);
/// The size of the uploaded representation: large enough for progress
/// interim responses.
const UPLOAD_SIZE: usize = 256 * 1024;
/// The prefix of the upload resources.
const UPLOADS: &str = "/uploads";

type Failure = String;

/// The representation the client uploads.
fn representation() -> Vec<u8> {
    (0..UPLOAD_SIZE).map(|i| (i * 7 % 251) as u8).collect()
}

/// A checksum both sides compute: the sum of the bytes, modulo 2^32.
fn checksum(data: &[u8]) -> u32 {
    data.iter()
        .fold(0u32, |sum, &byte| sum.wrapping_add(u32::from(byte)))
}

pub(crate) async fn server(h2: bool, port: u16) -> Result<(), Failure> {
    let server = Server::builder()
        .http2(h2)
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("drafts server on port {port}");
    let uploads = ResumableUploads::new(route, UPLOADS).progress_interval(64 * 1024);
    server
        .serve(DeclinePurpose::prefetch(uploads))
        .await
        .map_err(|error| format!("server failed: {error}"))
}

static SEARCHES: AtomicU64 = AtomicU64::new(0);

fn integrity() -> Integrity {
    Integrity::new(provider())
}

fn text(status: StatusCode, body: impl Into<Vec<u8>>) -> Response<Body> {
    let mut head = ResponseHead::new(status);
    head.headers.insert(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    Response::new(head, Body::full(body))
}

async fn route(request: Request<Body>) -> Response<Body> {
    let method = request.method().clone();
    let path = request
        .head
        .path
        .as_ref()
        .map_or(String::new(), |p| p.path().to_owned());
    eprintln!("{method} {path} {}", request.head.version);
    match (&method, path.as_str()) {
        (&Method::OPTIONS, _) => {
            let mut head = ResponseHead::new(StatusCode::NO_CONTENT);
            head.headers.insert(
                HeaderName::ALLOW,
                HeaderValue::from_static("GET, HEAD, POST, PUT, OPTIONS"),
            );
            Response::new(head, Body::empty())
        }
        (&Method::POST | &Method::PUT, "/files") => {
            match request.body.collect_limited(2 * UPLOAD_SIZE).await {
                Ok(data) => text(
                    StatusCode::CREATED,
                    format!("{} bytes {}\n", data.len(), checksum(&data)),
                ),
                Err(_) => text(StatusCode::BAD_REQUEST, "unreadable content\n"),
            }
        }
        (&Method::GET | &Method::HEAD, "/digest") => {
            let response = text(StatusCode::OK, BODY);
            integrity().answer_preferences(&request.head, response)
        }
        (&Method::POST, "/digest") => {
            let checked = integrity()
                .require(IntegrityField::Unencoded)
                .verify_request(request);
            match checked.body.collect_limited(UPLOAD_SIZE).await {
                Ok(_) => text(StatusCode::OK, "verified\n"),
                Err(error) => text(StatusCode::BAD_REQUEST, format!("{error}\n")),
            }
        }
        (&Method::GET, "/search") => {
            let n = SEARCHES.fetch_add(1, Ordering::Relaxed);
            let mut response = text(StatusCode::OK, format!("search {n}\n"));
            let headers = &mut response.head.headers;
            headers.insert(
                HeaderName::CACHE_CONTROL,
                HeaderValue::from_static("max-age=60"),
            );
            headers.insert(
                HeaderName::NO_VARY_SEARCH,
                HeaderValue::from_static("params=(\"utm\")"),
            );
            response
        }
        (&Method::GET | &Method::HEAD, _) => text(StatusCode::OK, BODY),
        _ => text(StatusCode::METHOD_NOT_ALLOWED, ""),
    }
}

fn uri(base: &str, path: &str) -> Result<Uri, Failure> {
    let url = format!("{base}{path}");
    Uri::from_bytes(url.as_bytes()).map_err(|_| format!("invalid URL {url}"))
}

async fn read(response: Response<Body>) -> Result<(StatusCode, ResponseHead, String), Failure> {
    let (head, body) = response.into_parts();
    let body = body
        .collect_limited(UPLOAD_SIZE)
        .await
        .map_err(|error| format!("cannot read the body: {error}"))?;
    Ok((
        head.status,
        head,
        String::from_utf8_lossy(&body).into_owned(),
    ))
}

/// An upload of [`representation`], optimistic or careful; `direct` when
/// no proxy may hide the 104 response.
async fn upload(client: &Client, base: &str, careful: bool, direct: bool) -> Result<(), Failure> {
    let data = representation();
    let expected = format!("{} bytes {}\n", data.len(), checksum(&data));
    let head = RequestHead::from_uri(Method::POST, uri(base, "/files")?);
    let options = UploadOptions::new()
        .careful(careful)
        .retry_delay(Duration::from_millis(100));
    let response = client
        .upload(head, data, &options)
        .await
        .map_err(|error| format!("upload failed: {error}"))?;
    let (status, head, body) = read(response).await?;
    if status != StatusCode::CREATED || body != expected {
        return Err(format!("{status} {body:?}, expected 201 {expected:?}"));
    }
    // Behind a proxy that hides the interop version, an optimistic upload
    // is a conventional one, whose response has no Upload-Complete.
    if upload_complete(&head.headers) != Some(true) && (careful || direct) {
        return Err("the final response lacks Upload-Complete: ?1".into());
    }
    Ok(())
}

async fn prefetch(client: &Client, base: &str) -> Result<(), Failure> {
    let mut head = RequestHead::from_uri(Method::GET, uri(base, "/")?);
    pre_denied::mark_prefetch(&mut head.headers);
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .map_err(|error| format!("request failed: {error}"))?;
    // The client empties 419 bodies itself, so the content is checked by
    // curl (`tests/e2e/drafts.py`).
    let (status, head, body) = read(response).await?;
    if status != StatusCode::PURPOSE_DECLINED || !body.is_empty() {
        return Err(format!("{status} {body:?}, expected 419 and no content"));
    }
    if head
        .headers
        .get(HeaderName::CACHE_CONTROL)
        .map(HeaderValue::as_bytes)
        != Some(b"no-store")
    {
        return Err("419 without Cache-Control: no-store".into());
    }
    Ok(())
}

async fn digest(client: &Client, base: &str) -> Result<(), Failure> {
    let checker = integrity().require(IntegrityField::Unencoded);
    let mut head = RequestHead::from_uri(Method::GET, uri(base, "/digest")?);
    head.headers.insert(
        IntegrityField::Unencoded.preference_name(),
        HeaderValue::from_static("sha-256=10"),
    );
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .map_err(|error| format!("request failed: {error}"))?;
    let response = checker.verify_response(&Method::GET, response);
    let (status, _, body) = read(response).await?;
    if status != StatusCode::OK || body != BODY {
        return Err(format!("{status} {body:?}, expected 200 {BODY:?}"));
    }
    // The other direction: a request with Unencoded-Digest.
    let head = RequestHead::from_uri(Method::POST, uri(base, "/digest")?);
    let request = integrity().add_to_request(
        Request::new(head, Body::full(BODY)),
        &[IntegrityField::Unencoded],
    );
    let response = client
        .request(request)
        .await
        .map_err(|error| format!("request failed: {error}"))?;
    let (status, _, body) = read(response).await?;
    if status != StatusCode::OK || body != "verified\n" {
        return Err(format!("{status} {body:?}, expected 200 \"verified\\n\""));
    }
    Ok(())
}

async fn search(h2: bool, base: &str) -> Result<(), Failure> {
    let client = Client::builder()
        .http2_prior_knowledge(h2)
        .cache(MemoryCache::new(1 << 20))
        .build();
    let mut bodies = Vec::new();
    for path in ["/search?q=e2e&utm=a", "/search?utm=b&q=e2e"] {
        let response = client
            .get(&format!("{base}{path}"))
            .await
            .map_err(|error| format!("request failed: {error}"))?;
        let (status, _, body) = read(response).await?;
        if status != StatusCode::OK {
            return Err(format!("{path}: {status}"));
        }
        bodies.push(body);
    }
    if bodies[0] != bodies[1] {
        return Err(format!(
            "{:?} then {:?}: the second was not served from the cache",
            bodies[0], bodies[1]
        ));
    }
    let other = client
        .get(&format!("{base}/search?q=other"))
        .await
        .map_err(|error| format!("request failed: {error}"))?;
    let (_, _, body) = read(other).await?;
    if body == bodies[0] {
        return Err("a different query was served from the cache".into());
    }
    Ok(())
}

pub(crate) async fn client(h2: bool, base: &str, set: &str) -> Result<(), Failure> {
    let all = match set {
        "all" => true,
        "upload" => false,
        _ => return Err(format!("unknown check set `{set}`")),
    };
    let checks = async {
        let client = Client::builder().http2_prior_knowledge(h2).build();
        let mut results = vec![
            ("upload optimistic", upload(&client, base, false, all).await),
            ("upload careful", upload(&client, base, true, all).await),
        ];
        if all {
            results.push(("prefetch", prefetch(&client, base).await));
            results.push(("unencoded-digest", digest(&client, base).await));
            results.push(("no-vary-search", search(h2, base).await));
        }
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
