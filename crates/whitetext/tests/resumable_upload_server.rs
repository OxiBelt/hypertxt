//! `server::ResumableUploads` (draft-ietf-httpbis-resumable-upload-16),
//! driven by plain client requests and a raw connection.

#![cfg(all(feature = "h1", feature = "resumable-upload"))]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use whitetext::client::Client;
use whitetext::resumable_upload::{
    self, Limits, PARTIAL_UPLOAD, upload_complete, upload_length, upload_offset,
};
use whitetext::server::{ResumableUploads, Server};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// The representations the target resource received, with their method
/// and whether they had upload fields.
type Received = Arc<Mutex<Vec<(Method, Vec<u8>, bool)>>>;

async fn start(limits: Limits) -> (SocketAddr, Received) {
    start_with(limits, "/uploads", 64, Duration::from_secs(3600)).await
}

async fn start_with(
    limits: Limits,
    prefix: &str,
    max_uploads: usize,
    lifetime: Duration,
) -> (SocketAddr, Received) {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let received = Received::default();
    let seen = Arc::clone(&received);
    let files = move |request: Request<Body>| {
        let seen = Arc::clone(&seen);
        async move {
            let method = request.head.method.clone();
            let fields = request.headers().contains(HeaderName::UPLOAD_COMPLETE)
                || request.headers().contains(HeaderName::CONTENT_LENGTH);
            let data = request.body.collect().await.unwrap();
            let size = data.len();
            seen.lock().unwrap().push((method, data, fields));
            let mut head = ResponseHead::new(StatusCode::CREATED);
            head.headers
                .insert(HeaderName::LOCATION, HeaderValue::from_static("/files/1"));
            Response::new(head, Body::from(format!("{size} bytes")))
        }
    };
    let service = ResumableUploads::new(files, prefix)
        .limits(limits)
        .max_uploads(max_uploads)
        .lifetime(lifetime)
        .progress_interval(1);
    tokio::spawn(server.serve(service));
    (addr, received)
}

fn uri(addr: SocketAddr, path: &str) -> Uri {
    Uri::from_bytes(format!("http://{addr}{path}").as_bytes()).unwrap()
}

fn request(
    addr: SocketAddr,
    method: Method,
    path: &str,
    fields: &[(HeaderName, &'static str)],
    body: &[u8],
) -> Request<Body> {
    let mut head = RequestHead::from_uri(method, uri(addr, path));
    for (name, value) in fields {
        head.headers
            .insert(name.clone(), HeaderValue::from_static(value));
    }
    Request::new(head, Body::from(body.to_vec()))
}

const VERSION: (HeaderName, &str) = (HeaderName::UPLOAD_DRAFT_INTEROP_VERSION, "11");

fn location(head: &ResponseHead) -> String {
    let value = head.headers.get(HeaderName::LOCATION).unwrap();
    std::str::from_utf8(value.as_bytes()).unwrap().to_owned()
}

#[tokio::test]
async fn optimistic_upload_announces_the_resource() {
    let (addr, received) = start(Limits::none()).await;
    let interims = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&interims);
    let response = Client::new()
        .request_with_informational(
            request(
                addr,
                Method::POST,
                "/files",
                &[(HeaderName::UPLOAD_COMPLETE, "?1"), VERSION],
                b"0123456789",
            ),
            move |head| kept.lock().unwrap().push(head),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(upload_complete(response.headers()), Some(true));
    assert_eq!(location(&response.head), "/files/1");
    assert_eq!(response.body.collect().await.unwrap(), b"10 bytes");
    let announce = interims.lock().unwrap()[0].clone();
    let announce = &announce;
    assert_eq!(announce.status, StatusCode::UPLOAD_RESUMPTION_SUPPORTED);
    let resource = location(announce);
    assert!(resource.starts_with("/uploads/") && resource.len() == 9 + 32);
    assert!(resumable_upload::has_interop_version(&announce.headers));
    // max-age counts down from the lifetime, in whole seconds.
    let limits = announce.headers.get(HeaderName::UPLOAD_LIMIT).unwrap();
    let limits = Limits::parse(limits.as_bytes()).unwrap();
    assert_eq!(limits.max_size, Some(8 * 1024 * 1024));
    assert!(matches!(limits.max_age, Some(3599 | 3600)));
    // The target resource got the representation as a plain request.
    assert_eq!(
        received.lock().unwrap().as_slice(),
        &[(Method::POST, b"0123456789".to_vec(), false)]
    );
    // The completed upload says so, without its data.
    let done = Client::new()
        .request(request(addr, Method::HEAD, &resource, &[VERSION], b""))
        .await
        .unwrap();
    assert_eq!(done.status(), StatusCode::NO_CONTENT);
    assert_eq!(upload_complete(done.headers()), Some(true));
    assert_eq!(upload_offset(done.headers()), Some(10));
    // Appending to it is refused.
    let late = Client::new()
        .request(request(
            addr,
            Method::PATCH,
            &resource,
            &[
                (HeaderName::CONTENT_TYPE, PARTIAL_UPLOAD),
                (HeaderName::UPLOAD_OFFSET, "10"),
                (HeaderName::UPLOAD_COMPLETE, "?1"),
            ],
            b"x",
        ))
        .await
        .unwrap();
    assert_eq!(late.status(), StatusCode::BAD_REQUEST);
    assert_eq!(received.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn careful_upload_in_parts() {
    let (addr, received) = start(Limits::none()).await;
    let client = Client::new();
    let created = client
        .request(request(
            addr,
            Method::PUT,
            "/files/a",
            &[
                (HeaderName::UPLOAD_COMPLETE, "?0"),
                (HeaderName::UPLOAD_LENGTH, "8"),
                VERSION,
            ],
            b"",
        ))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    assert_eq!(upload_complete(created.headers()), Some(false));
    let resource = location(&created.head);

    let offset = client
        .request(request(addr, Method::HEAD, &resource, &[VERSION], b""))
        .await
        .unwrap();
    assert_eq!(offset.status(), StatusCode::NO_CONTENT);
    assert_eq!(upload_offset(offset.headers()), Some(0));
    assert_eq!(upload_length(offset.headers()), Some(8));
    assert_eq!(
        offset.headers().get(HeaderName::CACHE_CONTROL).unwrap(),
        "no-store"
    );

    let part = client
        .request(request(
            addr,
            Method::PATCH,
            &resource,
            &[
                (HeaderName::CONTENT_TYPE, PARTIAL_UPLOAD),
                (HeaderName::UPLOAD_OFFSET, "0"),
                (HeaderName::UPLOAD_COMPLETE, "?0"),
            ],
            b"abcd",
        ))
        .await
        .unwrap();
    assert_eq!(part.status(), StatusCode::NO_CONTENT);
    assert_eq!(upload_offset(part.headers()), Some(4));

    // A wrong offset gets 409 with the problem type.
    let conflict = client
        .request(request(
            addr,
            Method::PATCH,
            &resource,
            &[
                (HeaderName::CONTENT_TYPE, PARTIAL_UPLOAD),
                (HeaderName::UPLOAD_OFFSET, "2"),
                (HeaderName::UPLOAD_COMPLETE, "?1"),
            ],
            b"cdefgh",
        ))
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_eq!(upload_offset(conflict.headers()), Some(4));
    assert_eq!(
        conflict.headers().get(HeaderName::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
    let problem = conflict.body.collect().await.unwrap();
    let problem = String::from_utf8(problem).unwrap();
    assert!(problem.contains("mismatching-upload-offset"), "{problem}");
    assert!(problem.contains("\"expected-offset\":4"), "{problem}");

    let done = client
        .request(request(
            addr,
            Method::PATCH,
            &resource,
            &[
                (HeaderName::CONTENT_TYPE, PARTIAL_UPLOAD),
                (HeaderName::UPLOAD_OFFSET, "4"),
                (HeaderName::UPLOAD_COMPLETE, "?1"),
            ],
            b"efgh",
        ))
        .await
        .unwrap();
    assert_eq!(done.status(), StatusCode::CREATED);
    assert_eq!(upload_complete(done.headers()), Some(true));
    assert_eq!(done.body.collect().await.unwrap(), b"8 bytes");
    let received = received.lock().unwrap();
    assert_eq!(
        received.as_slice(),
        &[(Method::PUT, b"abcdefgh".to_vec(), false)]
    );
}

#[tokio::test]
async fn cancellation_and_methods() {
    let (addr, received) = start(Limits::none()).await;
    let client = Client::new();
    let created = client
        .request(request(
            addr,
            Method::POST,
            "/files",
            &[(HeaderName::UPLOAD_COMPLETE, "?0"), VERSION],
            b"abc",
        ))
        .await
        .unwrap();
    let resource = location(&created.head);
    let other = client
        .request(request(addr, Method::PUT, &resource, &[], b""))
        .await
        .unwrap();
    assert_eq!(other.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        other.headers().get(HeaderName::ALLOW).unwrap(),
        "GET, HEAD, PATCH, DELETE"
    );
    let cancelled = client
        .request(request(addr, Method::DELETE, &resource, &[], b""))
        .await
        .unwrap();
    assert_eq!(cancelled.status(), StatusCode::NO_CONTENT);
    let gone = client
        .request(request(addr, Method::HEAD, &resource, &[], b""))
        .await
        .unwrap();
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    let unknown = client
        .request(request(
            addr,
            Method::HEAD,
            "/uploads/00000000000000000000000000000000",
            &[],
            b"",
        ))
        .await
        .unwrap();
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    assert!(received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn options_and_conventional_requests() {
    let limits = Limits {
        max_size: Some(100),
        ..Limits::none()
    };
    let (addr, received) = start(limits).await;
    let client = Client::new();
    let options = client
        .request(request(addr, Method::OPTIONS, "/files", &[], b""))
        .await
        .unwrap();
    assert_eq!(
        options.headers().get(HeaderName::UPLOAD_LIMIT).unwrap(),
        "max-size=100, max-age=3600"
    );
    // Without Upload-Complete, or completing without the interop version
    // (no 104 possible), a request is a conventional upload.
    for fields in [&[][..], &[(HeaderName::UPLOAD_COMPLETE, "?1")][..]] {
        let response = client
            .request(request(addr, Method::POST, "/files", fields, b"xyz"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(upload_complete(response.headers()), None);
    }
    // Beyond max-size: 413 with the limits.
    let large = client
        .request(request(
            addr,
            Method::POST,
            "/files",
            &[(HeaderName::UPLOAD_COMPLETE, "?1"), VERSION],
            &[0; 101],
        ))
        .await
        .unwrap();
    assert_eq!(large.status(), StatusCode::CONTENT_TOO_LARGE);
    assert!(large.headers().contains(HeaderName::UPLOAD_LIMIT));
    let received = received.lock().unwrap();
    assert_eq!(received.len(), 3);
    assert_eq!(received[0].0, Method::OPTIONS);
    assert!(
        received[1..]
            .iter()
            .all(|(_, data, fields)| data == b"xyz" && *fields)
    );
}

/// Sends the head of a creation request and part of its content on a raw
/// connection, and returns it with the announced upload resource once a
/// progress response says that the content sent was processed.
async fn interrupted_creation(addr: SocketAddr, sent: &[u8], total: usize) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST /files HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {total}\r\n\
         Upload-Complete: ?1\r\nUpload-Draft-Interop-Version: 11\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(sent).await.unwrap();
    let mut read = Vec::new();
    let mut buf = [0; 1024];
    let resource = loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0, "closed before 104");
        read.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&read).to_ascii_lowercase();
        let progress = format!("upload-offset: {}\r\n", sent.len());
        if let Some(at) = text.find("location: ")
            && text.contains(&progress)
        {
            let rest = &text[at + 10..];
            if let Some(end) = rest.find("\r\n") {
                break rest[..end].to_owned();
            }
        }
    };
    (stream, resource)
}

async fn offset_of(client: &Client, addr: SocketAddr, resource: &str) -> Option<u64> {
    let response = client
        .request(request(addr, Method::HEAD, resource, &[VERSION], b""))
        .await
        .unwrap();
    upload_offset(response.headers())
}

#[tokio::test]
async fn resumes_after_an_interruption() {
    let (addr, received) = start(Limits::none()).await;
    let client = Client::new();
    let (stream, resource) = interrupted_creation(addr, b"0123456", 12).await;
    drop(stream);
    // The server processes what arrived before the connection was lost.
    let mut offset = None;
    for _ in 0..50 {
        offset = offset_of(&client, addr, &resource).await;
        if offset == Some(7) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(offset, Some(7));
    let done = client
        .request(request(
            addr,
            Method::PATCH,
            &resource,
            &[
                (HeaderName::CONTENT_TYPE, PARTIAL_UPLOAD),
                (HeaderName::UPLOAD_OFFSET, "7"),
                (HeaderName::UPLOAD_COMPLETE, "?1"),
            ],
            b"789ab",
        ))
        .await
        .unwrap();
    assert_eq!(done.status(), StatusCode::CREATED);
    assert_eq!(upload_complete(done.headers()), Some(true));
    let received = received.lock().unwrap();
    assert_eq!(
        received.as_slice(),
        &[(Method::POST, b"0123456789ab".to_vec(), false)]
    );
}

#[tokio::test]
async fn a_new_request_ends_the_transfer() {
    // §10: the client gave up on a request the server still reads.
    let (addr, _received) = start(Limits::none()).await;
    let client = Client::new();
    let (mut stream, resource) = interrupted_creation(addr, b"abcd", 10).await;
    let mut offset = None;
    for _ in 0..50 {
        offset = offset_of(&client, addr, &resource).await;
        if offset == Some(4) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(offset, Some(4));
    // The old request gets its final response, and its later data is
    // not appended.
    let mut read = Vec::new();
    let mut buf = [0; 1024];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !String::from_utf8_lossy(&read).contains("409") {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            read.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .unwrap();
    assert!(String::from_utf8_lossy(&read).contains("HTTP/1.1 409"));
    let _ = stream.write_all(b"efghij").await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(offset_of(&client, addr, &resource).await, Some(4));
}

#[tokio::test]
async fn partial_creation_without_room() {
    let (addr, received) = start_with(Limits::none(), "/uploads", 0, Duration::from_secs(60)).await;
    let client = Client::new();
    // Part of a representation must not reach the target as a whole one.
    let partial = client
        .request(request(
            addr,
            Method::POST,
            "/files",
            &[(HeaderName::UPLOAD_COMPLETE, "?0"), VERSION],
            b"first part",
        ))
        .await
        .unwrap();
    assert_eq!(partial.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(upload_complete(partial.headers()), Some(false));
    assert!(partial.headers().contains(HeaderName::RETRY_AFTER));
    assert!(received.lock().unwrap().is_empty());
    // A whole one is a conventional upload.
    let whole = client
        .request(request(
            addr,
            Method::POST,
            "/files",
            &[(HeaderName::UPLOAD_COMPLETE, "?1"), VERSION],
            b"all of it",
        ))
        .await
        .unwrap();
    assert_eq!(whole.status(), StatusCode::CREATED);
    assert_eq!(received.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn root_prefix_claims_only_upload_resources() {
    let (addr, received) = start_with(Limits::none(), "/", 4, Duration::from_secs(60)).await;
    let client = Client::new();
    let page = client
        .request(request(addr, Method::GET, "/index.html", &[], b""))
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::CREATED);
    assert_eq!(received.lock().unwrap().len(), 1);
    let unknown = "/0123456789abcdef0123456789abcdef";
    let gone = client
        .request(request(addr, Method::HEAD, unknown, &[VERSION], b""))
        .await
        .unwrap();
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    // A huge lifetime neither overflows nor panics.
    let (addr, _) = start_with(Limits::none(), "/u", 4, Duration::MAX).await;
    let created = client
        .request(request(
            addr,
            Method::POST,
            "/files",
            &[(HeaderName::UPLOAD_COMPLETE, "?0"), VERSION],
            b"abc",
        ))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    assert!(location(&created.head).starts_with("/u/"));
}

#[tokio::test]
async fn lifetime_ends_a_transfer_in_progress() {
    let (addr, received) =
        start_with(Limits::none(), "/uploads", 4, Duration::from_millis(400)).await;
    let (mut stream, _resource) = interrupted_creation(addr, b"abcd", 10).await;
    // The rest never comes; the upload expires and the request ends.
    let mut read = Vec::new();
    let mut buf = [0; 1024];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !String::from_utf8_lossy(&read).contains("HTTP/1.1 404") {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            read.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .unwrap();
    assert!(String::from_utf8_lossy(&read).contains("HTTP/1.1 404"));
    assert!(received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn chunked_append_past_max_append_size_is_413() {
    let limits = Limits {
        max_append_size: Some(4),
        ..Limits::none()
    };
    let (addr, received) = start(limits).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST /files HTTP/1.1\r\nHost: {addr}\r\nTransfer-Encoding: chunked\r\n\
         Upload-Complete: ?1\r\nUpload-Draft-Interop-Version: 11\r\n\r\n\
         a\r\n0123456789\r\n0\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut read = Vec::new();
    let mut buf = [0; 1024];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !String::from_utf8_lossy(&read).contains("HTTP/1.1 4") {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            read.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .unwrap();
    let text = String::from_utf8_lossy(&read).to_ascii_lowercase();
    let at = text.find("http/1.1 413").expect(&text);
    // The final response's own fields, not the 104's.
    assert!(text[at..].contains("upload-limit: max-size="), "{text}");
    assert!(received.lock().unwrap().is_empty());
}

/// Completes an upload in one optimistic request; its upload resource.
async fn optimistic(addr: SocketAddr, data: &'static [u8]) -> String {
    let interims = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&interims);
    let response = Client::new()
        .request_with_informational(
            request(
                addr,
                Method::POST,
                "/files",
                &[(HeaderName::UPLOAD_COMPLETE, "?1"), VERSION],
                data,
            ),
            move |head| kept.lock().unwrap().push(head),
        )
        .await
        .unwrap();
    assert_eq!(upload_complete(response.headers()), Some(true));
    let announce = interims.lock().unwrap()[0].clone();
    location(&announce)
}

#[tokio::test]
async fn completed_uploads_kept_are_bounded() {
    let (addr, _received) =
        start_with(Limits::none(), "/uploads", 1, Duration::from_secs(60)).await;
    let first = optimistic(addr, b"one").await;
    let second = optimistic(addr, b"two").await;
    let client = Client::new();
    let head = |resource: String| {
        let client = client.clone();
        async move {
            client
                .request(request(addr, Method::HEAD, &resource, &[VERSION], b""))
                .await
                .unwrap()
        }
    };
    // Only the newest completed upload is kept.
    assert_eq!(head(first).await.status(), StatusCode::NOT_FOUND);
    let kept = head(second).await;
    assert_eq!(kept.status(), StatusCode::NO_CONTENT);
    assert_eq!(upload_complete(kept.headers()), Some(true));
}

#[tokio::test]
async fn partial_creation_below_min_size() {
    let limits = Limits {
        min_size: Some(100),
        ..Limits::none()
    };
    let (addr, received) = start(limits).await;
    let response = Client::new()
        .request(request(
            addr,
            Method::POST,
            "/files",
            &[
                (HeaderName::UPLOAD_COMPLETE, "?0"),
                (HeaderName::UPLOAD_LENGTH, "10"),
                VERSION,
            ],
            b"01234",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(upload_complete(response.headers()), Some(false));
    assert!(response.headers().contains(HeaderName::UPLOAD_LIMIT));
    assert!(received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn append_past_max_size_frees_the_upload() {
    let limits = Limits {
        max_size: Some(100),
        ..Limits::none()
    };
    // One upload at a time: the refused one must free its slot.
    let (addr, _received) = start_with(limits, "/uploads", 1, Duration::from_secs(60)).await;
    let client = Client::new();
    let created = client
        .request(request(
            addr,
            Method::POST,
            "/files",
            &[(HeaderName::UPLOAD_COMPLETE, "?0"), VERSION],
            b"abc",
        ))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let resource = location(&created.head);
    let refused = client
        .request(request(
            addr,
            Method::PATCH,
            &resource,
            &[
                (HeaderName::CONTENT_TYPE, PARTIAL_UPLOAD),
                (HeaderName::UPLOAD_OFFSET, "3"),
                (HeaderName::UPLOAD_COMPLETE, "?0"),
                (HeaderName::UPLOAD_LENGTH, "1000"),
            ],
            b"d",
        ))
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::CONTENT_TOO_LARGE);
    let gone = client
        .request(request(addr, Method::HEAD, &resource, &[VERSION], b""))
        .await
        .unwrap();
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    let again = client
        .request(request(
            addr,
            Method::POST,
            "/files",
            &[(HeaderName::UPLOAD_COMPLETE, "?0"), VERSION],
            b"abc",
        ))
        .await
        .unwrap();
    assert_eq!(again.status(), StatusCode::CREATED);
}
