//! `Client::upload` (draft-ietf-httpbis-resumable-upload-16) against
//! `server::ResumableUploads`, a conventional server, a connection that is
//! cut, and a failing upload resource.

#![cfg(all(feature = "h1", feature = "resumable-upload"))]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use whitetext::client::{Client, UploadError, UploadOptions};
use whitetext::resumable_upload::client::Failure;
use whitetext::resumable_upload::{Limits, upload_complete};
use whitetext::server::{Informational, ResumableUploads, Server};
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

type Received = Arc<Mutex<Vec<Vec<u8>>>>;

/// A target resource that keeps what it receives and answers 201.
fn files(
    received: &Received,
) -> impl Fn(Request<Body>) -> std::pin::Pin<Box<dyn Future<Output = Response<Body>> + Send>>
+ Send
+ Sync
+ 'static {
    let received = Arc::clone(received);
    move |request: Request<Body>| {
        let received = Arc::clone(&received);
        Box::pin(async move {
            let data = request.body.collect().await.unwrap();
            let size = data.len();
            received.lock().unwrap().push(data);
            Response::new(
                ResponseHead::new(StatusCode::CREATED),
                Body::from(format!("{size} bytes")),
            )
        })
    }
}

async fn resumable(limits: Limits) -> (SocketAddr, Received) {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let received = Received::default();
    let service = ResumableUploads::new(files(&received), "/uploads")
        .limits(limits)
        .progress_interval(1);
    tokio::spawn(server.serve(service));
    (addr, received)
}

fn head(addr: SocketAddr, method: Method) -> RequestHead {
    let uri = Uri::from_bytes(format!("http://{addr}/files").as_bytes()).unwrap();
    RequestHead::from_uri(method, uri)
}

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

fn fast() -> UploadOptions {
    UploadOptions::new().retry_delay(Duration::from_millis(10))
}

#[tokio::test]
async fn optimistic_upload() {
    let (addr, received) = resumable(Limits::none()).await;
    let response = Client::new()
        .upload(head(addr, Method::POST), data(1000), &fast())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(upload_complete(response.headers()), Some(true));
    assert_eq!(response.body.collect().await.unwrap(), b"1000 bytes");
    assert_eq!(received.lock().unwrap().as_slice(), &[data(1000)]);
}

#[tokio::test]
async fn careful_upload_within_append_limits() {
    let limits = Limits {
        max_append_size: Some(300),
        ..Limits::none()
    };
    let (addr, received) = resumable(limits).await;
    let response = Client::new()
        .upload(head(addr, Method::PUT), data(1000), &fast().careful(true))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(response.body.collect().await.unwrap(), b"1000 bytes");
    assert_eq!(received.lock().unwrap().as_slice(), &[data(1000)]);
}

#[tokio::test]
async fn optimistic_upload_too_large_turns_careful() {
    // The creation request is refused with the limits before a resource
    // exists (§5.4): the client creates one without data and appends.
    let limits = Limits {
        max_append_size: Some(400),
        ..Limits::none()
    };
    let (addr, received) = resumable(limits).await;
    let response = Client::new()
        .upload(head(addr, Method::POST), data(1000), &fast())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(received.lock().unwrap().as_slice(), &[data(1000)]);
}

#[tokio::test]
async fn conventional_server() {
    // §17.1.1: a server without resumable uploads ignores the fields.
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let received = Received::default();
    tokio::spawn(server.serve(files(&received)));
    let response = Client::new()
        .upload(head(addr, Method::POST), data(64), &fast())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(upload_complete(response.headers()), None);
    assert_eq!(received.lock().unwrap().as_slice(), &[data(64)]);
    // A careful upload's empty creation request is a whole (empty)
    // representation to it: its 201 announces no upload resource (§6.1).
    let error = Client::new()
        .upload(head(addr, Method::POST), data(64), &fast().careful(true))
        .await
        .unwrap_err();
    assert!(matches!(
        error.kind(),
        ErrorKind::Upload(UploadError::Failed(Failure::NoResource))
    ));
}

/// A proxy that cuts its first connection after `limit` bytes from the
/// client, once the server had time to answer them.
async fn cutting_proxy(backend: SocketAddr, limit: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut first = true;
        loop {
            let (client, _) = listener.accept().await.unwrap();
            let server = TcpStream::connect(backend).await.unwrap();
            let cut = std::mem::take(&mut first).then_some(limit);
            tokio::spawn(relay(client, server, cut));
        }
    });
    addr
}

async fn relay(client: TcpStream, server: TcpStream, cut: Option<usize>) {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    let back = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
    });
    let mut forwarded = 0;
    let mut buf = vec![0; 4096];
    loop {
        let n = match client_read.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let n = match cut {
            Some(limit) => n.min(limit - forwarded),
            None => n,
        };
        if server_write.write_all(&buf[..n]).await.is_err() {
            break;
        }
        forwarded += n;
        if cut == Some(forwarded) {
            // Let the 104 responses reach the client, then cut.
            tokio::time::sleep(Duration::from_millis(200)).await;
            back.abort();
            return;
        }
    }
    let _ = back.await;
}

#[tokio::test]
async fn resumes_after_the_connection_is_cut() {
    let (backend, received) = resumable(Limits::none()).await;
    let proxy = cutting_proxy(backend, 3000).await;
    let response = Client::new()
        .upload(head(proxy, Method::POST), data(20_000), &fast())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(upload_complete(response.headers()), Some(true));
    assert_eq!(response.body.collect().await.unwrap(), b"20000 bytes");
    assert_eq!(received.lock().unwrap().as_slice(), &[data(20_000)]);
}

#[tokio::test]
async fn gives_up_and_cancels() {
    // An upload resource that keeps failing: announced, then 503 forever.
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let methods = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&methods);
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let seen = Arc::clone(&seen);
        async move {
            seen.lock().unwrap().push(request.head.method.clone());
            if request.head.method == Method::POST {
                let mut announce = ResponseHead::new(StatusCode::UPLOAD_RESUMPTION_SUPPORTED);
                announce
                    .headers
                    .insert(HeaderName::LOCATION, HeaderValue::from_static("/r/1"));
                announce.headers.insert(
                    HeaderName::UPLOAD_DRAFT_INTEROP_VERSION,
                    HeaderValue::from_static("11"),
                );
                let informational = Informational::for_request(&request).unwrap();
                informational.send(announce).await.unwrap();
                let _ = request.body.collect().await;
            }
            let status = if request.head.method == Method::DELETE {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            Response::new(ResponseHead::new(status), Body::empty())
        }
    }));
    let error = Client::new()
        .upload(head(addr, Method::POST), data(10), &fast().max_retries(2))
        .await
        .unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::Upload(UploadError::Retries)),
        "{error}"
    );
    assert_eq!(
        methods.lock().unwrap().as_slice(),
        &[Method::POST, Method::HEAD, Method::HEAD, Method::DELETE]
    );
}
