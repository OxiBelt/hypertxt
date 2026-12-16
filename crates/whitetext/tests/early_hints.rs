//! Interim responses such as 103 (Early Hints, RFC 8297) between the
//! high-level server and client, in HTTP/1.1 and HTTP/2 over cleartext.

#![cfg(feature = "h1")]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use whitetext::client::Client;
use whitetext::server::{Informational, Server, Service};
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

async fn start(service: impl Service) -> String {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    addr.to_string()
}

fn hints(link: &'static str) -> ResponseHead {
    let mut head = ResponseHead::new(StatusCode::EARLY_HINTS);
    head.headers.append(
        HeaderName::from_static("link"),
        HeaderValue::from_static(link),
    );
    head
}

/// Sends two 103 responses, then answers 200 with the outcome of sending
/// another interim response with an invalid status.
async fn hinting(request: Request<Body>) -> Response<Body> {
    let informational = Informational::for_request(&request).unwrap();
    informational
        .send(hints("</a.css>; rel=preload"))
        .await
        .unwrap();
    informational
        .send(hints("</b.js>; rel=preload"))
        .await
        .unwrap();
    let mut refused = true;
    for status in [
        StatusCode::CONTINUE,
        StatusCode::SWITCHING_PROTOCOLS,
        StatusCode::OK,
    ] {
        let sent = informational.send(ResponseHead::new(status)).await;
        refused &= matches!(
            sent.map_err(|e| e.into_kind()),
            Err(ErrorKind::Informational)
        );
    }
    let body = if refused { "refused" } else { "sent" };
    Response::new(ResponseHead::new(StatusCode::OK), Body::from(body))
}

fn get(addr: &str) -> Request<Body> {
    let uri = Uri::from_bytes(format!("http://{addr}/").as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(Method::GET, uri), Body::empty())
}

async fn raw_exchange(addr: &str, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    String::from_utf8(out).unwrap()
}

#[tokio::test]
async fn http1_wire_order() {
    let addr = start(hinting).await;
    let out = raw_exchange(
        &addr,
        b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n",
    )
    .await;
    let first = out
        .find("HTTP/1.1 103 Early Hints\r\nlink: </a.css>")
        .unwrap();
    let second = out
        .find("HTTP/1.1 103 Early Hints\r\nlink: </b.js>")
        .unwrap();
    let last = out.find("HTTP/1.1 200 OK").unwrap();
    assert!(first < second && second < last, "{out}");
    assert!(out.ends_with("refused"), "{out}");
}

#[tokio::test]
async fn http10_gets_no_interim_response() {
    let addr = start(hinting).await;
    let out = raw_exchange(&addr, b"GET / HTTP/1.0\r\nhost: x\r\n\r\n").await;
    assert!(out.starts_with("HTTP/1.1 200 OK"), "{out}");
    assert!(!out.contains("103"), "{out}");
}

async fn collect_hints(client: &Client, addr: &str) -> (Vec<ResponseHead>, String) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let response = client
        .request_with_informational(get(addr), move |head| {
            sink.lock().unwrap().push(head);
        })
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.body.collect().await.unwrap();
    let seen = seen.lock().unwrap().clone();
    (seen, String::from_utf8(body).unwrap())
}

fn assert_hints(seen: &[ResponseHead]) {
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|h| h.status == StatusCode::EARLY_HINTS));
    let links: Vec<_> = seen
        .iter()
        .map(|h| {
            h.headers
                .get(HeaderName::from_static("link"))
                .unwrap()
                .as_bytes()
        })
        .collect();
    assert_eq!(
        links,
        [&b"</a.css>; rel=preload"[..], b"</b.js>; rel=preload"]
    );
}

#[tokio::test]
async fn http1_client_sees_early_hints() {
    let addr = start(hinting).await;
    let client = Client::new();
    let (seen, body) = collect_hints(&client, &addr).await;
    assert_hints(&seen);
    assert_eq!(body, "refused");
    // A plain request ignores them.
    let response = client.request(get(&addr)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn h2c_client_sees_early_hints() {
    let addr = start(hinting).await;
    let client = Client::builder().http2_prior_knowledge(true).build();
    let (seen, body) = collect_hints(&client, &addr).await;
    assert_hints(&seen);
    assert_eq!(body, "refused");
}

/// Interim responses sent faster than the queue between the service and
/// the connection takes them all arrive, in order, before the final one.
async fn many_hints(request: Request<Body>) -> Response<Body> {
    let informational = Informational::for_request(&request).unwrap();
    for i in 0..50 {
        let mut head = ResponseHead::new(StatusCode::EARLY_HINTS);
        head.headers.append(
            HeaderName::from_static("x-n"),
            HeaderValue::try_from(i.to_string()).unwrap(),
        );
        informational.send(head).await.unwrap();
    }
    Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
}

async fn check_many(client: Client) {
    let addr = start(many_hints).await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let response = client
        .request_with_informational(get(&addr), move |head| {
            let n = head.headers.get(HeaderName::from_static("x-n")).unwrap();
            sink.lock()
                .unwrap()
                .push(String::from_utf8(n.as_bytes().to_vec()).unwrap());
        })
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let expected: Vec<String> = (0..50).map(|i| i.to_string()).collect();
    assert_eq!(*seen.lock().unwrap(), expected);
}

#[tokio::test]
async fn many_interim_responses_http1() {
    check_many(Client::new()).await;
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn many_interim_responses_h2c() {
    check_many(Client::builder().http2_prior_knowledge(true).build()).await;
}

/// After the final response, sending fails.
#[tokio::test]
async fn closed_after_the_final_response() {
    let (tx, rx) = oneshot::channel();
    let tx = Mutex::new(Some(tx));
    let addr = start(move |request: Request<Body>| {
        let informational = Informational::for_request(&request).unwrap();
        if let Some(tx) = tx.lock().unwrap().take() {
            let _ = tx.send(informational);
        }
        async { Response::new(ResponseHead::new(StatusCode::OK), Body::empty()) }
    })
    .await;
    let response = Client::new().request(get(&addr)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let informational = rx.await.unwrap();
    assert!(informational.is_closed());
    let error = informational.send(hints("</late>")).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Informational));
}

#[test]
fn application_requests_have_no_sender() {
    assert!(Informational::for_request(&get("127.0.0.1:1")).is_none());
}

/// A 103 sent before the body is read comes before the 100 (Continue)
/// that reading it triggers, and does not replace it.
#[tokio::test]
async fn early_hints_before_continue() {
    let addr = start(|request: Request<Body>| async move {
        let informational = Informational::for_request(&request).unwrap();
        informational.send(hints("</a.css>")).await.unwrap();
        let body = request.body.collect().await.unwrap();
        Response::new(ResponseHead::new(StatusCode::OK), Body::from(body))
    })
    .await;
    let mut stream = TcpStream::connect(&addr).await.unwrap();
    stream
        .write_all(
            b"POST / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\
              expect: 100-continue\r\ncontent-length: 5\r\n\r\n",
        )
        .await
        .unwrap();
    let mut seen = Vec::new();
    let mut buf = [0; 1024];
    while !String::from_utf8_lossy(&seen).contains("100 Continue") {
        let n = stream.read(&mut buf).await.unwrap();
        assert_ne!(n, 0, "{}", String::from_utf8_lossy(&seen));
        seen.extend_from_slice(&buf[..n]);
    }
    stream.write_all(b"hello").await.unwrap();
    stream.read_to_end(&mut seen).await.unwrap();
    let out = String::from_utf8(seen).unwrap();
    let hints = out.find("HTTP/1.1 103").unwrap();
    let cont = out.find("HTTP/1.1 100").unwrap();
    let ok = out.find("HTTP/1.1 200").unwrap();
    assert!(hints < cont && cont < ok, "{out}");
    assert!(out.ends_with("hello"), "{out}");
}
