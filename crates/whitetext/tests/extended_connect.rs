//! Extended `CONNECT` (RFC 8441) between the high-level client and server
//! over `h2c`: a tunnel in the request and response bodies.

#![cfg(all(feature = "h1", feature = "extended-connect"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use whitetext::client::Client;
use whitetext::h2::SendError;
use whitetext::server::{Server, Service};
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Protocol, Request, RequestHead, Response,
    ResponseHead, StatusCode, Uri,
};

async fn start_with(builder: whitetext::server::Builder, service: impl Service) -> String {
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    format!("http://{addr}")
}

fn client() -> Client {
    Client::builder().http2_prior_knowledge(true).build()
}

/// An extended `CONNECT` request for a WebSocket on `path`, and the sender
/// of its tunnel.
fn websocket(base: &str, path: &str) -> (whitetext::BodySender, Request<Body>) {
    let uri = Uri::from_bytes(format!("{base}{path}").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::CONNECT, uri);
    head.protocol = Some(Protocol::WEBSOCKET);
    head.headers.append(
        HeaderName::from_static("sec-websocket-version"),
        HeaderValue::from_static("13"),
    );
    let (tx, body) = Body::channel(4);
    (tx, Request::new(head, body))
}

/// Accepts WebSocket tunnels and sends back what comes in, upper-cased,
/// until the client ends its side. Answers 404 to anything else.
async fn shout(request: Request<Body>) -> Response<Body> {
    let (head, mut body) = request.into_parts();
    if head.method != Method::CONNECT || head.protocol != Some(Protocol::WEBSOCKET) {
        return Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::from("no"));
    }
    assert_eq!(head.path.as_ref().unwrap().as_str(), "/chat");
    assert_eq!(
        head.headers
            .get("sec-websocket-version")
            .unwrap()
            .as_bytes(),
        b"13"
    );
    let (mut tx, out) = Body::channel(4);
    tokio::spawn(async move {
        while let Some(data) = body.data().await {
            let data = data.unwrap().to_ascii_uppercase();
            if tx.send_data(data).await.is_err() {
                return;
            }
        }
        tx.finish();
    });
    let mut ok = ResponseHead::new(StatusCode::OK);
    // Not sent: a tunnel has no content length (RFC 9110 §9.3.6).
    ok.headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(99));
    Response::new(ok, out)
}

#[tokio::test]
async fn websocket_tunnel_both_ways() {
    let base = start_with(Server::builder().extended_connect(true), shout).await;
    let (mut tx, request) = websocket(&base, "/chat");
    let response = client().request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("content-length").is_none());
    assert_eq!(response.body.length(), None);
    let mut rx = response.body;
    for message in ["hello", "tunnel"] {
        tx.send_data(message).await.unwrap();
        let echoed = rx.data().await.unwrap().unwrap();
        assert_eq!(echoed, message.to_ascii_uppercase().into_bytes());
    }
    // Ending the client's side ends the server's.
    tx.finish();
    assert!(rx.data().await.is_none());
}

#[tokio::test]
async fn other_answers_are_ordinary_responses() {
    let base = start_with(Server::builder().extended_connect(true), shout).await;
    let (tx, mut request) = websocket(&base, "/chat");
    tx.finish();
    request.head.protocol = Some("connect-udp".parse().unwrap());
    let response = client().request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(response.body.collect().await.unwrap(), b"no");
}

#[tokio::test]
async fn servers_that_do_not_enable_it_are_not_sent_it() {
    let base = start_with(Server::builder(), shout).await;
    let (_tx, request) = websocket(&base, "/chat");
    let error = client().request(request).await.unwrap_err();
    assert!(
        matches!(
            error.kind(),
            ErrorKind::Http2Send(SendError::ExtendedConnectDisabled)
        ),
        "{error:?}"
    );
    // The connection still serves other requests.
    let response = client().get(&format!("{base}/")).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http1_cannot_carry_it() {
    let base = start_with(Server::builder().extended_connect(true), shout).await;
    let (_tx, request) = websocket(&base, "/chat");
    let error = Client::new().request(request).await.unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Http1(_)), "{error:?}");
}
