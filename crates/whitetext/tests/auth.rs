//! The client answering `401` challenges with an `Authenticator`
//! (RFC 9110 §11), against the high-level server.

#![cfg(all(feature = "h1", feature = "auth"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use whitetext::auth::{AuthData, AuthParam, Credentials};
use whitetext::client::{Client, Unauthorized};
use whitetext::server::Server;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

const GOOD: &str = "Basic dXNlcjpwYXNz";

/// Answers `401` with two challenges unless the request carries `GOOD`,
/// then echoes the body. Counts the requests.
async fn start(hits: Arc<AtomicUsize>) -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let hits = hits.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            let (head, body) = request.into_parts();
            let data = body.collect().await.unwrap();
            let authorized = head
                .headers
                .get(HeaderName::AUTHORIZATION)
                .is_some_and(|v| v.as_bytes() == GOOD.as_bytes());
            if authorized {
                return Response::new(ResponseHead::new(StatusCode::OK), Body::from(data));
            }
            let mut head = ResponseHead::new(StatusCode::UNAUTHORIZED);
            head.headers.append(
                HeaderName::WWW_AUTHENTICATE,
                HeaderValue::from_static("Newauth realm=\"apps\", type=1"),
            );
            head.headers.append(
                HeaderName::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"simple\", charset=UTF-8"),
            );
            Response::new(head, Body::from("denied"))
        }
    }));
    format!("http://{addr}")
}

fn post(base: &str, body: Body) -> Request<Body> {
    let uri = Uri::from_bytes(format!("{base}/x").as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(Method::POST, uri), body)
}

/// Basic credentials, only for the loopback server and its realm.
fn basic(unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
    let authority = unauthorized.request.authority.as_ref()?;
    if authority.host() != "127.0.0.1" {
        return None;
    }
    assert_eq!(unauthorized.response.status, StatusCode::UNAUTHORIZED);
    let basic = unauthorized
        .challenges
        .iter()
        .find(|c| c.scheme_is("basic") && c.realm() == Some(&b"simple"[..]))?;
    assert_eq!(basic.param("charset"), Some(&b"UTF-8"[..]));
    Credentials::new("Basic", AuthData::Token68("dXNlcjpwYXNz".into())).ok()
}

#[tokio::test]
async fn answers_a_challenge_once() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let client = Client::builder().authenticator(basic).build();
    let response = client
        .request(post(&base, Body::from("data")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.body.collect().await.unwrap(), b"data");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn returns_the_401_when_not_answered() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    // No authenticator.
    let response = Client::new()
        .request(post(&base, Body::from("a")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // An authenticator that declines.
    let client = Client::builder()
        .authenticator(|_: &Unauthorized<'_>| None)
        .build();
    let response = client.request(post(&base, Body::from("a"))).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // Wrong credentials are sent once, not again and again.
    let wrong = |_: &Unauthorized<'_>| {
        Credentials::new(
            "Basic",
            AuthData::Params(vec![AuthParam::new("x", "y").unwrap()]),
        )
        .ok()
    };
    let client = Client::builder().authenticator(wrong).build();
    let response = client.request(post(&base, Body::from("a"))).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.body.collect().await.unwrap(), b"denied");
    assert_eq!(hits.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn does_not_resend_streamed_bodies() {
    let hits = Arc::new(AtomicUsize::new(0));
    let base = start(hits.clone()).await;
    let client = Client::builder().authenticator(basic).build();
    let (sender, body) = Body::channel(1);
    sender.finish();
    let response = client.request(post(&base, body)).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}
