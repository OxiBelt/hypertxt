//! The client following redirects (RFC 9110 §15.4) against the high-level
//! server.

#![cfg(all(feature = "h1", feature = "redirect"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use whitetext::client::{Client, RedirectAttempt};
use whitetext::server::Server;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

fn redirect(status: StatusCode, location: &str) -> Response<Body> {
    let mut head = ResponseHead::new(status);
    head.headers.append(
        HeaderName::LOCATION,
        HeaderValue::from_bytes(location.as_bytes()).unwrap(),
    );
    Response::new(head, Body::from("moved"))
}

/// Redirects by path; `/echo` answers with the method, the body and
/// whether `Authorization` and `Content-Type` arrived.
async fn start() -> u16 {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(server.serve(move |request: Request<Body>| async move {
        let (head, body) = request.into_parts();
        let data = body.collect().await.unwrap();
        let path = head.path.as_ref().unwrap().as_str().to_owned();
        match path.as_str() {
            "/moved" => redirect(StatusCode::MOVED_PERMANENTLY, "echo?x=1"),
            "/other" => redirect(StatusCode::SEE_OTHER, "/echo"),
            "/keep" => redirect(StatusCode::TEMPORARY_REDIRECT, "/echo"),
            "/loop" => redirect(StatusCode::FOUND, "/loop"),
            "/away" => redirect(
                StatusCode::PERMANENT_REDIRECT,
                &format!("http://localhost:{port}/echo"),
            ),
            "/secure" => redirect(StatusCode::FOUND, "https://127.0.0.1/echo"),
            _ => {
                let seen = |name: HeaderName| {
                    if head.headers.contains(name) {
                        "+"
                    } else {
                        "-"
                    }
                };
                let text = format!(
                    "{} {} {} auth{} type{}",
                    head.method,
                    path,
                    String::from_utf8(data).unwrap(),
                    seen(HeaderName::AUTHORIZATION),
                    seen(HeaderName::CONTENT_TYPE),
                );
                Response::new(ResponseHead::new(StatusCode::OK), Body::from(text))
            }
        }
    }));
    port
}

fn request(method: Method, port: u16, path: &str, body: Body) -> Request<Body> {
    let uri = Uri::from_bytes(format!("http://127.0.0.1:{port}{path}").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(method, uri);
    head.headers.append(
        HeaderName::AUTHORIZATION,
        HeaderValue::from_static("Bearer t"),
    );
    head.headers.append(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    Request::new(head, body)
}

async fn text(client: &Client, request: Request<Body>) -> (StatusCode, String) {
    let response = client.request(request).await.unwrap();
    let status = response.status();
    let body = response.body.collect().await.unwrap();
    (status, String::from_utf8(body).unwrap())
}

#[tokio::test]
async fn follows_redirects() {
    let port = start().await;
    let client = Client::builder().follow_redirects(5).build();
    let cases = [
        (Method::GET, "/moved", "GET /echo?x=1 data auth+ type+"),
        (Method::POST, "/moved", "GET /echo?x=1  auth+ type-"),
        (Method::PUT, "/other", "GET /echo  auth+ type-"),
        (Method::POST, "/keep", "POST /echo data auth+ type+"),
        (Method::POST, "/away", "POST /echo data auth- type+"),
    ];
    for (method, path, expected) in cases {
        let (status, body) = text(&client, request(method, port, path, Body::from("data"))).await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::OK, expected),
            "{path}"
        );
    }
}

#[tokio::test]
async fn returns_redirects_it_does_not_follow() {
    let port = start().await;
    // Off by default.
    let client = Client::new();
    let (status, _) = text(&client, request(Method::GET, port, "/moved", Body::empty())).await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);

    let client = Client::builder().follow_redirects(3).build();
    let (status, body) = text(&client, request(Method::GET, port, "/loop", Body::empty())).await;
    assert_eq!((status, body.as_str()), (StatusCode::FOUND, "moved"));
    let (status, _) = text(
        &client,
        request(Method::GET, port, "/secure", Body::empty()),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    // A streamed body cannot be sent again for a `307`.
    let (sender, body) = Body::channel(1);
    sender.finish();
    let (status, _) = text(&client, request(Method::POST, port, "/keep", body)).await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
}

#[tokio::test]
async fn asks_the_policy() {
    let port = start().await;
    let targets = Arc::new(Mutex::new(Vec::new()));
    let seen = targets.clone();
    // Refuses other origins, drops `Authorization` everywhere, and records
    // the targets.
    let policy = move |attempt: &RedirectAttempt<'_>, next: &mut RequestHead| {
        seen.lock()
            .unwrap()
            .push(attempt.redirect.target.to_string());
        next.headers.remove(HeaderName::AUTHORIZATION);
        !attempt.redirect.cross_origin
    };
    let client = Client::builder()
        .follow_redirects(5)
        .redirect_policy(policy)
        .build();
    let (status, body) = text(&client, request(Method::GET, port, "/moved", Body::empty())).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, "GET /echo?x=1  auth- type+")
    );
    let (status, _) = text(&client, request(Method::GET, port, "/away", Body::empty())).await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        *targets.lock().unwrap(),
        [
            format!("http://127.0.0.1:{port}/echo?x=1"),
            format!("http://localhost:{port}/echo"),
        ]
    );
}
