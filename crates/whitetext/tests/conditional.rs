//! A server answering conditional requests (RFC 9110 §13) with
//! `check_preconditions`, through the client.

#![cfg(all(feature = "h1", feature = "conditional"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use whitetext::client::Client;
use whitetext::conditional::{Preconditions, Validators};
use whitetext::date::HttpDate;
use whitetext::etag::EntityTag;
use whitetext::server::{Server, check_preconditions};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// Serves one representation, `"v1"`, last modified at the epoch.
async fn start() -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(|request: Request<Body>| async move {
        let etag = EntityTag::strong("v1").unwrap();
        let modified = HttpDate::UNIX_EPOCH;
        let mut ok = ResponseHead::new(StatusCode::OK);
        ok.headers.append(HeaderName::ETAG, etag.to_header_value());
        ok.headers
            .append(HeaderName::LAST_MODIFIED, modified.to_header_value());
        ok.headers.append(
            HeaderName::CONTENT_TYPE,
            HeaderValue::from_static("text/plain"),
        );
        let current = Validators::new().etag(&etag).last_modified(modified);
        let preconditions = Preconditions::from_headers(&request.head.headers);
        if let Some(response) = check_preconditions(&request.head, &preconditions, &current, &ok) {
            return response;
        }
        Response::new(ok, Body::from("data"))
    }));
    format!("http://{addr}/")
}

async fn send(
    base: &str,
    method: Method,
    field: HeaderName,
    value: &'static str,
) -> Response<Body> {
    let mut head = RequestHead::from_uri(method, Uri::from_bytes(base.as_bytes()).unwrap());
    head.headers.append(field, HeaderValue::from_static(value));
    Client::new()
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap()
}

#[tokio::test]
async fn answers_preconditions() {
    let base = start().await;
    let response = send(&base, Method::GET, HeaderName::IF_NONE_MATCH, "W/\"v1\"").await;
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        response.headers().get(HeaderName::ETAG).unwrap().as_bytes(),
        b"\"v1\""
    );
    assert!(!response.headers().contains(HeaderName::CONTENT_TYPE));
    assert_eq!(response.body.collect().await.unwrap(), b"");

    let since = "Thu, 01 Jan 1970 00:00:00 GMT";
    let response = send(&base, Method::GET, HeaderName::IF_MODIFIED_SINCE, since).await;
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);

    let response = send(&base, Method::PUT, HeaderName::IF_MATCH, "\"v0\"").await;
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);

    let response = send(&base, Method::GET, HeaderName::IF_NONE_MATCH, "\"v0\"").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.body.collect().await.unwrap(), b"data");
}
