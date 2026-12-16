//! A server choosing a representation by `Accept` (RFC 9110 §12) with
//! `choose_media_type`, through the client.

#![cfg(all(feature = "h1", feature = "negotiation"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use whitetext::client::Client;
use whitetext::media_type::MediaType;
use whitetext::negotiation::add_vary;
use whitetext::server::{Server, choose_media_type};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// Serves the same data as JSON (preferred) or plain text.
async fn start() -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(|request: Request<Body>| async move {
        let available = [
            MediaType::parse(b"application/json").unwrap(),
            MediaType::parse(b"text/plain").unwrap(),
        ];
        let index = match choose_media_type(&request.head, &available) {
            Ok(index) => index,
            Err(response) => return response,
        };
        let mut head = ResponseHead::new(StatusCode::OK);
        head.headers
            .append(HeaderName::CONTENT_TYPE, available[index].to_header_value());
        add_vary(&mut head.headers, &HeaderName::ACCEPT);
        let body = if index == 0 { "{\"a\":1}" } else { "a=1" };
        Response::new(head, Body::from(body))
    }));
    format!("http://{addr}/")
}

async fn get(base: &str, accept: Option<&'static str>) -> Response<Body> {
    let mut head = RequestHead::from_uri(Method::GET, Uri::from_bytes(base.as_bytes()).unwrap());
    if let Some(accept) = accept {
        head.headers
            .append(HeaderName::ACCEPT, HeaderValue::from_static(accept));
    }
    Client::new()
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap()
}

fn field(response: &Response<Body>, name: HeaderName) -> Vec<u8> {
    response.headers().get(name).unwrap().as_bytes().to_vec()
}

#[tokio::test]
async fn chooses_by_accept() {
    let base = start().await;

    let response = get(&base, Some("text/*, application/json;q=0.5")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(field(&response, HeaderName::CONTENT_TYPE), b"text/plain");
    assert_eq!(field(&response, HeaderName::VARY), b"accept");
    assert_eq!(response.body.collect().await.unwrap(), b"a=1");

    let response = get(&base, None).await;
    assert_eq!(
        field(&response, HeaderName::CONTENT_TYPE),
        b"application/json"
    );

    // An empty `Accept` states no preference.
    let response = get(&base, Some("")).await;
    assert_eq!(response.status(), StatusCode::OK);

    // An `Accept` that does not parse is disregarded.
    let response = get(&base, Some("*/json")).await;
    assert_eq!(
        field(&response, HeaderName::CONTENT_TYPE),
        b"application/json"
    );

    let response = get(&base, Some("image/png, text/plain;q=0")).await;
    assert_eq!(response.status(), StatusCode::NOT_ACCEPTABLE);
    assert_eq!(field(&response, HeaderName::VARY), b"accept");
}
