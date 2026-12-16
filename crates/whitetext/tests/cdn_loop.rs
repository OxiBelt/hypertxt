//! `server::DetectCdnLoop` (RFC 8586).

#![cfg(all(feature = "h1", feature = "cdn-loop"))]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use whitetext::cdn_loop::{CdnInfo, CdnLoop};
use whitetext::client::Client;
use whitetext::proxy_status::{ErrorType, ProxyStatus};
use whitetext::server::{DetectCdnLoop, Server};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// A CDN node whose service answers with the `CDN-Loop` lines it got.
async fn node(max_hops: usize) -> SocketAddr {
    let info = CdnInfo::new("cdn.example")
        .unwrap()
        .with_param("node", "a1")
        .unwrap();
    let service = DetectCdnLoop::new(info, |request: Request<Body>| async move {
        let lines: Vec<&str> = request
            .headers()
            .get_all(HeaderName::CDN_LOOP)
            .map(|v| v.to_str().unwrap())
            .collect();
        Response::new(
            ResponseHead::new(StatusCode::OK),
            Body::from(lines.join("\n")),
        )
    })
    .max_hops(max_hops);
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    addr
}

async fn get(addr: SocketAddr, cdn_loop: &[&'static str]) -> Response<Body> {
    let uri = Uri::from_bytes(format!("http://{addr}/").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    for &line in cdn_loop {
        head.headers
            .append(HeaderName::CDN_LOOP, HeaderValue::from_static(line));
    }
    Client::new()
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap()
}

#[tokio::test]
async fn requests_carry_the_entry() {
    let addr = node(1).await;
    let response = get(addr, &["other.example"]).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = String::from_utf8(response.body.collect().await.unwrap()).unwrap();
    let field = CdnLoop::parse_lines(body.lines()).unwrap();
    assert_eq!(field.entries()[0].id(), "other.example");
    assert_eq!(field.entries()[1].id(), "cdn.example");
    assert_eq!(field.entries()[1].param("node"), Some(&b"a1"[..]));
}

#[tokio::test]
async fn loops_are_refused() {
    let addr = node(1).await;
    for lines in [
        &["CDN.example; node=b2"][..],
        &["x, \"broken", "cdn.example"],
    ] {
        let response = get(addr, lines).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{lines:?}");
        let status = ProxyStatus::from_headers(response.headers()).unwrap();
        assert_eq!(status.members()[0].name(), "cdn.example");
        assert_eq!(
            status.members()[0].error(),
            Some(ErrorType::ProxyLoopDetected)
        );
    }
}

#[tokio::test]
async fn hops_inside_the_cdn_are_allowed() {
    let addr = node(3).await;
    let response = get(addr, &["cdn.example, cdn.example"]).await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = get(addr, &["cdn.example, cdn.example", "cdn.example"]).await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}
