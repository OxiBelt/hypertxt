//! `server::Builder::forwarded` (RFC 7239).

#![cfg(all(feature = "h1", feature = "forwarded"))]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use whitetext::client::Client;
use whitetext::forwarded::{Forwarded, NodeName};
use whitetext::server::{Disclose, Forwarding, Incoming, Server};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// Answers with the request's `Forwarded` field lines, one per line.
async fn echo(request: Request<Body>) -> Response<Body> {
    let lines: Vec<&str> = request
        .headers()
        .get_all(HeaderName::FORWARDED)
        .map(|v| v.to_str().unwrap())
        .collect();
    Response::new(
        ResponseHead::new(StatusCode::OK),
        Body::from(lines.join("\n")),
    )
}

async fn start(forwarding: Option<Forwarding>) -> SocketAddr {
    let server = Server::builder()
        .forwarded(forwarding)
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(echo));
    addr
}

async fn get(client: &Client, addr: SocketAddr, forwarded: Option<&'static str>) -> String {
    let uri = Uri::from_bytes(format!("http://{addr}/").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    if let Some(value) = forwarded {
        head.headers
            .append(HeaderName::FORWARDED, HeaderValue::from_static(value));
    }
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    String::from_utf8(response.body.collect().await.unwrap()).unwrap()
}

#[tokio::test]
async fn off_by_default() {
    let addr = start(None).await;
    let client = Client::new();
    assert_eq!(get(&client, addr, None).await, "");
    assert_eq!(get(&client, addr, Some("for=unknown")).await, "for=unknown");
}

#[tokio::test]
async fn the_server_discloses_the_connection() {
    let forwarding = Forwarding::new()
        .forwarded_for(Disclose::Address)
        .by(Disclose::Address)
        .host(true);
    let addr = start(Some(forwarding)).await;
    let client = Client::new();
    let body = get(&client, addr, Some("for=192.0.2.43")).await;
    let field = Forwarded::parse_lines(body.lines()).unwrap();
    assert_eq!(field.elements().len(), 2);
    assert_eq!(field.first_for().unwrap().to_string(), "192.0.2.43");
    let added = &field.elements()[1];
    let peer = added.forwarded_for().unwrap().socket_addr().unwrap();
    assert!(peer.ip().is_loopback());
    assert_ne!(peer.port(), addr.port());
    assert_eq!(added.by().unwrap().socket_addr(), Some(addr));
    assert_eq!(added.host().unwrap().as_str(), addr.to_string());
    assert_eq!(added.proto().unwrap().as_str(), "http");
}

#[tokio::test]
async fn untrusted_fields_are_removed() {
    let forwarding = Forwarding::new().incoming(Incoming::Remove);
    let addr = start(Some(forwarding)).await;
    let client = Client::new();
    let body = get(&client, addr, Some("for=192.0.2.43, for=unknown")).await;
    let field = Forwarded::parse_lines(body.lines()).unwrap();
    assert_eq!(field.elements().len(), 1);
    assert!(matches!(
        field.first_for().unwrap().name(),
        NodeName::Obfuscated(_)
    ));
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn h2c_requests_get_the_element_too() {
    let forwarding = Forwarding::new().forwarded_for(Disclose::Ip).proto(false);
    let addr = start(Some(forwarding)).await;
    let client = Client::builder().http2_prior_knowledge(true).build();
    let body = get(&client, addr, None).await;
    assert_eq!(body, "for=127.0.0.1");
}

#[tokio::test]
async fn a_malformed_incoming_field_is_replaced() {
    let addr = start(Some(Forwarding::new())).await;
    let client = Client::new();
    let body = get(&client, addr, Some("for=\"garbage")).await;
    let field = Forwarded::parse_lines(body.lines()).unwrap();
    assert_eq!(field.elements().len(), 1);
    assert!(matches!(
        field.first_for().unwrap().name(),
        NodeName::Obfuscated(_)
    ));
}
