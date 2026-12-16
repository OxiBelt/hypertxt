//! `server::WellKnownRoutes` and `Client::well_known` (RFC 8615).

#![cfg(all(feature = "h1", feature = "well-known"))]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use whitetext::client::Client;
use whitetext::server::{Server, WellKnownRoutes};
use whitetext::{
    Body, ErrorKind, HeaderName, Method, Request, RequestHead, Response, ResponseHead, StatusCode,
    Uri,
};

async fn start() -> SocketAddr {
    let site = |request: Request<Body>| async move {
        let path = request.head.path.as_ref().unwrap().path().to_owned();
        Response::new(
            ResponseHead::new(StatusCode::OK),
            Body::from(format!("site {path}")),
        )
    };
    let service = WellKnownRoutes::new(site)
        .document(
            "security.txt",
            "text/plain",
            "Contact: mailto:a@example.com\n",
        )
        .unwrap()
        .handler("masque", |request: Request<Body>| async move {
            let path = request.head.path.as_ref().unwrap().to_string();
            Response::new(
                ResponseHead::new(StatusCode::OK),
                Body::from(format!("masque {path}")),
            )
        })
        .unwrap();
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    addr
}

async fn send(addr: SocketAddr, method: Method, path: &str) -> (StatusCode, Response<Body>) {
    let uri = Uri::from_bytes(format!("http://{addr}{path}").as_bytes()).unwrap();
    let response = Client::new()
        .request(Request::new(
            RequestHead::from_uri(method, uri),
            Body::empty(),
        ))
        .await
        .unwrap();
    (response.status(), response)
}

async fn text(response: Response<Body>) -> String {
    String::from_utf8(response.body.collect().await.unwrap()).unwrap()
}

#[tokio::test]
async fn routes() {
    let addr = start().await;
    let (status, response) = send(addr, Method::GET, "/.well-known/security.txt").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        response.headers().get(HeaderName::CONTENT_TYPE).unwrap(),
        "text/plain"
    );
    assert_eq!(text(response).await, "Contact: mailto:a@example.com\n");

    let (status, response) = send(addr, Method::HEAD, "/.well-known/security.txt").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        response.headers().get(HeaderName::CONTENT_LENGTH).unwrap(),
        "30"
    );
    assert_eq!(text(response).await, "");

    let (status, response) = send(addr, Method::POST, "/.well-known/security.txt").await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        response.headers().get(HeaderName::ALLOW).unwrap(),
        "GET, HEAD"
    );

    // A document is only at its own URI; a query does not matter.
    for path in ["/.well-known/security.txt/", "/.well-known/security.txt/x"] {
        let (status, _) = send(addr, Method::GET, path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    let (status, _) = send(addr, Method::GET, "/.well-known/security.txt?x=1").await;
    assert_eq!(status, StatusCode::OK);

    // Handlers see what follows the name, the query included.
    let (_, response) = send(addr, Method::GET, "/.well-known/masque/udp/h/53/?x=1").await;
    assert_eq!(
        text(response).await,
        "masque /.well-known/masque/udp/h/53/?x=1"
    );

    // Unknown names, and the prefix below the top, go to the site.
    for path in [
        "/.well-known/other",
        "/a/.well-known/security.txt",
        "/.well-known/",
    ] {
        let (_, response) = send(addr, Method::GET, path).await;
        assert_eq!(text(response).await, format!("site {path}"));
    }
}

#[tokio::test]
async fn the_client_fetches_well_known_uris() {
    let addr = start().await;
    let client = Client::new();
    let response = client
        .well_known(&format!("http://{addr}/ignored/path"), "security.txt")
        .await
        .unwrap();
    assert_eq!(text(response).await, "Contact: mailto:a@example.com\n");
    for (origin, name) in [
        (format!("http://{addr}"), "a/b"),
        (format!("http://{addr}"), ""),
        ("/no/authority".to_owned(), "x"),
    ] {
        let error = client.well_known(&origin, name).await.unwrap_err();
        assert!(
            matches!(error.kind(), ErrorKind::InvalidUri),
            "{origin} {name}"
        );
    }
}
