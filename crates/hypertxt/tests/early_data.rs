//! `server::RejectEarlyData` (RFC 8470).

#![cfg(all(feature = "h1", feature = "early-data"))]
#![allow(clippy::unwrap_used)]

use hypertxt::client::Client;
use hypertxt::server::{RejectEarlyData, Server};
use hypertxt::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

#[tokio::test]
async fn unsafe_requests_in_early_data_are_too_early() {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let service = RejectEarlyData::new(|_request: Request<Body>| async {
        let mut head = ResponseHead::new(StatusCode::OK);
        // Not allowed in responses; the wrapper takes it out.
        head.headers
            .insert(HeaderName::EARLY_DATA, HeaderValue::from_static("1"));
        Response::new(head, Body::full(&b"done"[..]))
    });
    tokio::spawn(server.serve(service));
    let client = Client::new();
    let send = |method: Method, early: bool| {
        let client = client.clone();
        async move {
            let uri = Uri::from_bytes(format!("http://{addr}/").as_bytes()).unwrap();
            let mut head = RequestHead::from_uri(method, uri);
            if early {
                head.headers
                    .insert(HeaderName::EARLY_DATA, HeaderValue::from_static("1"));
            }
            client
                .request(Request::new(head, Body::empty()))
                .await
                .unwrap()
        }
    };
    assert_eq!(
        send(Method::POST, true).await.status(),
        StatusCode::TOO_EARLY
    );
    assert_eq!(
        send(Method::DELETE, true).await.status(),
        StatusCode::TOO_EARLY
    );
    let response = send(Method::GET, true).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains(HeaderName::EARLY_DATA));
    assert_eq!(send(Method::POST, false).await.status(), StatusCode::OK);
}
