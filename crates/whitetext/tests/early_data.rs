//! `server::RejectEarlyData` (RFC 8470).

#![cfg(all(feature = "h1", feature = "early-data"))]
#![allow(clippy::unwrap_used)]

use whitetext::client::Client;
use whitetext::server::{RejectEarlyData, Server};
use whitetext::{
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
    let send = |method: Method, early: &'static [&'static str], body: Vec<u8>| {
        let client = client.clone();
        async move {
            let uri = Uri::from_bytes(format!("http://{addr}/").as_bytes()).unwrap();
            let mut head = RequestHead::from_uri(method, uri);
            for value in early {
                head.headers
                    .append(HeaderName::EARLY_DATA, HeaderValue::from_static(value));
            }
            client
                .request(Request::new(head, Body::full(body)))
                .await
                .unwrap()
        }
    };
    let extension = Method::from_bytes(b"FROB").unwrap();
    for method in [
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::PATCH,
        extension,
    ] {
        let response = send(method.clone(), &["1"], Vec::new()).await;
        assert_eq!(response.status(), StatusCode::TOO_EARLY, "{method}");
    }
    // Several or invalid values count as `1`.
    let response = send(Method::POST, &["0", "yes"], Vec::new()).await;
    assert_eq!(response.status(), StatusCode::TOO_EARLY);
    // Content the service never read leaves the client able to go on.
    let response = send(Method::POST, &["1"], vec![b'x'; 100_000]).await;
    assert_eq!(response.status(), StatusCode::TOO_EARLY);
    let response = send(Method::POST, &[], b"x".to_vec()).await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = send(Method::GET, &["1"], Vec::new()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains(HeaderName::EARLY_DATA));
    let response = send(Method::POST, &[], Vec::new()).await;
    assert_eq!(response.status(), StatusCode::OK);
}
