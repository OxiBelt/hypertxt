//! `integrity::Integrity`: integrity fields (RFC 9530) and `Unencoded-Digest`
//! (draft-ietf-httpbis-unencoded-digest-05) between the client and the
//! server.

#![cfg(all(feature = "h1", feature = "unencoded-digest", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use whitetext::client::Client;
use whitetext::integrity::{Integrity, IntegrityError};
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::digest_fields::{Algorithm, IntegrityField};
use whitetext::server::Server;
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// "An unexceptional string" and a line feed, the example of the draft.
const TEXT: &[u8] = b"An unexceptional string\n";
const TEXT_SHA256: &str = "sha-256=:5Bv3NIx05BPnh0jMph6v1RJ5Q7kl9LKMtQxmvc9+Z7Y=:";

fn integrity() -> Integrity {
    Integrity::new(provider())
}

/// A server whose service answers `TEXT` in the way the path says.
async fn server() -> SocketAddr {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(|request: Request<Body>| async move {
        let path = request.head.path.as_ref().unwrap().as_str().to_owned();
        let mut head = ResponseHead::new(StatusCode::OK);
        let body = if path.starts_with("/stream") {
            let (mut tx, body) = Body::channel(4);
            tokio::spawn(async move {
                for piece in TEXT.chunks(5) {
                    tx.send_data(piece.to_vec()).await.unwrap();
                }
                tx.finish();
            });
            body
        } else {
            Body::full(TEXT.to_vec())
        };
        match path.as_str() {
            "/gzip" => {
                head.headers.insert(
                    HeaderName::CONTENT_ENCODING,
                    HeaderValue::from_static("gzip"),
                );
            }
            "/aes128gcm" => {
                head.headers.insert(
                    HeaderName::CONTENT_ENCODING,
                    HeaderValue::from_static("aes128gcm"),
                );
            }
            "/wrong" => {
                head.headers.insert(
                    IntegrityField::Unencoded.name(),
                    HeaderValue::from_static(
                        "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
                    ),
                );
                return Response::new(head, body);
            }
            _ => {}
        }
        let response = Response::new(head, body);
        if path.starts_with("/all") || path == "/stream-all" {
            integrity().add_to_response(&request.head.method, response, &IntegrityField::ALL)
        } else {
            integrity().answer_preferences(&request.head, response)
        }
    }));
    addr
}

fn get(addr: SocketAddr, path: &str, wants: &[(IntegrityField, &'static str)]) -> Request<Body> {
    let uri = Uri::from_bytes(format!("http://{addr}{path}").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    for (field, want) in wants {
        head.headers
            .insert(field.preference_name(), HeaderValue::from_static(want));
    }
    Request::new(head, Body::empty())
}

#[tokio::test]
async fn preferences_are_answered_and_checked() {
    let addr = server().await;
    let client = Client::new();
    let wants = [
        (
            IntegrityField::Unencoded,
            "sha-512=3, sha-256=10, unixsum=0",
        ),
        (IntegrityField::Representation, "sha-512=1"),
    ];
    let response = client.request(get(addr, "/", &wants)).await.unwrap();
    let headers = response.headers();
    assert_eq!(
        headers.get(IntegrityField::Unencoded.name()).unwrap(),
        TEXT_SHA256
    );
    assert!(
        headers
            .get(IntegrityField::Representation.name())
            .unwrap()
            .as_bytes()
            .starts_with(b"sha-512=:")
    );
    assert!(!headers.contains(IntegrityField::Content.name()));
    let checked = integrity()
        .require(IntegrityField::Unencoded)
        .require(IntegrityField::Representation)
        .verify_response(&Method::GET, response);
    assert_eq!(checked.body.collect().await.unwrap(), TEXT);

    // Nothing asked, nothing added; a requirement then fails.
    let response = client.request(get(addr, "/", &[])).await.unwrap();
    assert!(
        !response
            .headers()
            .contains(IntegrityField::Unencoded.name())
    );
    let checked = integrity()
        .require(IntegrityField::Content)
        .verify_response(&Method::GET, response);
    let error = checked.body.collect().await.unwrap_err();
    assert!(matches!(
        error.kind(),
        ErrorKind::Integrity(IntegrityError::Missing(IntegrityField::Content))
    ));
}

#[tokio::test]
async fn streamed_bodies_get_trailers() {
    let addr = server().await;
    let client = Client::new();
    let response = client.request(get(addr, "/stream-all", &[])).await.unwrap();
    assert!(
        !response
            .headers()
            .contains(IntegrityField::Unencoded.name())
    );
    let mut checked = integrity()
        .require(IntegrityField::Unencoded)
        .require(IntegrityField::Content)
        .verify_response(&Method::GET, response);
    let mut data = Vec::new();
    while let Some(piece) = checked.body.data().await {
        data.extend(piece.unwrap());
    }
    assert_eq!(data, TEXT);
    let trailers = checked.body.trailers().unwrap();
    for field in IntegrityField::ALL {
        assert_eq!(
            trailers.get(field.name()).unwrap(),
            TEXT_SHA256,
            "{field:?}"
        );
    }
}

#[tokio::test]
async fn a_wrong_digest_fails_the_body() {
    let addr = server().await;
    let response = Client::new()
        .request(get(addr, "/wrong", &[]))
        .await
        .unwrap();
    let error = integrity()
        .verify_response(&Method::GET, response)
        .body
        .collect()
        .await
        .unwrap_err();
    assert!(matches!(
        error.kind(),
        ErrorKind::Integrity(IntegrityError::Mismatch(IntegrityField::Unencoded))
    ));
}

#[tokio::test]
async fn coded_representations_get_no_unencoded_digest() {
    let addr = server().await;
    let client = Client::new();
    // The server cannot digest a representation it did not decode.
    let response = client.request(get(addr, "/all", &[])).await.unwrap();
    assert_eq!(
        response
            .headers()
            .get(IntegrityField::Unencoded.name())
            .unwrap(),
        TEXT_SHA256
    );
    for path in ["/gzip", "/aes128gcm"] {
        let wants = [(IntegrityField::Unencoded, "sha-256=1")];
        let response = client.request(get(addr, path, &wants)).await.unwrap();
        assert!(
            !response
                .headers()
                .contains(IntegrityField::Unencoded.name()),
            "{path}"
        );
        let error = integrity()
            .require(IntegrityField::Unencoded)
            .verify_response(&Method::GET, response)
            .body
            .collect()
            .await
            .unwrap_err();
        assert!(
            matches!(
                error.kind(),
                ErrorKind::Integrity(IntegrityError::NotApplicable(IntegrityField::Unencoded))
            ),
            "{path}"
        );
    }
}

#[tokio::test]
async fn partial_and_head_responses_carry_content_digests_only() {
    let head_response =
        |status: StatusCode| Response::new(ResponseHead::new(status), Body::full(TEXT.to_vec()));
    let response = integrity().add_to_response(
        &Method::GET,
        head_response(StatusCode::PARTIAL_CONTENT),
        &IntegrityField::ALL,
    );
    assert!(response.headers().contains(IntegrityField::Content.name()));
    assert!(
        !response
            .headers()
            .contains(IntegrityField::Representation.name())
    );
    assert!(
        !response
            .headers()
            .contains(IntegrityField::Unencoded.name())
    );
    // A service may answer HEAD with its GET body, which is never sent.
    let response = head_response(StatusCode::OK);
    let response = integrity().add_to_response(&Method::HEAD, response, &IntegrityField::ALL);
    // The digest of no content (RFC 9530 Appendix B.2).
    assert_eq!(
        response
            .headers()
            .get(IntegrityField::Content.name())
            .unwrap(),
        "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
    );
    assert!(
        !response
            .headers()
            .contains(IntegrityField::Representation.name())
    );
}

#[tokio::test]
async fn requests_are_digested_and_checked() {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(|request: Request<Body>| async move {
        let request = integrity()
            .require(IntegrityField::Unencoded)
            .verify_request(request);
        let status = match request.body.collect().await {
            Ok(data) if data == TEXT => StatusCode::NO_CONTENT,
            Ok(_) => StatusCode::UNPROCESSABLE_CONTENT,
            Err(_) => StatusCode::BAD_REQUEST,
        };
        Response::new(ResponseHead::new(status), Body::empty())
    }));
    let client = Client::new();
    let uri = Uri::from_bytes(format!("http://{addr}/upload").as_bytes()).unwrap();
    let request = Request::new(
        RequestHead::from_uri(Method::PUT, uri.clone()),
        Body::full(TEXT.to_vec()),
    );
    let request = integrity()
        .algorithms(&[Algorithm::Sha256, Algorithm::Sha512])
        .unwrap()
        .add_to_request(request, &[IntegrityField::Unencoded]);
    assert!(
        request
            .headers()
            .get(IntegrityField::Unencoded.name())
            .unwrap()
            .as_bytes()
            .starts_with(TEXT_SHA256.as_bytes())
    );
    let response = client.request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // A digest for other content fails the check.
    let mut head = RequestHead::from_uri(Method::PUT, uri.clone());
    head.headers.insert(
        IntegrityField::Unencoded.name(),
        HeaderValue::from_static("sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:"),
    );
    let response = client
        .request(Request::new(head, Body::full(TEXT.to_vec())))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Deprecated algorithms are refused.
    assert!(integrity().algorithms(&[Algorithm::Md5]).is_err());
    assert!(integrity().algorithms(&[]).is_err());
}
