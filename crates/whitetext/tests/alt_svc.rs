//! Alternative services (RFC 7838) between the high-level client and
//! server: the server advertises them, the client keeps them.

#![cfg(all(feature = "h1", feature = "alt-svc"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use whitetext::alt_svc::{AltSvc, Alternative};
use whitetext::client::Client;
use whitetext::server::{Builder, Server};
use whitetext::{Body, HeaderName, HeaderValue, Request, Response, ResponseHead, StatusCode, Uri};

fn advertised() -> AltSvc {
    AltSvc::Alternatives(vec![
        Alternative::new("h3", None, 443).unwrap().with_max_age(60),
        Alternative::new("h2", Some("alt.example"), 8443)
            .unwrap()
            .with_persist(true),
    ])
}

/// Answers `/misdirected` with 421 and `/clear` with its own `Alt-Svc:
/// clear`, and anything else with 200.
async fn answer(request: Request<Body>) -> Response<Body> {
    let path = request.head.path.as_ref().unwrap().path().to_owned();
    let mut head = ResponseHead::new(StatusCode::OK);
    match path.as_str() {
        "/misdirected" => {
            head.status = StatusCode::MISDIRECTED_REQUEST;
            head.headers
                .append(HeaderName::ALT_SVC, HeaderValue::from_static("clear"));
        }
        "/clear" => head
            .headers
            .append(HeaderName::ALT_SVC, HeaderValue::from_static("clear")),
        _ => {}
    }
    Response::new(head, Body::from("ok"))
}

async fn start(builder: Builder) -> String {
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(answer));
    format!("http://{addr}")
}

fn ports(client: &Client, base: &str) -> Vec<u16> {
    let uri = Uri::from_bytes(format!("{base}/").as_bytes()).unwrap();
    client
        .alternatives(&uri)
        .iter()
        .map(Alternative::port)
        .collect()
}

#[tokio::test]
async fn http1_advertises_in_the_field() {
    let base = start(Server::builder().alt_svc(Some(advertised()))).await;
    let client = Client::new();
    let response = client.get(&format!("{base}/")).await.unwrap();
    assert_eq!(
        response.head.headers.get(HeaderName::ALT_SVC).unwrap(),
        r#"h3=":443"; ma=60, h2="alt.example:8443"; persist=1"#
    );
    assert_eq!(ports(&client, &base), [443, 8443]);

    // The field of a 421 is neither sent by the server nor kept.
    let response = client.get(&format!("{base}/misdirected")).await.unwrap();
    assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(
        response.head.headers.get(HeaderName::ALT_SVC).unwrap(),
        "clear"
    );
    assert_eq!(ports(&client, &base), [443, 8443]);

    // Only persistent alternatives survive a change of network.
    client.network_changed();
    assert_eq!(ports(&client, &base), [8443]);

    // A response's own field wins, and `clear` forgets.
    let response = client.get(&format!("{base}/clear")).await.unwrap();
    assert_eq!(
        response.head.headers.get_all(HeaderName::ALT_SVC).count(),
        1
    );
    assert!(ports(&client, &base).is_empty());
}

#[tokio::test]
async fn nothing_without_advertisements() {
    let base = start(Server::builder()).await;
    let client = Client::new();
    let response = client.get(&format!("{base}/")).await.unwrap();
    assert!(!response.head.headers.contains(HeaderName::ALT_SVC));
    assert!(ports(&client, &base).is_empty());
    // A client that keeps nothing.
    let base = start(Server::builder().alt_svc(Some(advertised()))).await;
    let client = Client::builder().alt_svc_origins(0).build();
    client.get(&format!("{base}/")).await.unwrap();
    assert!(ports(&client, &base).is_empty());
    // Other origins are separate.
    let client = Client::new();
    client.get(&format!("{base}/")).await.unwrap();
    assert!(ports(&client, "http://127.0.0.1:1").is_empty());
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn http2_advertises_with_a_frame() {
    let base = start(Server::builder().alt_svc(Some(advertised()))).await;
    let client = Client::builder().http2_prior_knowledge(true).build();
    for _ in 0..2 {
        let response = client.get(&format!("{base}/")).await.unwrap();
        assert_eq!(response.head.version, whitetext::Version::Http2);
        // The frame carried it, not the field.
        assert!(!response.head.headers.contains(HeaderName::ALT_SVC));
        assert_eq!(ports(&client, &base), [443, 8443]);
    }
    // The field of a response, over HTTP/2 too.
    client.get(&format!("{base}/clear")).await.unwrap();
    assert!(ports(&client, &base).is_empty());
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn http2_refreshes_the_frame() {
    let short = AltSvc::Alternatives(vec![
        Alternative::new("h3", None, 443).unwrap().with_max_age(1),
    ]);
    let base = start(Server::builder().alt_svc(Some(short))).await;
    let client = Client::builder().http2_prior_knowledge(true).build();
    client.get(&format!("{base}/")).await.unwrap();
    assert_eq!(ports(&client, &base), [443]);
    // Past `ma`, the advertisement the client kept is stale; the server
    // sends the frame again on the same connection, which renews it.
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    assert!(ports(&client, &base).is_empty());
    client.get(&format!("{base}/")).await.unwrap();
    assert_eq!(ports(&client, &base), [443]);
}
