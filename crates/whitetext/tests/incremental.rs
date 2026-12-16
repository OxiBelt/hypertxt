//! Incremental delivery (RFC 10036) through the high-level client and
//! server: content moves as it is produced, in both directions at once,
//! over loopback.

#![cfg(all(feature = "h1", feature = "incremental"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::time::Duration;

use whitetext::client::Client;
use whitetext::server::Server;
use whitetext::{
    Body, HeaderName, Method, Request, RequestHead, Response, ResponseHead, StatusCode, Uri,
    incremental,
};

/// The protocols to run: HTTP/1.1, and h2c with the `h2` feature.
const HTTP2: &[bool] = if cfg!(feature = "h2") {
    &[false, true]
} else {
    &[false]
};

const STEP: Duration = Duration::from_secs(5);

/// Echoes each piece of the request content as soon as it arrives, in a
/// response marked `Incremental: ?1` that starts before the request ends.
async fn echo(request: Request<Body>) -> Response<Body> {
    assert!(incremental::wants_incremental(&request.head.headers));
    let (mut sender, body) = Body::channel(1);
    let mut content = request.body;
    tokio::spawn(async move {
        while let Some(data) = content.data().await {
            if sender.send_data(data.unwrap()).await.is_err() {
                return;
            }
        }
        sender.finish();
    });
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers
        .insert(HeaderName::INCREMENTAL, incremental::header_value(true));
    Response::new(head, body)
}

async fn start(http2: bool) -> String {
    let builder = Server::builder();
    #[cfg(feature = "h2")]
    let builder = builder.http2(http2);
    assert!(cfg!(feature = "h2") || !http2);
    let server = builder.bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(echo));
    format!("http://{addr}/channel")
}

fn client(http2: bool) -> Client {
    let builder = Client::builder();
    #[cfg(feature = "h2")]
    let builder = builder.http2_prior_knowledge(http2);
    assert!(cfg!(feature = "h2") || !http2);
    builder.build()
}

#[tokio::test]
async fn content_flows_both_ways_before_either_message_ends() {
    for &http2 in HTTP2 {
        let uri = start(http2).await;
        let client = client(http2);
        let (mut sender, content) = Body::channel(1);
        let mut head =
            RequestHead::from_uri(Method::POST, Uri::from_bytes(uri.as_bytes()).unwrap());
        head.headers
            .insert(HeaderName::INCREMENTAL, incremental::header_value(true));
        let request = tokio::spawn({
            let client = client.clone();
            async move { client.request(Request::new(head, content)).await }
        });
        // The first piece goes out before the response exists.
        sender.send_data("ping 1").await.unwrap();
        let response = tokio::time::timeout(STEP, request)
            // The response head arrives while the request is open.
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "h2c: {http2}");
        assert_eq!(incremental::from_headers(response.headers()), Some(true));
        let mut echoed = response.body;
        for i in 1..=3 {
            if i > 1 {
                sender.send_data(format!("ping {i}")).await.unwrap();
            }
            // Each piece is echoed before the next is sent.
            let expected = format!("ping {i}").into_bytes();
            let mut data = Vec::new();
            while data.len() < expected.len() {
                let piece = tokio::time::timeout(STEP, echoed.data())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                data.extend_from_slice(&piece);
            }
            assert_eq!(data, expected, "h2c: {http2}");
        }
        sender.finish();
        let end = tokio::time::timeout(STEP, echoed.data()).await.unwrap();
        assert!(end.is_none(), "h2c: {http2}");
    }
}

#[tokio::test]
async fn a_slow_reader_does_not_stall_a_large_exchange() {
    // The request keeps flowing while the caller is late to read the
    // echo: the client must keep reading the response (into the body's
    // channel) while its request output waits, or the server, blocked
    // writing the echo, stops reading the request and both sides stall.
    const PIECE: usize = 64 * 1024;
    const PIECES: usize = 512;
    for &http2 in HTTP2 {
        let uri = start(http2).await;
        let client = client(http2);
        let (mut sender, content) = Body::channel(1);
        let mut head =
            RequestHead::from_uri(Method::POST, Uri::from_bytes(uri.as_bytes()).unwrap());
        head.headers
            .insert(HeaderName::INCREMENTAL, incremental::header_value(true));
        let writer = tokio::spawn(async move {
            for _ in 0..PIECES {
                sender.send_data(vec![b'x'; PIECE]).await.unwrap();
            }
            sender.finish();
        });
        let response = client.request(Request::new(head, content)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let echoed = tokio::time::timeout(Duration::from_secs(60), response.body.collect())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed.len(), PIECE * PIECES, "h2c: {http2}");
        writer.await.unwrap();
    }
}
