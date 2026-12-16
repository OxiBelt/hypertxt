//! Extensible priorities (RFC 9218) in the high-level `h2c` server: the
//! responses that wait for the peer's flow control go out in the order of
//! their priorities once it opens.

#![cfg(all(feature = "h1", feature = "priority"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use whitetext::h2::frame::{FrameType, StreamId, encode_window_update};
use whitetext::h2::{Config, Connection, Event};
use whitetext::priority::Priority;
use whitetext::server::Server;
use whitetext::{
    Authority, Body, HeaderName, HeaderValue, Method, PathAndQuery, Request, RequestHead, Response,
    ResponseHead, Scheme, StatusCode,
};

/// Answers each request with a short body, and with the `Priority` field
/// of its `x-answer-priority` field, if any.
async fn answer(request: Request<Body>) -> Response<Body> {
    let mut head = ResponseHead::new(StatusCode::OK);
    if let Some(value) = request.head.headers.get("x-answer-priority") {
        head.headers.append(HeaderName::PRIORITY, value.clone());
    }
    Response::new(head, Body::from("0123456789"))
}

async fn start() -> String {
    let server = Server::builder().bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(answer));
    addr.to_string()
}

/// A request for `/` with the given fields.
fn request(fields: &[(&'static str, &'static str)]) -> RequestHead {
    let mut head = RequestHead::new(Method::GET, PathAndQuery::from_bytes(b"/").unwrap());
    head.scheme = Some(Scheme::HTTP);
    head.authority = Some(Authority::from_bytes(b"localhost").unwrap());
    for &(name, value) in fields {
        head.headers.append(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    head
}

async fn flush(io: &mut TcpStream, conn: &mut Connection) {
    let out = conn.pending_transmit().to_vec();
    io.write_all(&out).await.unwrap();
    conn.consume_transmit(out.len());
}

async fn read(io: &mut TcpStream, buf: &mut [u8]) -> usize {
    let n = tokio::time::timeout(Duration::from_secs(10), io.read(buf))
        .await
        .expect("server timed out")
        .unwrap();
    assert_ne!(n, 0, "connection closed early");
    n
}

/// Sends `requests` while the server may send no data (a window of 0),
/// optionally updates the priority of the response to one of them, then
/// opens the window of each stream, in the order the requests were sent,
/// in one write. Returns the streams in the order their first `DATA`
/// frame came.
async fn data_order(requests: &[RequestHead], update: Option<(usize, Priority)>) -> Vec<StreamId> {
    let addr = start().await;
    let mut io = TcpStream::connect(&addr).await.unwrap();
    let mut config = Config::default();
    config.initial_window_size = 0;
    let mut conn = Connection::client(config);
    let ids: Vec<StreamId> = requests
        .iter()
        .map(|head| conn.send_request(head, true).unwrap())
        .collect();
    if let Some((index, priority)) = update {
        conn.send_priority_update(ids[index], priority).unwrap();
    }
    // The heads come first; the data waits for the window. The server
    // takes the first chunk of a body in hand in the same turn as it
    // writes the head (the order of `Driver::poll` in src/server/h2.rs),
    // so every body waits in hand once all heads came.
    let mut heads = BTreeSet::new();
    let mut buf = vec![0; 64 * 1024];
    while heads.len() < ids.len() {
        flush(&mut io, &mut conn).await;
        let n = read(&mut io, &mut buf).await;
        conn.recv(&buf[..n]).unwrap();
        while let Some(event) = conn.poll_event() {
            match event {
                Event::Response {
                    stream_id, head, ..
                } => {
                    assert_eq!(head.status, StatusCode::OK);
                    heads.insert(stream_id);
                }
                Event::Data { .. } => panic!("data beyond the window"),
                _ => {}
            }
        }
    }
    flush(&mut io, &mut conn).await;
    // The rest is read frame by frame, past the connection's flow
    // control, which never opened.
    let mut out = Vec::new();
    for &id in &ids {
        encode_window_update(&mut out, id, 100).unwrap();
    }
    io.write_all(&out).await.unwrap();
    let mut input = Vec::new();
    let mut order = Vec::new();
    while order.len() < ids.len() {
        let n = read(&mut io, &mut buf).await;
        input.extend_from_slice(&buf[..n]);
        while input.len() >= 9 {
            let len =
                usize::from(input[0]) << 16 | usize::from(input[1]) << 8 | usize::from(input[2]);
            if input.len() < 9 + len {
                break;
            }
            let id = u32::from_be_bytes([input[5], input[6], input[7], input[8]]) & 0x7fff_ffff;
            if FrameType(input[3]) == FrameType::DATA
                && let Some(id) = StreamId::new(id)
                && !order.contains(&id)
            {
                order.push(id);
            }
            input.drain(..9 + len);
        }
    }
    order
}

fn ids(order: &[StreamId]) -> Vec<u32> {
    order.iter().map(|id| id.value()).collect()
}

#[tokio::test]
async fn by_request_order_without_priorities() {
    let order = data_order(&[request(&[]), request(&[])], None).await;
    assert_eq!(ids(&order), [1, 3]);
}

#[tokio::test]
async fn urgent_responses_first() {
    let requests = [
        request(&[("priority", "u=7")]),
        request(&[]),
        request(&[("priority", "u=0")]),
    ];
    let order = data_order(&requests, None).await;
    assert_eq!(ids(&order), [5, 3, 1]);
}

#[tokio::test]
async fn priority_update_reorders() {
    let requests = [request(&[]), request(&[("priority", "u=5")])];
    let urgent = Priority::new(1, false).unwrap();
    let order = data_order(&requests, Some((1, urgent))).await;
    assert_eq!(ids(&order), [3, 1]);
}

#[tokio::test]
async fn response_priority_refines_the_request() {
    // The server's view wins for the parameters it gives, and the client's
    // stays for the others (§8): stream 3 keeps `i`.
    let requests = [
        request(&[("priority", "u=0")]),
        request(&[("priority", "u=5, i"), ("x-answer-priority", "u=0")]),
        request(&[("priority", "u=6"), ("x-answer-priority", "u=0")]),
    ];
    let order = data_order(&requests, None).await;
    // At urgency 0: the non-incremental responses in request order, then
    // the incremental one.
    assert_eq!(ids(&order), [1, 5, 3]);
}
