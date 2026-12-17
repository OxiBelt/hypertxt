//! `proxy_status::error_response` in a gateway (RFC 9209).

#![cfg(all(feature = "h1", feature = "proxy-status"))]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use whitetext::client::Client;
use whitetext::proxy_status::{self, ErrorType, Member, ProxyStatus};
use whitetext::server::Server;
use whitetext::{Body, Method, Request, RequestHead, Response, ResponseHead, StatusCode, Uri};

/// A gateway that forwards every request to `backend` and reports how it
/// went in `Proxy-Status`.
async fn gateway(backend: SocketAddr) -> SocketAddr {
    let client = Client::new();
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let client = client.clone();
        async move {
            let path = request.head.path.clone().unwrap();
            let uri = Uri::from_bytes(format!("http://{backend}{path}").as_bytes()).unwrap();
            let head = RequestHead::from_uri(request.head.method.clone(), uri);
            match client.request(Request::new(head, Body::empty())).await {
                Ok(mut response) => {
                    let member = Member::new("gateway")
                        .unwrap()
                        .with_received_status(response.status())
                        .with_next_hop(&backend.to_string())
                        .unwrap();
                    proxy_status::append(response.headers_mut(), &member).unwrap();
                    response
                }
                Err(error) => proxy_status::error_response("gateway", &error),
            }
        }
    }));
    addr
}

async fn get(addr: SocketAddr) -> Response<Body> {
    let uri = Uri::from_bytes(format!("http://{addr}/").as_bytes()).unwrap();
    Client::new()
        .request(Request::new(
            RequestHead::from_uri(Method::GET, uri),
            Body::empty(),
        ))
        .await
        .unwrap()
}

#[tokio::test]
async fn a_refused_connection_is_reported() {
    // A port that is bound but not listening, so connecting to it is
    // refused. The socket stays bound for the whole test: a port freed
    // here could be taken by a server of a test running in parallel.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let closed = socket.local_addr().unwrap();
    let response = get(gateway(closed).await).await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let field = ProxyStatus::from_headers(response.headers()).unwrap();
    assert_eq!(field.members().len(), 1);
    assert_eq!(field.members()[0].name(), "gateway");
    assert_eq!(
        field.members()[0].error(),
        Some(ErrorType::ConnectionRefused)
    );
    drop(socket);
}

#[tokio::test]
async fn a_forwarded_response_gets_a_member() {
    let backend = Server::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    tokio::spawn(backend.serve(|_request: Request<Body>| async {
        Response::new(ResponseHead::new(StatusCode::ACCEPTED), Body::empty())
    }));
    let response = get(gateway(backend_addr).await).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let field = ProxyStatus::from_headers(response.headers()).unwrap();
    let member = &field.members()[0];
    assert_eq!(member.error(), None);
    assert_eq!(member.received_status(), Some(StatusCode::ACCEPTED));
    assert_eq!(member.next_hop(), Some(backend_addr.to_string().as_str()));
}
