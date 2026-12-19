//! Cookies in the client: `client::CookieJar` (draft-ietf-httpbis-
//! rfc6265bis-22).

#![cfg(all(feature = "h1", feature = "cookie"))]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use whitetext::client::{Client, CookieJar};
use whitetext::cookie::{self, SameSite, SetCookie};
use whitetext::server::Server;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// A server that sets cookies on `/set`, removes one on `/clear`,
/// redirects `/redirect` to `/echo` with a cookie, and answers `/echo`
/// with the request's `Cookie` field lines.
async fn server() -> SocketAddr {
    let service = |request: Request<Body>| async move {
        let path = request.head.path.as_ref().unwrap().path().to_owned();
        let mut head = ResponseHead::new(StatusCode::OK);
        let set = |head: &mut ResponseHead, cookie: SetCookie| {
            cookie::append_set_cookie(&mut head.headers, &cookie).unwrap();
        };
        match path.as_str() {
            "/set" => {
                set(&mut head, SetCookie::new("sid", "1").with_path("/"));
                set(&mut head, SetCookie::new("deep", "2").with_path("/echo"));
                let lax = SetCookie::new("secure", "3")
                    .with_path("/")
                    .with_secure(true)
                    .with_http_only(true)
                    .with_same_site(SameSite::Lax);
                set(&mut head, lax);
                set(
                    &mut head,
                    SetCookie::new("other", "4").with_path("/elsewhere"),
                );
            }
            "/clear" => set(&mut head, SetCookie::removal("sid").with_path("/")),
            "/redirect" => {
                head.status = StatusCode::FOUND;
                head.headers
                    .append(HeaderName::LOCATION, HeaderValue::from_static("/echo"));
                set(&mut head, SetCookie::new("hop", "5").with_path("/"));
            }
            _ => {
                let lines: Vec<String> = request
                    .headers()
                    .get_all(HeaderName::COOKIE)
                    .map(|v| v.to_str().unwrap().to_owned())
                    .collect();
                return Response::new(head, Body::from(lines.join("\n")));
            }
        }
        Response::new(head, Body::empty())
    };
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    addr
}

async fn get(client: &Client, addr: SocketAddr, path: &str) -> (StatusCode, String) {
    let response = client.get(&format!("http://{addr}{path}")).await.unwrap();
    let status = response.status();
    let body = String::from_utf8(response.body.collect().await.unwrap()).unwrap();
    (status, body)
}

#[tokio::test]
async fn stores_and_sends_cookies() {
    let addr = server().await;
    let jar = CookieJar::new();
    let client = Client::builder().cookie_jar(jar.clone()).build();
    assert_eq!(get(&client, addr, "/echo").await.1, "");
    get(&client, addr, "/set").await;
    assert_eq!(jar.lock().len(), 4);
    // Longer paths first; loopback hosts count as secure.
    assert_eq!(
        get(&client, addr, "/echo").await.1,
        "deep=2; sid=1; secure=3"
    );
    assert_eq!(get(&client, addr, "/").await.1, "sid=1; secure=3");
    get(&client, addr, "/clear").await;
    assert_eq!(get(&client, addr, "/echo").await.1, "deep=2; secure=3");
}

#[tokio::test]
async fn secure_cookies_need_a_secure_connection() {
    let addr = server().await;
    let jar = CookieJar::new().with_loopback_secure(false);
    let client = Client::builder().cookie_jar(jar.clone()).build();
    get(&client, addr, "/set").await;
    assert_eq!(get(&client, addr, "/echo").await.1, "deep=2; sid=1");
    assert!(jar.lock().iter().all(|c| c.name() != b"secure"));
}

#[tokio::test]
async fn a_cookie_field_of_the_request_wins() {
    let addr = server().await;
    let jar = CookieJar::new();
    let client = Client::builder().cookie_jar(jar.clone()).build();
    get(&client, addr, "/set").await;
    let uri = Uri::from_bytes(format!("http://{addr}/echo").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    head.headers
        .append(HeaderName::COOKIE, HeaderValue::from_static("mine=1"));
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    let body = String::from_utf8(response.body.collect().await.unwrap()).unwrap();
    assert_eq!(body, "mine=1");
}

#[tokio::test]
async fn clients_without_a_jar_keep_no_cookies() {
    let addr = server().await;
    let client = Client::new();
    get(&client, addr, "/set").await;
    assert_eq!(get(&client, addr, "/echo").await.1, "");
}

#[tokio::test]
async fn jars_can_be_shared_and_filled_by_hand() {
    let addr = server().await;
    let jar = CookieJar::new();
    let uri = Uri::from_bytes(format!("http://{addr}/").as_bytes()).unwrap();
    let request = RequestHead::from_uri(Method::GET, uri);
    let mut response = ResponseHead::new(StatusCode::OK);
    response
        .headers
        .append(HeaderName::SET_COOKIE, HeaderValue::from_static("byhand=1"));
    assert_eq!(jar.store_response(&request, &response), 1);
    let first = Client::builder().cookie_jar(jar.clone()).build();
    let second = Client::builder().cookie_jar(jar.clone()).build();
    get(&first, addr, "/set").await;
    assert_eq!(
        get(&second, addr, "/echo").await.1,
        "deep=2; byhand=1; sid=1; secure=3"
    );
}

#[cfg(feature = "redirect")]
#[tokio::test]
async fn redirect_hops_store_cookies() {
    let addr = server().await;
    let jar = CookieJar::new();
    let client = Client::builder()
        .cookie_jar(jar)
        .follow_redirects(1)
        .build();
    let (status, body) = get(&client, addr, "/redirect").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hop=5");
}

#[cfg(feature = "h2")]
#[tokio::test]
async fn h2c_requests_use_the_jar() {
    let addr = server().await;
    let client = Client::builder()
        .cookie_jar(CookieJar::new())
        .http2_prior_knowledge(true)
        .build();
    get(&client, addr, "/set").await;
    assert_eq!(
        get(&client, addr, "/echo").await.1,
        "deep=2; sid=1; secure=3"
    );
}
