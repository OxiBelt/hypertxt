//! Cookies in the client: `client::CookieJar` (draft-ietf-httpbis-
//! rfc6265bis-22).

#![cfg(all(feature = "h1", feature = "cookie"))]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use whitetext::client::{Client, CookieJar};
use whitetext::cookie::{self, SameSite, SetCookie};
use whitetext::server::Server;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// A server that sets cookies on `/set`, removes one on `/clear`,
/// redirects `/redirect` to `/echo` with a cookie and `/away` to `/echo`
/// on `localhost`, challenges `/auth` with a cookie until it gets
/// `Authorization`, sets a cookie on the cacheable `/cached` and on the
/// revalidated `/validated`, and answers every other path with the
/// request's `Cookie` field lines.
async fn server() -> SocketAddr {
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let service = move |request: Request<Body>| {
        let hits = Arc::clone(&hits);
        async move {
            let path = request.head.path.as_ref().unwrap().path().to_owned();
            let hit = hits.fetch_add(1, Ordering::SeqCst);
            let cookies = || {
                let lines: Vec<String> = request
                    .headers()
                    .get_all(HeaderName::COOKIE)
                    .map(|v| v.to_str().unwrap().to_owned())
                    .collect();
                lines.join("\n")
            };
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
                "/away" => {
                    head.status = StatusCode::FOUND;
                    let away = format!("http://localhost:{}/echo", addr.port());
                    head.headers.append(
                        HeaderName::LOCATION,
                        HeaderValue::from_bytes(away.as_bytes()).unwrap(),
                    );
                }
                "/auth" if !request.headers().contains(HeaderName::AUTHORIZATION) => {
                    head.status = StatusCode::UNAUTHORIZED;
                    head.headers.append(
                        HeaderName::WWW_AUTHENTICATE,
                        HeaderValue::from_static("Basic realm=\"r\""),
                    );
                    set(&mut head, SetCookie::new("challenge", "6").with_path("/"));
                }
                "/cached" => {
                    head.headers.append(
                        HeaderName::CACHE_CONTROL,
                        HeaderValue::from_static("max-age=60"),
                    );
                    set(&mut head, SetCookie::new("cached", "7").with_path("/"));
                    return Response::new(head, Body::from(hit.to_string()));
                }
                "/validated" => {
                    head.headers.append(
                        HeaderName::CACHE_CONTROL,
                        HeaderValue::from_static("no-cache"),
                    );
                    head.headers
                        .append(HeaderName::ETAG, HeaderValue::from_static("\"v\""));
                    if request.headers().contains(HeaderName::IF_NONE_MATCH) {
                        head.status = StatusCode::NOT_MODIFIED;
                        set(&mut head, SetCookie::new("fresh", "9").with_path("/"));
                        return Response::new(head, Body::empty());
                    }
                    set(&mut head, SetCookie::new("first", "8").with_path("/"));
                    return Response::new(head, Body::from("content"));
                }
                _ => return Response::new(head, Body::from(cookies())),
            }
            Response::new(head, Body::empty())
        }
    };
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

#[cfg(feature = "redirect")]
#[tokio::test]
async fn cookies_stay_with_their_origin_across_redirects() {
    let addr = server().await;
    let jar = CookieJar::new();
    let client = Client::builder()
        .cookie_jar(jar.clone())
        .follow_redirects(1)
        .build();
    get(&client, addr, "/set").await;
    // `localhost` is another host: neither the jar's cookies for
    // 127.0.0.1 nor the caller's own `Cookie` field follow.
    assert_eq!(
        get(&client, addr, "/away").await,
        (StatusCode::OK, String::new())
    );
    let uri = Uri::from_bytes(format!("http://{addr}/away").as_bytes()).unwrap();
    let mut head = RequestHead::from_uri(Method::GET, uri);
    head.headers
        .append(HeaderName::COOKIE, HeaderValue::from_static("mine=1"));
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.body.collect().await.unwrap(), b"");
}

#[cfg(feature = "auth")]
#[tokio::test]
async fn a_challenge_can_set_the_cookie_of_the_next_attempt() {
    use whitetext::auth::{AuthData, Credentials};
    use whitetext::client::Unauthorized;

    let addr = server().await;
    let client = Client::builder()
        .cookie_jar(CookieJar::new())
        .authenticator(|_: &Unauthorized<'_>| {
            Credentials::new("Basic", AuthData::Token68("dTpw".into())).ok()
        })
        .build();
    let (status, body) = get(&client, addr, "/auth").await;
    assert_eq!(status, StatusCode::OK);
    // One `Cookie` line, with the cookie of the 401.
    assert_eq!(body, "challenge=6");
}

#[cfg(feature = "cache")]
#[tokio::test]
async fn cached_responses_set_no_cookies_but_revalidations_do() {
    use whitetext::client::MemoryCache;

    let addr = server().await;
    let jar = CookieJar::new();
    let client = Client::builder()
        .cookie_jar(jar.clone())
        .cache(MemoryCache::new(1 << 20))
        .build();
    let (_, first) = get(&client, addr, "/cached").await;
    assert_eq!(jar.lock().len(), 1);
    jar.lock().clear();
    let (_, again) = get(&client, addr, "/cached").await;
    assert_eq!(again, first, "served from the cache");
    assert_eq!(jar.lock().len(), 0);

    get(&client, addr, "/validated").await;
    jar.lock().clear();
    let (status, body) = get(&client, addr, "/validated").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "content"));
    let names: Vec<_> = jar.lock().iter().map(|c| c.name().to_vec()).collect();
    assert_eq!(names, [b"fresh".to_vec()]);
}

#[test]
fn tunnels_neither_get_nor_set_cookies() {
    let jar = CookieJar::new();
    let uri = Uri::from_bytes(b"http://127.0.0.1:1/").unwrap();
    let mut response = ResponseHead::new(StatusCode::OK);
    response
        .headers
        .append(HeaderName::SET_COOKIE, HeaderValue::from_static("a=1"));
    let mut get = RequestHead::from_uri(Method::GET, uri.clone());
    assert_eq!(jar.store_response(&get, &response), 1);
    assert!(jar.add_cookie_header(&mut get));
    for protocol in [None, Some(whitetext::Protocol::CONNECT_UDP)] {
        let mut connect = RequestHead::from_uri(Method::CONNECT, uri.clone());
        connect.protocol = protocol.clone();
        assert!(!jar.add_cookie_header(&mut connect), "{protocol:?}");
        assert_eq!(jar.store_response(&connect, &response), 0);
    }
    let mut websocket = RequestHead::from_uri(Method::CONNECT, uri);
    websocket.protocol = Some(whitetext::Protocol::WEBSOCKET);
    assert!(jar.add_cookie_header(&mut websocket));
}

#[cfg(feature = "ws")]
#[tokio::test]
async fn websocket_handshakes_get_and_set_cookies() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use whitetext::ws::handshake::accept_key;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut buf = [0; 1024];
        while !head.ends_with(b"\r\n\r\n") {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            head.extend_from_slice(&buf[..n]);
        }
        let head = String::from_utf8(head).unwrap();
        let key = head
            .lines()
            .find_map(|l| {
                let (name, value) = l.split_once(':')?;
                name.eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| value.trim())
            })
            .unwrap();
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\
             Set-Cookie: ws=2; Path=/\r\n\r\n",
            accept_key(key.as_bytes())
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        head
    });
    let jar = CookieJar::new();
    let uri = Uri::from_bytes(format!("http://{addr}/").as_bytes()).unwrap();
    let mut response = ResponseHead::new(StatusCode::OK);
    response
        .headers
        .append(HeaderName::SET_COOKIE, HeaderValue::from_static("a=1"));
    jar.store_response(&RequestHead::from_uri(Method::GET, uri), &response);
    let client = Client::builder().cookie_jar(jar.clone()).build();
    let _socket = client.websocket(&format!("ws://{addr}/")).await.unwrap();
    let head = peer.await.unwrap();
    assert!(
        head.lines().any(|l| l.eq_ignore_ascii_case("cookie: a=1")),
        "{head}"
    );
    let mut names: Vec<_> = jar.lock().iter().map(|c| c.name().to_vec()).collect();
    names.sort();
    assert_eq!(names, [b"a".to_vec(), b"ws".to_vec()]);
}
