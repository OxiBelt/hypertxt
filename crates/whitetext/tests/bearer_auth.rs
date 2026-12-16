//! `Bearer` tokens (RFC 6750) between `client::BearerAuthenticator` and
//! `server::RequireBearer` over loopback.

#![cfg(all(feature = "h1", feature = "bearer"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use whitetext::client::{BearerAuthenticator, Client, ProtectionSpace};
use whitetext::security::bearer::{self, BearerChallenge, BearerToken, ErrorCode};
use whitetext::server::{RequireBearer, Server};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

const TOKEN: &str = "mF_9.B5f-4.1JqM";
/// A valid token without the scope `write`.
const READER: &str = "reader-token";

type Wrapper = Box<dyn Fn(RequireBearer<Inner, Check>) -> RequireBearer<Inner, Check> + Send>;
type Inner = fn(Request<Body>, &'static str) -> Answer;
type Answer = std::pin::Pin<Box<dyn Future<Output = Response<Body>> + Send>>;
type Check = Box<dyn Fn(BearerToken) -> Checked + Send + Sync>;
type Checked = std::future::Ready<Result<&'static str, BearerChallenge>>;

/// Answers with the client's name, the method and the body it got.
fn inner(request: Request<Body>, client: &'static str) -> Answer {
    Box::pin(async move {
        let method = request.method().to_string();
        let data = request.body.collect().await.unwrap();
        let mut body = format!("{client} {method} ").into_bytes();
        body.extend(data);
        Response::new(ResponseHead::new(StatusCode::OK), Body::from(body))
    })
}

/// A server for realm `example` that takes `TOKEN` everywhere and
/// `READER` only for `GET`, configured by `configure`. Counts the checks.
async fn start(configure: Wrapper) -> (String, Arc<AtomicUsize>) {
    let checks = Arc::new(AtomicUsize::new(0));
    let counter = checks.clone();
    let check: Check = Box::new(move |token: BearerToken| {
        counter.fetch_add(1, Ordering::SeqCst);
        std::future::ready(if token.ct_eq(TOKEN) {
            Ok("client-1")
        } else if token.ct_eq(READER) {
            Err(BearerChallenge::new()
                .with_error(ErrorCode::InsufficientScope)
                .with_scope("write")
                .unwrap())
        } else {
            Err(BearerChallenge::new()
                .with_error(ErrorCode::InvalidToken)
                .with_error_description("The access token expired")
                .unwrap())
        })
    });
    let service = configure(RequireBearer::new("example", check, inner as Inner).unwrap());
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    (format!("http://{addr}"), checks)
}

fn plain() -> Wrapper {
    Box::new(|s| s)
}

fn request(method: Method, uri: &str, body: &'static str) -> Request<Body> {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(method, uri), Body::from(body))
}

fn with_header(mut request: Request<Body>, name: HeaderName, value: &'static str) -> Request<Body> {
    request
        .headers_mut()
        .append(name, HeaderValue::from_static(value));
    request
}

fn challenge(response: &Response<Body>) -> String {
    let value = response
        .headers()
        .get(HeaderName::WWW_AUTHENTICATE)
        .unwrap();
    String::from_utf8(value.as_bytes().to_vec()).unwrap()
}

async fn text(response: Response<Body>) -> String {
    String::from_utf8(response.body.collect().await.unwrap()).unwrap()
}

fn authenticator(space: ProtectionSpace, token: &str) -> BearerAuthenticator {
    BearerAuthenticator::new(space, BearerToken::new(token).unwrap())
}

#[tokio::test]
async fn challenge_round_trip() {
    let (base, checks) = start(plain()).await;
    let uri = format!("{base}/r");
    let response = Client::new()
        .request(request(Method::GET, &uri, ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&response), r#"Bearer realm="example""#);

    let space = ProtectionSpace::new(&base).unwrap().with_realm("example");
    let auth = authenticator(space, TOKEN).allow_insecure_http(true);
    let client = Client::builder().authenticator(auth).build();
    let response = client
        .request(request(Method::POST, &uri, "data"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text(response).await, "client-1 POST data");
    assert_eq!(checks.load(Ordering::SeqCst), 1);

    // Sent without a challenge.
    let token = BearerToken::new(TOKEN).unwrap();
    let mut sent = request(Method::GET, &uri, "");
    sent.headers_mut().insert(
        HeaderName::AUTHORIZATION,
        token.to_credentials().to_header_value(),
    );
    let response = Client::new().request(sent).await.unwrap();
    assert_eq!(text(response).await, "client-1 GET ");
}

#[tokio::test]
async fn refused_tokens() {
    let (base, checks) = start(plain()).await;
    let uri = format!("{base}/r");
    let space = ProtectionSpace::new(&base).unwrap();
    // An expired token is sent once, and its refusal returned.
    let auth = authenticator(space.clone(), "expired").allow_insecure_http(true);
    let client = Client::builder().authenticator(auth).build();
    let response = client
        .request(request(Method::GET, &uri, ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        challenge(&response),
        r#"Bearer realm="example", error="invalid_token", error_description="The access token expired""#
    );
    assert_eq!(checks.load(Ordering::SeqCst), 1);
    // A token without the scope: 403, which is not answered again.
    let auth = authenticator(space, READER).allow_insecure_http(true);
    let client = Client::builder().authenticator(auth).build();
    let response = client
        .request(request(Method::GET, &uri, ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        challenge(&response),
        r#"Bearer realm="example", scope="write", error="insufficient_scope""#
    );
    assert_eq!(checks.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn malformed_requests() {
    let (base, checks) = start(plain()).await;
    let uri = format!("{base}/r");
    let auth = HeaderName::AUTHORIZATION;
    // Not a `b64token`: `invalid_token`.
    for value in ["Bearer a=b", "Bearer"] {
        let sent = with_header(request(Method::GET, &uri, ""), auth.clone(), value);
        let response = Client::new().request(sent).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{value}");
        assert!(challenge(&response).contains("invalid_token"), "{value}");
    }
    // Two `Authorization` lines, or one that does not parse:
    // `invalid_request`.
    let twice = with_header(request(Method::GET, &uri, ""), auth.clone(), "Bearer x");
    let twice = with_header(twice, auth.clone(), "Bearer y");
    let unparsable = with_header(request(Method::GET, &uri, ""), auth.clone(), "Bearer a b");
    for sent in [twice, unparsable] {
        let response = Client::new().request(sent).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            challenge(&response),
            r#"Bearer realm="example", error="invalid_request""#
        );
    }
    // Another scheme carries no token: a challenge without an error.
    let sent = with_header(request(Method::GET, &uri, ""), auth, "Basic YTpi");
    let response = Client::new().request(sent).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&response), r#"Bearer realm="example""#);
    assert_eq!(checks.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn tokens_stay_in_their_protection_space() {
    let (base, checks) = start(plain()).await;
    let uri = format!("{base}/r");
    let spaces = [
        // Another realm.
        (
            ProtectionSpace::new(&base).unwrap().with_realm("other"),
            true,
        ),
        // Another origin.
        (ProtectionSpace::new("http://localhost:1").unwrap(), true),
        // `http` without the opt-in.
        (ProtectionSpace::new(&base).unwrap(), false),
    ];
    for (space, insecure) in spaces {
        let auth = authenticator(space, TOKEN).allow_insecure_http(insecure);
        let client = Client::builder().authenticator(auth).build();
        let response = client
            .request(request(Method::GET, &uri, ""))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(checks.load(Ordering::SeqCst), 0);
}

const FORM: &str = "application/x-www-form-urlencoded";

#[tokio::test]
async fn form_body_by_opt_in() {
    let form = |method: Method, uri: &str, body: &'static str| {
        with_header(request(method, uri, body), HeaderName::CONTENT_TYPE, FORM)
    };
    let body = "access_token=mF_9.B5f-4.1JqM&x=1";
    // Not read by default.
    let (base, _) = start(plain()).await;
    let response = Client::new()
        .request(form(Method::POST, &format!("{base}/r"), body))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let (base, checks) = start(Box::new(|s| s.accept_form_body(64))).await;
    let uri = format!("{base}/r");
    let response = Client::new()
        .request(form(Method::POST, &uri, body))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // The service still gets the body.
    assert_eq!(text(response).await, format!("client-1 POST {body}"));
    // Never with `GET` (§2.2).
    let response = Client::new()
        .request(form(Method::GET, &uri, body))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // Bounded.
    let long = "access_token=mF_9.B5f-4.1JqM&padding=0123456789012345678901234567890123456789";
    let response = Client::new()
        .request(form(Method::POST, &uri, long))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONTENT_TOO_LARGE);
    // With a token in the header, the body is not read for a second
    // one: it reaches the service as sent.
    let both = with_header(
        form(Method::POST, &uri, body),
        HeaderName::AUTHORIZATION,
        "Bearer mF_9.B5f-4.1JqM",
    );
    let response = Client::new().request(both).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text(response).await, format!("client-1 POST {body}"));
    // Other content types are left alone.
    let other = with_header(
        request(Method::POST, &uri, body),
        HeaderName::CONTENT_TYPE,
        "text/plain",
    );
    let response = Client::new().request(other).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(checks.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn form_body_bound_spares_requests_with_authorization() {
    let (base, checks) = start(Box::new(|s| s.accept_form_body(16))).await;
    // 37 octets, over the bound, without `access_token`.
    let body = "name=aladdin&lamp=0123456789abcdefghi";
    assert_eq!(body.len(), 37);
    let request = with_header(
        with_header(
            request(Method::POST, &format!("{base}/r"), body),
            HeaderName::CONTENT_TYPE,
            FORM,
        ),
        HeaderName::AUTHORIZATION,
        "Bearer mF_9.B5f-4.1JqM",
    );
    let response = Client::new().request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text(response).await, format!("client-1 POST {body}"));
    assert_eq!(checks.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn uri_query_by_opt_in() {
    let query = "/r?access_token=mF_9.B5f-4.1JqM";
    let (base, _) = start(plain()).await;
    let response = Client::new()
        .request(request(Method::GET, &format!("{base}{query}"), ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let (base, checks) = start(Box::new(|s| s.accept_uri_query(true))).await;
    let response = Client::new()
        .request(request(Method::GET, &format!("{base}{query}"), ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // §2.3: the response is private.
    assert_eq!(
        response.headers().get(HeaderName::CACHE_CONTROL).unwrap(),
        "private"
    );
    let both = with_header(
        request(Method::GET, &format!("{base}{query}"), ""),
        HeaderName::AUTHORIZATION,
        "Bearer mF_9.B5f-4.1JqM",
    );
    let response = Client::new().request(both).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(checks.load(Ordering::SeqCst), 1);
}

#[test]
fn configuration_errors() {
    let check: Check = Box::new(|_| std::future::ready(Ok("x")));
    let wrapper = RequireBearer::new("example", check, inner as Inner).unwrap();
    assert_eq!(
        wrapper.scope("a  b").err(),
        Some(bearer::Error::InvalidChallenge)
    );
    let check: Check = Box::new(|_| std::future::ready(Ok("x")));
    let wrapper = RequireBearer::new("a\u{7f}", check, inner as Inner);
    assert_eq!(wrapper.err(), Some(bearer::Error::InvalidChallenge));
    let space = ProtectionSpace::new("http://127.0.0.1:1").unwrap();
    let auth = authenticator(space, TOKEN);
    assert!(!format!("{auth:?}").contains(TOKEN));
}
