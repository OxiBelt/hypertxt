//! `Basic` authentication (RFC 7617) between `client::BasicAuthenticator`
//! and `server::RequireBasic` over loopback.

#![cfg(all(feature = "h1", feature = "basic"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use whitetext::client::{BasicAuthenticator, Client, ProtectionSpace};
use whitetext::security::basic::{self, Charset};
use whitetext::server::{BasicLogin, RequireBasic, Server};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// A server whose realm `realm` admits `aladdin` with `open sesame` and
/// `Jäsøn Doe` with `123£`, and answers with the user and the body it
/// got. Counts the checks, which run only for well-formed credentials.
async fn start(realm: &'static str, charset: Charset) -> (String, Arc<AtomicUsize>) {
    let checks = Arc::new(AtomicUsize::new(0));
    let counter = checks.clone();
    let service = RequireBasic::new(
        realm,
        move |login: BasicLogin| {
            counter.fetch_add(1, Ordering::SeqCst);
            async move {
                let expected = match login.user_id() {
                    "aladdin" => "open sesame",
                    "Jäsøn Doe" => "123\u{a3}",
                    // Compare anyway, so that unknown users take as long.
                    _ => {
                        let _ = login.password_matches("x");
                        return None;
                    }
                };
                login
                    .password_matches(expected)
                    .then(|| login.user_id().to_owned())
            }
        },
        |request: Request<Body>, user: String| async move {
            let data = request.body.collect().await.unwrap();
            let mut body = format!("{user}:").into_bytes();
            body.extend(data);
            Response::new(ResponseHead::new(StatusCode::OK), Body::from(body))
        },
    )
    .unwrap()
    .charset(charset);
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(service));
    (format!("http://{addr}"), checks)
}

fn post(base: &str, body: &'static str) -> Request<Body> {
    let uri = Uri::from_bytes(format!("{base}/x").as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(Method::POST, uri), Body::from(body))
}

fn client(space: ProtectionSpace, user: &str, password: &str) -> Client {
    let authenticator = BasicAuthenticator::new(space, user, password)
        .unwrap()
        .allow_insecure_http(true);
    Client::builder().authenticator(authenticator).build()
}

async fn text(response: Response<Body>) -> String {
    String::from_utf8(response.body.collect().await.unwrap()).unwrap()
}

#[tokio::test]
async fn challenge_round_trip() {
    let (base, checks) = start("admin", Charset::Utf8).await;
    // Without credentials: the challenge.
    let response = Client::new().request(post(&base, "a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response
            .headers()
            .get(HeaderName::WWW_AUTHENTICATE)
            .unwrap(),
        r#"Basic realm="admin", charset="UTF-8""#
    );
    assert_eq!(checks.load(Ordering::SeqCst), 0);

    let space = ProtectionSpace::new(&base).unwrap().with_realm("admin");
    let client = client(space.clone(), "aladdin", "open sesame");
    let response = client.request(post(&base, "data")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text(response).await, "aladdin:data");
    assert_eq!(checks.load(Ordering::SeqCst), 1);

    // Under `charset="UTF-8"`, user-ids of several userparts and other
    // letters than ASCII go through the PRECIS profiles (RFC 7617 §2.1).
    let client = self::client(space, "Jäsøn Doe", "123\u{a3}");
    let response = client.request(post(&base, "x")).await.unwrap();
    assert_eq!(text(response).await, "Jäsøn Doe:x");
}

#[tokio::test]
async fn wrong_passwords_and_users_are_refused_alike() {
    let (base, checks) = start("admin", Charset::Utf8).await;
    let space = ProtectionSpace::new(&base).unwrap();
    for (user, password) in [("aladdin", "open sesame!"), ("nobody", "open sesame")] {
        let response = client(space.clone(), user, password)
            .request(post(&base, "a"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response
                .headers()
                .get(HeaderName::WWW_AUTHENTICATE)
                .unwrap(),
            r#"Basic realm="admin", charset="UTF-8""#
        );
        assert!(text(response).await.is_empty());
    }
    // Each was sent once, not again after the second `401`.
    assert_eq!(checks.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn credentials_stay_in_their_protection_space() {
    let (base, checks) = start("admin", Charset::Utf8).await;
    // Another realm of the origin.
    let space = ProtectionSpace::new(&base).unwrap().with_realm("Admin");
    let response = client(space, "aladdin", "open sesame")
        .request(post(&base, "a"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // Another origin: the same host on another port.
    let other = ProtectionSpace::new("http://127.0.0.1:1").unwrap();
    let response = client(other, "aladdin", "open sesame")
        .request(post(&base, "a"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // `http` without the opt-in.
    let space = ProtectionSpace::new(&base).unwrap();
    let authenticator = BasicAuthenticator::new(space, "aladdin", "open sesame").unwrap();
    let client = Client::builder().authenticator(authenticator).build();
    let response = client.request(post(&base, "a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // No credentials reached the server.
    assert_eq!(checks.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unspecified_charset_sends_octets_as_they_are() {
    let (base, _) = start("plain", Charset::Unspecified).await;
    let response = Client::new().request(post(&base, "a")).await.unwrap();
    assert_eq!(
        response
            .headers()
            .get(HeaderName::WWW_AUTHENTICATE)
            .unwrap(),
        r#"Basic realm="plain""#
    );
    let space = ProtectionSpace::new(&base).unwrap();
    let response = client(space, "aladdin", "open sesame")
        .request(post(&base, "b"))
        .await
        .unwrap();
    assert_eq!(text(response).await, "aladdin:b");
}

#[tokio::test]
async fn malformed_credentials_get_the_challenge() {
    let (base, checks) = start("admin", Charset::Utf8).await;
    let good = basic::credentials("aladdin", "open sesame", Charset::Utf8)
        .unwrap()
        .to_header_value();
    let cases: [&[HeaderValue]; 5] = [
        &[HeaderValue::from_static("Basic !!!")],
        &[HeaderValue::from_static("Basic YWxhZGRpbg==")],
        &[HeaderValue::from_static("Bearer abc")],
        &[HeaderValue::from_static("Basic")],
        // The right credentials, twice.
        &[good.clone(), good.clone()],
    ];
    for values in cases {
        let mut request = post(&base, "a");
        for value in values {
            request
                .headers_mut()
                .append(HeaderName::AUTHORIZATION, value.clone());
        }
        let response = Client::new().request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{values:?}");
    }
    assert_eq!(checks.load(Ordering::SeqCst), 0);
    // Sent without a challenge (RFC 7617 §2.2).
    let mut request = post(&base, "c");
    request
        .headers_mut()
        .insert(HeaderName::AUTHORIZATION, good);
    let response = Client::new().request(request).await.unwrap();
    assert_eq!(text(response).await, "aladdin:c");
}

#[test]
fn refuses_what_basic_cannot_send() {
    let space = ProtectionSpace::new("http://127.0.0.1:1").unwrap();
    assert_eq!(
        BasicAuthenticator::new(space.clone(), "a:b", "c").unwrap_err(),
        basic::Error::ColonInUserId
    );
    assert_eq!(
        BasicAuthenticator::new(space.clone(), "a", "c\n").unwrap_err(),
        basic::Error::ControlCharacter
    );
    assert_eq!(
        BasicAuthenticator::new(space.clone(), "a\u{85}", "c").unwrap_err(),
        basic::Error::ControlCharacter
    );
    let authenticator = BasicAuthenticator::new(space, "a", "secret").unwrap();
    assert!(!format!("{authenticator:?}").contains("secret"));
    let bad_realm = RequireBasic::new(
        "a\nb",
        |_: BasicLogin| async { Some(()) },
        |_: Request<Body>, (): ()| async {
            Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
        },
    );
    assert_eq!(bad_realm.err(), Some(basic::Error::InvalidRealm));
}
