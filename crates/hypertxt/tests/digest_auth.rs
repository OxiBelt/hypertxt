//! Digest access authentication (RFC 7616) between
//! `client::DigestAuthenticator` and `server::RequireDigest` over
//! loopback.

#![cfg(all(feature = "h1", feature = "digest-auth", feature = "rustcrypto"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use hypertxt::auth::{Challenge, Credentials};
use hypertxt::client::{Client, DigestAuthenticator, ProtectionSpace};
use hypertxt::security::crypto::rustcrypto::provider;
use hypertxt::security::digest_auth::{
    Algorithm, DigestChallenge, DigestClient, DigestServer, MutualAuth, NonceKey, StoredSecret,
    Username,
};
use hypertxt::server::{RequireDigest, Server};
use hypertxt::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

const REALM: &str = "api@example.org";
const SECRET: [u8; 32] = [0x42; 32];

/// The settings of a test server.
struct Setup {
    algorithms: &'static [Algorithm],
    userhash: bool,
    lifetime: Duration,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            algorithms: &[Algorithm::Sha256, Algorithm::Sha512_256],
            userhash: false,
            lifetime: Duration::from_secs(300),
        }
    }
}

/// A server for `REALM` that knows `Mufasa` with `Circle of Life`, found
/// by name or by its `userhash`, and answers with the identity the lookup
/// gave (the user and the algorithm). Counts the lookups.
async fn start(setup: Setup) -> (String, Arc<AtomicUsize>) {
    let server = DigestServer::new(provider(), REALM)
        .unwrap()
        .with_algorithms(setup.algorithms)
        .unwrap()
        .with_userhash(setup.userhash);
    let hashes: Vec<(Algorithm, String)> = setup
        .algorithms
        .iter()
        .map(|&a| (a, server.userhash(a, "Mufasa").unwrap()))
        .collect();
    let lookups = Arc::new(AtomicUsize::new(0));
    let counter = lookups.clone();
    let lookup = move |user: &Username, algorithm: Algorithm| {
        counter.fetch_add(1, Ordering::SeqCst);
        let known = match user {
            Username::Plain(name) => name == "Mufasa",
            Username::Hashed(hash) => hashes.iter().any(|(a, h)| *a == algorithm && h == hash),
        };
        known.then(|| {
            let identity = format!("Mufasa/{algorithm}/{}", matches!(user, Username::Hashed(_)));
            (identity, StoredSecret::password("Mufasa", "Circle of Life"))
        })
    };
    let nonces = NonceKey::new(provider(), &SECRET).unwrap();
    let service = RequireDigest::new(
        server,
        nonces,
        lookup,
        |request: Request<Body>, user: String| async move {
            let data = request.body.collect().await.unwrap();
            let mut body = format!("{user} ").into_bytes();
            body.extend(data);
            Response::new(ResponseHead::new(StatusCode::OK), Body::from(body))
        },
    )
    .unwrap()
    .nonce_lifetime(setup.lifetime);
    let listener = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(listener.serve(service));
    (format!("http://{addr}"), lookups)
}

fn request(method: Method, uri: &str, body: &'static str) -> Request<Body> {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(method, uri), Body::from(body))
}

fn authenticator(space: ProtectionSpace, password: &str) -> DigestAuthenticator {
    DigestAuthenticator::new(provider(), space, "Mufasa", password).unwrap()
}

fn client(authenticator: DigestAuthenticator) -> Client {
    Client::builder()
        .authenticator(authenticator.allow_insecure_http(true))
        .build()
}

async fn text(response: Response<Body>) -> String {
    String::from_utf8(response.body.collect().await.unwrap()).unwrap()
}

fn challenges(response: &Response<Body>) -> Vec<Challenge> {
    response
        .headers()
        .get_all(HeaderName::WWW_AUTHENTICATE)
        .flat_map(|v| Challenge::parse_list(v.as_bytes()).unwrap())
        .collect()
}

#[tokio::test]
async fn challenge_round_trip() {
    let (base, lookups) = start(Setup::default()).await;
    let uri = format!("{base}/dir/index.html");
    let response = Client::new()
        .request(request(Method::GET, &uri, ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let offered: Vec<_> = challenges(&response)
        .iter()
        .map(|c| DigestChallenge::parse(c).unwrap())
        .collect();
    assert_eq!(offered.len(), 2);
    assert!(offered.iter().all(|c| c.realm() == REALM.as_bytes()
        && !c.stale()
        && c.charset_utf8()
        && c.supports_qop(hypertxt::security::digest_auth::Qop::Auth)
        && !c.supports_qop(hypertxt::security::digest_auth::Qop::AuthInt)));

    let space = ProtectionSpace::new(&base).unwrap().with_realm(REALM);
    let client = client(authenticator(space, "Circle of Life"));
    let response = client
        .request(request(Method::POST, &uri, "data"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // The strongest algorithm, not the server's first.
    let info = response
        .headers()
        .get(HeaderName::AUTHENTICATION_INFO)
        .unwrap()
        .clone();
    assert!(info.as_bytes().windows(7).any(|w| w == b"rspauth"));
    assert_eq!(text(response).await, "Mufasa/SHA-512-256/false data");
    assert_eq!(lookups.load(Ordering::SeqCst), 1);
    // Each request answers a challenge of its own.
    let response = client
        .request(request(Method::GET, &uri, ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn authentication_info_proves_the_password() {
    let (base, _) = start(Setup::default()).await;
    let uri = format!("{base}/x?y=1");
    let response = Client::new()
        .request(request(Method::GET, &uri, ""))
        .await
        .unwrap();
    let challenge = DigestChallenge::choose(&challenges(&response), provider(), false).unwrap();
    let mut session = DigestClient::new(provider(), challenge, "Mufasa", "Circle of Life").unwrap();
    let authorization = session.authorize("GET", "/x?y=1", None).unwrap();
    let mut sent = request(Method::GET, &uri, "");
    sent.headers_mut().insert(
        HeaderName::AUTHORIZATION,
        authorization.credentials.to_header_value(),
    );
    let response = Client::new().request(sent).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let info = response
        .headers()
        .get(HeaderName::AUTHENTICATION_INFO)
        .unwrap();
    let result = session
        .verify_authentication_info(&authorization.check, info.as_bytes(), None)
        .unwrap();
    assert_eq!(result, MutualAuth::Verified);
}

#[tokio::test]
async fn wrong_credentials_get_a_new_challenge() {
    let (base, lookups) = start(Setup::default()).await;
    let uri = format!("{base}/r");
    let space = ProtectionSpace::new(&base).unwrap();
    let wrong_password = authenticator(space.clone(), "Circle of Life!");
    let unknown_user =
        DigestAuthenticator::new(provider(), space, "Simba", "Circle of Life").unwrap();
    for authenticator in [wrong_password, unknown_user] {
        let response = client(authenticator)
            .request(request(Method::GET, &uri, ""))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let offered = challenges(&response);
        assert_eq!(offered.len(), 2);
        assert!(!DigestChallenge::parse(&offered[0]).unwrap().stale());
    }
    assert_eq!(lookups.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn credentials_stay_in_their_protection_space() {
    let (base, lookups) = start(Setup::default()).await;
    let uri = format!("{base}/r");
    let cases = [
        (
            ProtectionSpace::new(&base).unwrap().with_realm("other"),
            true,
        ),
        (ProtectionSpace::new("http://localhost:1").unwrap(), true),
        (ProtectionSpace::new(&base).unwrap(), false),
    ];
    for (space, insecure) in cases {
        let authenticator = authenticator(space, "Circle of Life").allow_insecure_http(insecure);
        let client = Client::builder().authenticator(authenticator).build();
        let response = client
            .request(request(Method::GET, &uri, ""))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(lookups.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn md5_only_by_opt_in_and_userhash() {
    let setup = Setup {
        algorithms: &[Algorithm::Md5],
        userhash: true,
        ..Setup::default()
    };
    let (base, lookups) = start(setup).await;
    let uri = format!("{base}/r");
    let space = ProtectionSpace::new(&base).unwrap();
    let response = client(authenticator(space.clone(), "Circle of Life"))
        .request(request(Method::GET, &uri, ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(lookups.load(Ordering::SeqCst), 0);
    let md5 = authenticator(space, "Circle of Life").allow_md5(true);
    let response = client(md5)
        .request(request(Method::GET, &uri, ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // The user name went hashed.
    assert_eq!(text(response).await, "Mufasa/MD5/true ");
}

/// Sends `GET uri` with `authorization`.
async fn send_with(uri: &str, authorization: &Credentials) -> Response<Body> {
    let mut sent = request(Method::GET, uri, "");
    sent.headers_mut()
        .insert(HeaderName::AUTHORIZATION, authorization.to_header_value());
    Client::new().request(sent).await.unwrap()
}

/// A session on a fresh challenge of the server at `uri`.
async fn session(uri: &str) -> DigestClient {
    let response = Client::new()
        .request(request(Method::GET, uri, ""))
        .await
        .unwrap();
    let challenge = DigestChallenge::choose(&challenges(&response), provider(), false).unwrap();
    DigestClient::new(provider(), challenge, "Mufasa", "Circle of Life").unwrap()
}

#[tokio::test]
async fn replays_and_stale_nonces() {
    let (base, _) = start(Setup::default()).await;
    let uri = format!("{base}/r");
    let mut client = session(&uri).await;
    let first = client.authorize("GET", "/r", None).unwrap().credentials;
    assert_eq!(send_with(&uri, &first).await.status(), StatusCode::OK);
    // The same nonce count again: a replay.
    let response = send_with(&uri, &first).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        !DigestChallenge::parse(&challenges(&response)[0])
            .unwrap()
            .stale()
    );
    // Counts may arrive out of order, once each.
    let second = client.authorize("GET", "/r", None).unwrap().credentials;
    let third = client.authorize("GET", "/r", None).unwrap().credentials;
    assert_eq!(send_with(&uri, &third).await.status(), StatusCode::OK);
    assert_eq!(send_with(&uri, &second).await.status(), StatusCode::OK);
    assert_eq!(
        send_with(&uri, &second).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // A nonce past its lifetime is stale.
    let setup = Setup {
        lifetime: Duration::ZERO,
        ..Setup::default()
    };
    let (base, _) = start(setup).await;
    let uri = format!("{base}/r");
    let mut client = session(&uri).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let late = client.authorize("GET", "/r", None).unwrap().credentials;
    let response = send_with(&uri, &late).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let renewed = DigestChallenge::parse(&challenges(&response)[0]).unwrap();
    assert!(renewed.stale());
}

#[tokio::test]
async fn improper_credentials_are_bad_requests() {
    let (base, lookups) = start(Setup::default()).await;
    let uri = format!("{base}/r");
    let mut client = session(&uri).await;
    // A `uri` that is not the request target.
    let elsewhere = client
        .authorize("GET", "/elsewhere", None)
        .unwrap()
        .credentials;
    assert_eq!(
        send_with(&uri, &elsewhere).await.status(),
        StatusCode::BAD_REQUEST
    );
    let good = client
        .authorize("GET", "/r", None)
        .unwrap()
        .credentials
        .to_header_value();
    let cases: [&[HeaderValue]; 3] = [
        &[HeaderValue::from_static("Digest username=\"Mufasa\"")],
        &[HeaderValue::from_static("Digest a b")],
        &[good.clone(), good],
    ];
    for values in cases {
        let mut sent = request(Method::GET, &uri, "");
        for value in values {
            sent.headers_mut()
                .append(HeaderName::AUTHORIZATION, value.clone());
        }
        let response = Client::new().request(sent).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{values:?}");
    }
    // Another scheme gets the challenge.
    let mut sent = request(Method::GET, &uri, "");
    sent.headers_mut().insert(
        HeaderName::AUTHORIZATION,
        HeaderValue::from_static("Basic YTpi"),
    );
    let response = Client::new().request(sent).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenges(&response).len(), 2);
    assert_eq!(lookups.load(Ordering::SeqCst), 0);
}

/// A server that challenges with a fixed nonce, `n1` with `SHA-512-256`
/// or, once `weaker` is set, `n2` with `SHA-256`, and answers a request
/// with credentials with their `nc` and `algorithm`.
async fn fixed_nonce_server(weaker: Arc<AtomicBool>) -> String {
    let listener = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(listener.serve(move |request: Request<Body>| {
        let weaker = weaker.load(Ordering::SeqCst);
        async move {
            if let Some(value) = request.headers().get(HeaderName::AUTHORIZATION) {
                let credentials = Credentials::parse(value.as_bytes()).unwrap();
                let nc = credentials.param("nc").unwrap().to_vec();
                let algorithm = credentials.param("algorithm").unwrap().to_vec();
                let body = [nc, b" ".to_vec(), algorithm].concat();
                return Response::new(ResponseHead::new(StatusCode::OK), Body::from(body));
            }
            let (nonce, algorithm) = if weaker {
                ("n2", Algorithm::Sha256)
            } else {
                ("n1", Algorithm::Sha512_256)
            };
            let challenge = DigestChallenge::new(
                REALM,
                nonce,
                algorithm,
                &[hypertxt::security::digest_auth::Qop::Auth],
            )
            .unwrap();
            let mut head = ResponseHead::new(StatusCode::UNAUTHORIZED);
            head.headers.append(
                HeaderName::WWW_AUTHENTICATE,
                challenge.to_challenge().to_header_value(),
            );
            Response::new(head, Body::empty())
        }
    }));
    format!("http://{addr}")
}

#[tokio::test]
async fn sessions_keep_counts_and_refuse_downgrades() {
    let weaker = Arc::new(AtomicBool::new(false));
    let base = fixed_nonce_server(weaker.clone()).await;
    let uri = format!("{base}/r");
    let space = ProtectionSpace::new(&base).unwrap();
    let client = client(authenticator(space, "Circle of Life"));
    // The same nonce: the count goes on rather than replaying 1.
    for nc in ["00000001", "00000002", "00000003"] {
        let response = client
            .request(request(Method::GET, &uri, ""))
            .await
            .unwrap();
        assert_eq!(text(response).await, format!("{nc} SHA-512-256"));
    }
    // A new challenge of the realm with a weaker algorithm is not
    // answered.
    weaker.store(true, Ordering::SeqCst);
    let response = client
        .request(request(Method::GET, &uri, ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn configuration_errors_and_debug() {
    let space = ProtectionSpace::new("http://127.0.0.1:1").unwrap();
    assert!(DigestAuthenticator::new(provider(), space.clone(), "a:b", "c").is_err());
    assert!(DigestAuthenticator::new(provider(), space.clone(), "a", "c\n").is_err());
    let authenticator = DigestAuthenticator::new(provider(), space, "a", "secret").unwrap();
    assert!(!format!("{authenticator:?}").contains("secret"));
}
