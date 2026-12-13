//! The Digest session of `client::DigestAuthenticator` (RFC 7616): the
//! server's proof in `Authentication-Info`, `nextnonce`, stale nonces
//! within a request and preemptive credentials, against
//! `server::RequireDigest` behind a service that changes its answers.

#![cfg(all(feature = "h1", feature = "digest-auth", feature = "rustcrypto"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use hypertxt::auth::Credentials;
use hypertxt::client::{Client, DigestAuthenticator, ProtectionSpace};
use hypertxt::security::crypto::rustcrypto::provider;
use hypertxt::security::digest_auth::{
    Algorithm, DigestChallenge, DigestServer, NonceKey, Qop, StoredSecret, Username,
};
use hypertxt::server::{RequireDigest, Server, Service};
use hypertxt::{
    Body, ErrorKind, HeaderName, HeaderValue, Request, Response, ResponseHead, StatusCode,
};

const REALM: &str = "api@example.org";
const SECRET: [u8; 32] = [0x42; 32];

/// How [`Tamper`] changes the server's answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// As the server gave them.
    Keep,
    /// Without `Authentication-Info`.
    Strip,
    /// With another `rspauth`.
    Corrupt,
    /// With a `nextnonce` that the server issued.
    NextNonce,
    /// The first request with credentials gets a challenge with a fresh
    /// nonce and `stale=true`; the others go through.
    StaleOnce,
}

/// The `Authorization` of each request the server got.
type Seen = Arc<Mutex<Vec<Option<Credentials>>>>;

struct Tamper<S> {
    inner: S,
    mode: Arc<Mutex<Mode>>,
    seen: Seen,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn fresh_nonce() -> String {
    NonceKey::new(provider(), &SECRET)
        .unwrap()
        .issue(now(), REALM.as_bytes())
        .unwrap()
}

impl<S: Service> Service for Tamper<S> {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        let credentials = request
            .headers()
            .get(HeaderName::AUTHORIZATION)
            .map(|v| Credentials::parse(v.as_bytes()).unwrap());
        let authorized = credentials.is_some();
        self.seen.lock().unwrap().push(credentials);
        let mode = *self.mode.lock().unwrap();
        if mode == Mode::StaleOnce && authorized {
            *self.mode.lock().unwrap() = Mode::Keep;
            let challenge =
                DigestChallenge::new(REALM, fresh_nonce(), Algorithm::Sha256, &[Qop::Auth])
                    .unwrap()
                    .with_stale(true);
            let mut head = ResponseHead::new(StatusCode::UNAUTHORIZED);
            head.headers.append(
                HeaderName::WWW_AUTHENTICATE,
                challenge.to_challenge().to_header_value(),
            );
            return Response::new(head, Body::empty());
        }
        let mut response = self.inner.call(request).await;
        let info = response
            .headers()
            .get(HeaderName::AUTHENTICATION_INFO)
            .map(|v| String::from_utf8(v.as_bytes().to_vec()).unwrap());
        let changed = match (mode, info) {
            (Mode::Strip, Some(_)) => None,
            (Mode::Corrupt, Some(info)) => {
                let at = info.find("rspauth=\"").unwrap() + 9;
                let flipped = if &info[at..=at] == "0" { "1" } else { "0" };
                Some(format!("{}{flipped}{}", &info[..at], &info[at + 1..]))
            }
            (Mode::NextNonce, Some(info)) => {
                Some(format!("{info}, nextnonce=\"{}\"", fresh_nonce()))
            }
            (_, info) => info,
        };
        let headers = response.headers_mut();
        headers.remove(HeaderName::AUTHENTICATION_INFO);
        if let Some(info) = changed {
            headers.insert(
                HeaderName::AUTHENTICATION_INFO,
                HeaderValue::from_bytes(info.as_bytes()).unwrap(),
            );
        }
        response
    }
}

/// A server for `REALM` that knows `Mufasa` with `Circle of Life`, whose
/// answers `mode` changes.
async fn start(mode: Mode) -> (String, Arc<Mutex<Mode>>, Seen) {
    let server = DigestServer::new(provider(), REALM)
        .unwrap()
        .with_algorithms(&[Algorithm::Sha256])
        .unwrap();
    let lookup = |user: &Username, _: Algorithm| {
        matches!(user, Username::Plain(name) if name == "Mufasa")
            .then(|| ((), StoredSecret::password("Mufasa", "Circle of Life")))
    };
    let nonces = NonceKey::new(provider(), &SECRET).unwrap();
    let inner = RequireDigest::new(server, nonces, lookup, |_: Request<Body>, (): ()| async {
        Response::new(ResponseHead::new(StatusCode::OK), Body::from("ok"))
    })
    .unwrap();
    let mode = Arc::new(Mutex::new(mode));
    let seen = Seen::default();
    let service = Tamper {
        inner,
        mode: mode.clone(),
        seen: seen.clone(),
    };
    let listener = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(listener.serve(service));
    (format!("http://{addr}"), mode, seen)
}

fn authenticator(base: &str) -> DigestAuthenticator {
    let space = ProtectionSpace::new(base).unwrap();
    DigestAuthenticator::new(provider(), space, "Mufasa", "Circle of Life")
        .unwrap()
        .allow_insecure_http(true)
}

fn client(authenticator: DigestAuthenticator) -> Client {
    Client::builder().authenticator(authenticator).build()
}

fn param(credentials: &Credentials, name: &str) -> String {
    String::from_utf8(credentials.param(name).unwrap().to_vec()).unwrap()
}

#[tokio::test]
async fn the_proof_of_the_server_is_checked() {
    let (base, _, _) = start(Mode::Keep).await;
    let client = client(authenticator(&base).require_server_proof(true));
    let response = client.get(&format!("{base}/a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_wrong_proof_fails_the_request() {
    let (base, _, seen) = start(Mode::Corrupt).await;
    let client = client(authenticator(&base));
    let error = client.get(&format!("{base}/a")).await.unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::Authentication(_)),
        "{error:?}"
    );
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_missing_proof_fails_only_when_required() {
    let (base, _, _) = start(Mode::Strip).await;
    let response = client(authenticator(&base))
        .get(&format!("{base}/a"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let error = client(authenticator(&base).require_server_proof(true))
        .get(&format!("{base}/a"))
        .await
        .unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::Authentication(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_refused_request_is_not_checked() {
    let (base, _, _) = start(Mode::Keep).await;
    let space = ProtectionSpace::new(&base).unwrap();
    let wrong = DigestAuthenticator::new(provider(), space, "Mufasa", "wrong")
        .unwrap()
        .allow_insecure_http(true)
        .require_server_proof(true);
    let response = client(wrong).get(&format!("{base}/a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn preemptive_credentials_save_the_challenge() {
    let (base, _, seen) = start(Mode::Keep).await;
    let client = client(authenticator(&base).preemptive(true));
    for path in ["/a", "/b", "/c"] {
        let response = client.get(&format!("{base}{path}")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    let seen = seen.lock().unwrap();
    // A challenge for the first request only; the nonce count goes on.
    assert_eq!(seen.len(), 4);
    assert!(seen[0].is_none());
    let counts: Vec<String> = seen[1..]
        .iter()
        .map(|c| param(c.as_ref().unwrap(), "nc"))
        .collect();
    assert_eq!(counts, ["00000001", "00000002", "00000003"]);
    let uris: Vec<String> = seen[1..]
        .iter()
        .map(|c| param(c.as_ref().unwrap(), "uri"))
        .collect();
    assert_eq!(uris, ["/a", "/b", "/c"]);
}

#[tokio::test]
async fn without_preemption_each_request_is_challenged() {
    let (base, _, seen) = start(Mode::Keep).await;
    let client = client(authenticator(&base));
    for _ in 0..2 {
        let response = client.get(&format!("{base}/a")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 4);
    assert!(seen[0].is_none() && seen[2].is_none());
}

#[tokio::test]
async fn the_next_request_takes_the_nextnonce() {
    let (base, mode, seen) = start(Mode::NextNonce).await;
    let client = client(authenticator(&base).preemptive(true));
    let response = client.get(&format!("{base}/a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    *mode.lock().unwrap() = Mode::Keep;
    let response = client.get(&format!("{base}/b")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    let first = seen[1].as_ref().unwrap();
    let second = seen[2].as_ref().unwrap();
    assert_ne!(param(first, "nonce"), param(second, "nonce"));
    assert_eq!(param(second, "nc"), "00000001");
}

#[tokio::test]
async fn a_stale_nonce_is_answered_within_the_request() {
    let (base, _, seen) = start(Mode::StaleOnce).await;
    let client = client(authenticator(&base));
    let response = client.get(&format!("{base}/a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert_ne!(
        param(seen[1].as_ref().unwrap(), "nonce"),
        param(seen[2].as_ref().unwrap(), "nonce")
    );
}

#[tokio::test]
async fn stale_preemptive_credentials_are_answered_again() {
    let (base, mode, seen) = start(Mode::Keep).await;
    let client = client(authenticator(&base).preemptive(true));
    let response = client.get(&format!("{base}/a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    *mode.lock().unwrap() = Mode::StaleOnce;
    let response = client.get(&format!("{base}/b")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // The preemptive request, its stale challenge, the answer.
    assert_eq!(seen.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn refused_credentials_are_not_tried_again() {
    let (base, _, seen) = start(Mode::Keep).await;
    let space = ProtectionSpace::new(&base).unwrap();
    let wrong = DigestAuthenticator::new(provider(), space, "Mufasa", "wrong")
        .unwrap()
        .allow_insecure_http(true)
        .preemptive(true);
    let client = client(wrong);
    for _ in 0..2 {
        let response = client.get(&format!("{base}/a")).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    // One try of the password per request: after the challenge, then
    // before it.
    let seen = seen.lock().unwrap();
    let tries: Vec<bool> = seen.iter().map(Option::is_some).collect();
    assert_eq!(tries, [false, true, true]);
}
