//! The Digest session of `client::DigestAuthenticator` (RFC 7616): the
//! server's proof in `Authentication-Info`, `nextnonce`, stale nonces
//! within a request and preemptive credentials, against
//! `server::RequireDigest` behind a service that changes its answers.

#![cfg(all(feature = "h1", feature = "digest-auth", feature = "rustcrypto"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use whitetext::auth::{Challenge, Credentials};
use whitetext::client::{Client, DigestAuthenticator, ProtectionSpace};
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::digest_auth::{
    Algorithm, DigestChallenge, DigestServer, NonceKey, Qop, StoredSecret, Username,
};
use whitetext::server::{RequireDigest, Server, Service};
use whitetext::{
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
    /// The same without `stale=true`, as from a server that forgot the
    /// nonce.
    ForgetOnce,
    /// Every request with credentials gets a challenge with `stale=true`.
    AlwaysStale,
    /// Every request with credentials gets a challenge with a fresh
    /// nonce, without `stale=true`.
    AlwaysForget,
    /// Every request with credentials gets a challenge with their nonce,
    /// without `stale=true`.
    Refuse,
    /// With another `rspauth`, and fresh for an hour.
    #[cfg_attr(not(feature = "cache"), allow(dead_code, reason = "cache tests"))]
    CorruptFresh,
    /// Without `Authentication-Info`, and fresh for an hour.
    #[cfg_attr(not(feature = "cache"), allow(dead_code, reason = "cache tests"))]
    StripFresh,
    /// `Authentication-Info` in one field line per parameter.
    Split,
    /// `Authentication-Info` with a `nextnonce` but no `rspauth`.
    NextNonceOnly,
    /// Challenges limited to this `domain`.
    Domain(&'static str),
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
        let stale = match mode {
            Mode::StaleOnce | Mode::AlwaysStale => Some(true),
            Mode::ForgetOnce | Mode::AlwaysForget => Some(false),
            _ => None,
        };
        let sent = self.seen.lock().unwrap().last().cloned().flatten();
        if let Some(stale) = stale
            && authorized
        {
            if matches!(mode, Mode::StaleOnce | Mode::ForgetOnce) {
                *self.mode.lock().unwrap() = Mode::Keep;
            }
            return challenge(fresh_nonce(), stale);
        }
        if mode == Mode::Refuse
            && let Some(sent) = sent
        {
            return challenge(param(&sent, "nonce"), false);
        }
        let mut response = self.inner.call(request).await;
        if let Mode::Domain(domain) = mode {
            limit(&mut response, domain);
        }
        let info = response
            .headers()
            .get(HeaderName::AUTHENTICATION_INFO)
            .map(|v| String::from_utf8(v.as_bytes().to_vec()).unwrap());
        let changed = match (mode, info) {
            (Mode::Strip | Mode::StripFresh, Some(_)) => None,
            (Mode::Corrupt | Mode::CorruptFresh, Some(info)) => {
                let at = info.find("rspauth=\"").unwrap() + 9;
                let flipped = if &info[at..=at] == "0" { "1" } else { "0" };
                Some(format!("{}{flipped}{}", &info[..at], &info[at + 1..]))
            }
            (Mode::NextNonce, Some(info)) => {
                Some(format!("{info}, nextnonce=\"{}\"", fresh_nonce()))
            }
            (Mode::NextNonceOnly, Some(_)) => Some(format!("nextnonce=\"{}\"", fresh_nonce())),
            (_, info) => info,
        };
        let status = response.status();
        let headers = response.headers_mut();
        if matches!(mode, Mode::CorruptFresh | Mode::StripFresh)
            && status != StatusCode::UNAUTHORIZED
        {
            headers.insert(
                HeaderName::CACHE_CONTROL,
                HeaderValue::from_bytes(b"max-age=3600").unwrap(),
            );
        }
        headers.remove(HeaderName::AUTHENTICATION_INFO);
        if let Some(info) = changed {
            let lines: Vec<&str> = if mode == Mode::Split {
                info.split(", ").collect()
            } else {
                vec![info.as_str()]
            };
            for line in lines {
                headers.append(
                    HeaderName::AUTHENTICATION_INFO,
                    HeaderValue::from_bytes(line.as_bytes()).unwrap(),
                );
            }
        }
        response
    }
}

/// A `401` with a challenge of `nonce`.
fn challenge(nonce: String, stale: bool) -> Response<Body> {
    let challenge = DigestChallenge::new(REALM, nonce, Algorithm::Sha256, &[Qop::Auth])
        .unwrap()
        .with_stale(stale);
    let mut head = ResponseHead::new(StatusCode::UNAUTHORIZED);
    head.headers.append(
        HeaderName::WWW_AUTHENTICATE,
        challenge.to_challenge().to_header_value(),
    );
    Response::new(head, Body::empty())
}

/// Limits the challenges of `response` to `domain`.
fn limit(response: &mut Response<Body>, domain: &str) {
    let challenges: Vec<HeaderValue> = response
        .headers()
        .get_all(HeaderName::WWW_AUTHENTICATE)
        .flat_map(|v| Challenge::parse_list(v.as_bytes()).unwrap())
        .map(|c| {
            let digest = DigestChallenge::parse(&c).unwrap();
            let limited = digest.with_domain(&[domain]).unwrap();
            limited.to_challenge().to_header_value()
        })
        .collect();
    let headers = response.headers_mut();
    headers.remove(HeaderName::WWW_AUTHENTICATE);
    for challenge in challenges {
        headers.append(HeaderName::WWW_AUTHENTICATE, challenge);
    }
}

/// A resource to revalidate: stored, but checked with the server before
/// each use.
async fn resource(request: Request<Body>, (): ()) -> Response<Body> {
    let fresh = request.headers().contains(HeaderName::IF_NONE_MATCH);
    let status = if fresh {
        StatusCode::NOT_MODIFIED
    } else {
        StatusCode::OK
    };
    let mut head = ResponseHead::new(status);
    head.headers.insert(
        HeaderName::ETAG,
        HeaderValue::from_bytes(b"\"v1\"").unwrap(),
    );
    head.headers.insert(
        HeaderName::CACHE_CONTROL,
        HeaderValue::from_bytes(b"no-cache").unwrap(),
    );
    let body = if fresh {
        Body::empty()
    } else {
        Body::from("ok")
    };
    Response::new(head, body)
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
    let inner = RequireDigest::new(server, nonces, lookup, resource).unwrap();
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
    // One try of the password per request, after the challenge: refused
    // credentials do not go out before one.
    let seen = seen.lock().unwrap();
    let tries: Vec<bool> = seen.iter().map(Option::is_some).collect();
    assert_eq!(tries, [false, true, false, true]);
}

#[tokio::test]
async fn a_forgotten_nonce_is_answered_once_after_preemption() {
    let (base, mode, seen) = start(Mode::Keep).await;
    let client = client(authenticator(&base).preemptive(true));
    for (path, forget) in [("/a", false), ("/b", true), ("/c", false)] {
        if forget {
            *mode.lock().unwrap() = Mode::ForgetOnce;
        }
        let response = client.get(&format!("{base}{path}")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
    let seen = seen.lock().unwrap();
    // `/a`: challenged. `/b`: preempted on the forgotten nonce, then
    // answered. `/c`: preempted on the new nonce.
    let tries: Vec<bool> = seen.iter().map(Option::is_some).collect();
    assert_eq!(tries, [false, true, true, true, true]);
    let nonce = |i: usize| param(seen[i].as_ref().unwrap(), "nonce");
    assert_eq!(nonce(2), nonce(1));
    assert_ne!(nonce(3), nonce(2));
    assert_eq!(nonce(4), nonce(3));
}

#[tokio::test]
async fn endless_stale_challenges_end() {
    let (base, mode, seen) = start(Mode::Keep).await;
    let client = client(authenticator(&base).preemptive(true));
    let response = client.get(&format!("{base}/a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    *mode.lock().unwrap() = Mode::AlwaysStale;
    let response = client.get(&format!("{base}/b")).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // The preemptive try and two answers.
    assert_eq!(seen.lock().unwrap().len(), 2 + 3);
}

#[tokio::test]
async fn the_proof_may_span_field_lines() {
    let (base, _, _) = start(Mode::Split).await;
    let client = client(authenticator(&base).require_server_proof(true));
    let response = client.get(&format!("{base}/a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_required_proof_is_not_replaced_by_a_nextnonce() {
    let (base, mode, seen) = start(Mode::Keep).await;
    let authenticator = authenticator(&base)
        .require_server_proof(true)
        .preemptive(true);
    let client = client(authenticator);
    let response = client.get(&format!("{base}/a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    *mode.lock().unwrap() = Mode::NextNonceOnly;
    let error = client.get(&format!("{base}/b")).await.unwrap_err();
    assert!(
        matches!(error.kind(), ErrorKind::Authentication(_)),
        "{error:?}"
    );
    *mode.lock().unwrap() = Mode::Keep;
    let response = client.get(&format!("{base}/c")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // `/c` goes on the nonce of `/b`, not on the unproven `nextnonce`.
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 4);
    let nonce = |i: usize| param(seen[i].as_ref().unwrap(), "nonce");
    assert_eq!(nonce(3), nonce(2));
}

#[tokio::test]
async fn an_unproven_nextnonce_is_taken_when_no_proof_is_required() {
    let (base, mode, seen) = start(Mode::NextNonceOnly).await;
    let client = client(authenticator(&base).preemptive(true));
    let response = client.get(&format!("{base}/a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    *mode.lock().unwrap() = Mode::Keep;
    let response = client.get(&format!("{base}/b")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert_ne!(
        param(seen[1].as_ref().unwrap(), "nonce"),
        param(seen[2].as_ref().unwrap(), "nonce")
    );
}

#[tokio::test]
async fn preemption_stays_in_the_domain() {
    let (base, _, seen) = start(Mode::Domain("/a/")).await;
    let client = client(authenticator(&base).preemptive(true));
    for path in ["/a/x", "/a/y", "/b", "/a/../b"] {
        let response = client.get(&format!("{base}{path}")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
    let seen = seen.lock().unwrap();
    let tries: Vec<bool> = seen.iter().map(Option::is_some).collect();
    // `/a/x` challenged, `/a/y` preempted, `/b` and `/a/../b` challenged.
    assert_eq!(tries, [false, true, true, false, true, false, true]);
}

#[cfg(feature = "cache")]
mod revalidation {
    use super::*;
    use whitetext::client::MemoryCache;

    fn cached(authenticator: DigestAuthenticator) -> Client {
        Client::builder()
            .authenticator(authenticator)
            .cache(MemoryCache::new(1 << 20))
            .build()
    }

    async fn get(client: &Client, uri: &str) -> Result<StatusCode, whitetext::Error> {
        let response = client.get(uri).await?;
        let status = response.status();
        response.body.collect().await?;
        Ok(status)
    }

    #[tokio::test]
    async fn the_proof_of_a_304_is_checked() {
        let (base, mode, seen) = start(Mode::Keep).await;
        let uri = format!("{base}/r");
        let authenticator = authenticator(&base)
            .preemptive(true)
            .require_server_proof(true);
        let client = cached(authenticator);
        assert_eq!(get(&client, &uri).await.unwrap(), StatusCode::OK);
        assert_eq!(get(&client, &uri).await.unwrap(), StatusCode::OK);
        let revalidated = seen.lock().unwrap().last().unwrap().clone();
        assert!(revalidated.is_some(), "the revalidation was authenticated");
        for forged in [Mode::Corrupt, Mode::Strip, Mode::CorruptFresh] {
            *mode.lock().unwrap() = forged;
            let error = get(&client, &uri).await.unwrap_err();
            assert!(
                matches!(error.kind(), ErrorKind::Authentication(_)),
                "{error:?}"
            );
        }
        // The forged `304` did not make the stored response fresh: the
        // next request still asks the server.
        *mode.lock().unwrap() = Mode::Keep;
        let asked = seen.lock().unwrap().len();
        assert_eq!(get(&client, &uri).await.unwrap(), StatusCode::OK);
        assert!(seen.lock().unwrap().len() > asked);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_response_is_not_stored() {
        let (base, mode, seen) = start(Mode::StripFresh).await;
        let client = cached(authenticator(&base).require_server_proof(true));
        // The body may be copied before the refusal comes: try many
        // times, as a race would not show at once.
        for i in 0..40 {
            let error = get(&client, &format!("{base}/fresh/{i}"))
                .await
                .unwrap_err();
            assert!(
                matches!(error.kind(), ErrorKind::Authentication(_)),
                "{error:?}"
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        *mode.lock().unwrap() = Mode::Keep;
        for i in 0..40 {
            let asked = seen.lock().unwrap().len();
            let status = get(&client, &format!("{base}/fresh/{i}")).await.unwrap();
            assert_eq!(status, StatusCode::OK);
            assert!(
                seen.lock().unwrap().len() > asked,
                "{i} served from the cache"
            );
        }
    }
}

#[tokio::test]
async fn preempted_credentials_get_one_answer_at_most() {
    let (base, mode, seen) = start(Mode::Keep).await;
    let client = client(authenticator(&base).preemptive(true));
    let response = client.get(&format!("{base}/a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    *mode.lock().unwrap() = Mode::AlwaysForget;
    for _ in 0..2 {
        let response = client.get(&format!("{base}/b")).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let seen = seen.lock().unwrap();
    let tries: Vec<bool> = seen.iter().map(Option::is_some).collect();
    // `/b`: preempted and answered once; then no longer preempted: one
    // answer after the challenge.
    assert_eq!(tries, [false, true, true, true, false, true]);
}

#[tokio::test]
async fn a_refusal_of_the_preempted_nonce_is_not_answered() {
    let (base, mode, seen) = start(Mode::Keep).await;
    let client = client(authenticator(&base).preemptive(true));
    let response = client.get(&format!("{base}/a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    *mode.lock().unwrap() = Mode::Refuse;
    let response = client.get(&format!("{base}/b")).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    *mode.lock().unwrap() = Mode::Keep;
    let response = client.get(&format!("{base}/c")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let seen = seen.lock().unwrap();
    let tries: Vec<bool> = seen.iter().map(Option::is_some).collect();
    // `/b`: preempted, refused, not answered. `/c`: not preempted.
    assert_eq!(tries, [false, true, true, false, true]);
}
