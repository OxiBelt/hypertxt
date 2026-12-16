//! Authentication sessions of the client (`Authenticator::session`) over
//! loopback, with a scheme of two round trips whose server proves itself
//! in `Authentication-Info`.

#![cfg(all(feature = "h1", feature = "auth"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use whitetext::auth::Credentials;
use whitetext::client::{
    AuthError, AuthSession, Authenticator, Client, Completed, MAX_ROUNDS, Unauthorized,
};
use whitetext::server::Server;
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// What the server saw: the `Authorization` of each request, and its body.
type Seen = Arc<Mutex<Vec<(Option<String>, Vec<u8>)>>>;

/// A server of the `Two` scheme: `401` with `Two step=1` to a request
/// without credentials, `401` with `Two step=2` to `Two step=1`, and `200`
/// with `Authentication-Info: proof=<proof>` to `Two step=2`. Any other
/// credentials get `Two step=1` again.
async fn start(proof: &'static str) -> (String, Seen) {
    let seen: Seen = Arc::default();
    let log = seen.clone();
    let listener = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(listener.serve(move |request: Request<Body>| {
        let log = log.clone();
        async move {
            let authorization = request
                .headers()
                .get(HeaderName::AUTHORIZATION)
                .map(|v| String::from_utf8(v.as_bytes().to_vec()).unwrap());
            let body = request.body.collect().await.unwrap();
            log.lock().unwrap().push((authorization.clone(), body));
            let (status, field, value) = match authorization.as_deref() {
                Some("Two step=2") => (
                    StatusCode::OK,
                    HeaderName::AUTHENTICATION_INFO,
                    format!("proof={proof}"),
                ),
                Some("Two step=1") => (
                    StatusCode::UNAUTHORIZED,
                    HeaderName::WWW_AUTHENTICATE,
                    "Two step=2".to_owned(),
                ),
                _ => (
                    StatusCode::UNAUTHORIZED,
                    HeaderName::WWW_AUTHENTICATE,
                    "Two step=1".to_owned(),
                ),
            };
            let mut head = ResponseHead::new(status);
            head.headers
                .append(field, HeaderValue::from_bytes(value.as_bytes()).unwrap());
            if status == StatusCode::OK {
                head.headers.append(
                    HeaderName::CACHE_CONTROL,
                    HeaderValue::from_bytes(b"max-age=60").unwrap(),
                );
            }
            Response::new(head, Body::from("done"))
        }
    }));
    (format!("http://{addr}"), seen)
}

/// Answers `Two` challenges with their step, and checks the proof.
#[derive(Default)]
struct Two {
    /// Credentials to send first.
    initial: Option<&'static str>,
    /// What each session's `finish` saw: the status and `from_cache`.
    finished: Arc<Mutex<Vec<(u16, bool)>>>,
}

struct TwoSession<'a> {
    authenticator: &'a Two,
}

impl Authenticator for Two {
    fn respond(&self, _: &Unauthorized<'_>) -> Option<Credentials> {
        panic!("the client uses the session")
    }

    fn session(&self, _request: &RequestHead) -> Option<Box<dyn AuthSession + '_>> {
        Some(Box::new(TwoSession {
            authenticator: self,
        }))
    }
}

impl AuthSession for TwoSession<'_> {
    fn initial(&mut self, _request: &RequestHead) -> Option<Credentials> {
        self.authenticator
            .initial
            .map(|c| Credentials::parse(c.as_bytes()).unwrap())
    }

    fn respond(&mut self, unauthorized: &Unauthorized<'_>) -> Option<Credentials> {
        let challenge = unauthorized
            .challenges
            .iter()
            .find(|c| c.scheme_is("Two"))?;
        let step = std::str::from_utf8(challenge.param("step")?).ok()?;
        Credentials::parse(format!("Two step={step}").as_bytes()).ok()
    }

    fn finish(&mut self, completed: &Completed<'_>) -> Result<(), AuthError> {
        let status = completed.response.status;
        self.authenticator
            .finished
            .lock()
            .unwrap()
            .push((status.as_u16(), completed.from_cache));
        if status != StatusCode::OK {
            return Ok(());
        }
        match completed
            .response
            .headers
            .get(HeaderName::AUTHENTICATION_INFO)
        {
            Some(info) if info.as_bytes() == b"proof=good" => Ok(()),
            _ => Err("the server did not prove itself".into()),
        }
    }
}

fn request(method: Method, uri: &str, body: Body) -> Request<Body> {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(method, uri), body)
}

fn authorizations(seen: &Seen) -> Vec<Option<String>> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|(a, _)| a.clone())
        .collect()
}

#[tokio::test]
async fn a_session_answers_two_challenges_and_checks_the_proof() {
    let (base, seen) = start("good").await;
    let two = Two::default();
    let finished = two.finished.clone();
    let client = Client::builder().authenticator(two).build();
    let response = client
        .request(request(
            Method::POST,
            &format!("{base}/x"),
            Body::from("payload"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        authorizations(&seen),
        [None, Some("Two step=1".into()), Some("Two step=2".into())]
    );
    // The body went out with every attempt.
    assert!(seen.lock().unwrap().iter().all(|(_, b)| b == b"payload"));
    assert_eq!(*finished.lock().unwrap(), [(200, false)]);
}

#[tokio::test]
async fn a_refused_proof_fails_the_request() {
    let (base, seen) = start("forged").await;
    let client = Client::builder().authenticator(Two::default()).build();
    let error = client.get(&format!("{base}/x")).await.unwrap_err();
    let ErrorKind::Authentication(source) = error.kind() else {
        panic!("{error:?}");
    };
    assert_eq!(source.to_string(), "the server did not prove itself");
    assert!(error.to_string().starts_with("authentication failed"));
    assert_eq!(seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn initial_credentials_skip_the_challenges() {
    let (base, seen) = start("good").await;
    let two = Two {
        initial: Some("Two step=2"),
        ..Two::default()
    };
    let client = Client::builder().authenticator(two).build();
    let response = client.get(&format!("{base}/x")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(authorizations(&seen), [Some("Two step=2".into())]);

    // Not over the caller's own credentials.
    seen.lock().unwrap().clear();
    let mut own = request(Method::GET, &format!("{base}/x"), Body::empty());
    own.head.headers.insert(
        HeaderName::AUTHORIZATION,
        HeaderValue::from_bytes(b"Two step=1").unwrap(),
    );
    let response = client.request(own).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        authorizations(&seen),
        [Some("Two step=1".into()), Some("Two step=2".into())]
    );
}

/// Answers every challenge with new credentials.
struct Endless(AtomicUsize);

impl Authenticator for Endless {
    fn respond(&self, _: &Unauthorized<'_>) -> Option<Credentials> {
        let n = self.0.fetch_add(1, Ordering::SeqCst);
        Credentials::parse(format!("Two n={n}").as_bytes()).ok()
    }

    fn session(&self, _request: &RequestHead) -> Option<Box<dyn AuthSession + '_>> {
        struct S<'a>(&'a Endless);
        impl AuthSession for S<'_> {
            fn respond(&mut self, u: &Unauthorized<'_>) -> Option<Credentials> {
                self.0.respond(u)
            }
        }
        Some(Box::new(S(self)))
    }
}

#[tokio::test]
async fn rounds_are_bounded() {
    let (base, seen) = start("good").await;
    let client = Client::builder()
        .authenticator(Endless(AtomicUsize::new(0)))
        .build();
    let response = client.get(&format!("{base}/x")).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(seen.lock().unwrap().len(), MAX_ROUNDS + 1);
}

#[tokio::test]
async fn an_authenticator_without_a_session_answers_once() {
    let (base, seen) = start("good").await;
    let answers = Arc::new(AtomicUsize::new(0));
    let counter = answers.clone();
    let client = Client::builder()
        .authenticator(move |_: &Unauthorized<'_>| {
            counter.fetch_add(1, Ordering::SeqCst);
            Credentials::parse(b"Two step=1").ok()
        })
        .build();
    let response = client.get(&format!("{base}/x")).await.unwrap();
    // `Two step=1` is challenged again, and not answered twice.
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(answers.load(Ordering::SeqCst), 1);
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_streamed_body_is_not_sent_again() {
    let (base, seen) = start("good").await;
    let two = Two::default();
    let finished = two.finished.clone();
    let client = Client::builder().authenticator(two).build();
    let (mut sender, body) = Body::channel(1);
    tokio::spawn(async move {
        sender.send_data(b"streamed".to_vec()).await.unwrap();
        sender.finish();
    });
    let response = client
        .request(request(Method::POST, &format!("{base}/x"), body))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(authorizations(&seen), [None]);
    // The session still sees the response it ends with.
    assert_eq!(*finished.lock().unwrap(), [(401, false)]);
}

#[cfg(feature = "cache")]
#[tokio::test]
async fn a_session_learns_that_the_cache_answered() {
    use whitetext::client::MemoryCache;

    let (base, seen) = start("good").await;
    let two = Two {
        initial: Some("Two step=2"),
        ..Two::default()
    };
    let finished = two.finished.clone();
    let client = Client::builder()
        .authenticator(two)
        .cache(MemoryCache::new(1 << 20))
        .build();
    for _ in 0..2 {
        let response = client.get(&format!("{base}/cached")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response.body.collect().await.unwrap();
    }
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(*finished.lock().unwrap(), [(200, false), (200, true)]);
}
