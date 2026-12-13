//! Mutual authentication (RFC 8120) between `client::MutualAuthenticator`
//! and `server::RequireMutual` over loopback, with a service in front of
//! the server that records requests and can change its answers.

#![cfg(all(feature = "h1", feature = "mutual", feature = "rustcrypto"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use whitetext::auth::{Challenge, Credentials};
use whitetext::client::{Client, MutualAuthenticator, ProtectionSpace};
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::mutual::{
    Algorithm, AuthRealm, Limits, MutualChallenge, Reason, ServerConfig, StoredCredentials, Target,
    Validation,
};
use whitetext::server::{RequireMutual, Server, Service};
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

const REALM: &str = "api";

/// How [`Tamper`] changes the server's answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// As the server gave them.
    Keep,
    /// Without `Authentication-Info`.
    Strip,
    /// With another `vks`.
    Corrupt,
    /// With another `sid` in `Authentication-Info`.
    OtherSid,
    /// A `200` to a req-KEX-C1, without the exchange.
    Skip,
}

/// The `Authorization` and the body of each request the server got.
type Seen = Arc<Mutex<Vec<(Option<Credentials>, Vec<u8>)>>>;

struct Tamper<S> {
    inner: S,
    mode: Arc<Mutex<Mode>>,
    seen: Seen,
}

/// `value` with the character after `name=` changed.
fn flip_after(value: &str, name: &str) -> String {
    let at = value.find(name).unwrap() + name.len();
    let flipped = if &value[at..=at] == "a" { "b" } else { "a" };
    format!("{}{flipped}{}", &value[..at], &value[at + 1..])
}

impl<S: Service> Service for Tamper<S> {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        let (head, body) = request.into_parts();
        let body = body.collect().await.unwrap();
        let credentials = head
            .headers
            .get(HeaderName::AUTHORIZATION)
            .map(|v| Credentials::parse(v.as_bytes()).unwrap());
        let kex = credentials
            .as_ref()
            .is_some_and(|c| c.param("kc1").is_some());
        self.seen.lock().unwrap().push((credentials, body.clone()));
        let mode = *self.mode.lock().unwrap();
        if kex && mode == Mode::Skip {
            return Response::new(ResponseHead::new(StatusCode::OK), Body::from("skipped"));
        }
        let mut response = self.inner.call(Request::new(head, Body::from(body))).await;
        let info = response
            .headers()
            .get(HeaderName::AUTHENTICATION_INFO)
            .map(|v| String::from_utf8(v.as_bytes().to_vec()).unwrap());
        let Some(info) = info else {
            return response;
        };
        let changed = match mode {
            Mode::Keep | Mode::Skip => return response,
            Mode::Strip => None,
            Mode::Corrupt => Some(flip_after(&info, "vks=")),
            Mode::OtherSid => Some(flip_after(&info, "sid=")),
        };
        let headers = response.headers_mut();
        headers.remove(HeaderName::AUTHENTICATION_INFO);
        if let Some(line) = changed {
            headers.append(
                HeaderName::AUTHENTICATION_INFO,
                HeaderValue::from_bytes(line.as_bytes()).unwrap(),
            );
        }
        response
    }
}

/// The settings of a test server.
struct Setup {
    mode: Mode,
    max_sessions: usize,
    lifetime: Duration,
    /// The `path` of the 401-KEX-S1.
    path: Option<&'static str>,
    /// The host clients reach the server at, and its `auth-scope`.
    host: &'static str,
    scope: Option<&'static str>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            mode: Mode::Keep,
            max_sessions: whitetext::server::DEFAULT_MAX_MUTUAL_SESSIONS,
            lifetime: Duration::from_secs(60),
            path: None,
            host: "127.0.0.1",
            scope: None,
        }
    }
}

struct Started {
    base: String,
    seen: Seen,
    mode: Arc<Mutex<Mode>>,
    /// Whether the lookup knows `user`.
    known: Arc<AtomicBool>,
}

fn realm() -> AuthRealm {
    AuthRealm::new(
        Algorithm::IsoKam3EcP256Sha256,
        Validation::Host,
        REALM.as_bytes(),
    )
}

/// A server for `REALM` that knows `user` with `pencil` and answers with
/// the user and the request body.
async fn start(setup: Setup) -> Started {
    let listener = Server::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = Target::new("http", setup.host, port).unwrap();
    let mut realm = realm();
    if let Some(scope) = setup.scope {
        realm = realm.with_auth_scope(scope).unwrap();
    }
    let stored = StoredCredentials::derive(provider(), &realm, &target, "user", "pencil").unwrap();
    let mut config = ServerConfig::new(realm);
    config.path = setup.path.map(str::to_owned);
    let known = Arc::new(AtomicBool::new(true));
    let lookup = {
        let known = known.clone();
        move |user: &str| {
            (user == "user" && known.load(Ordering::SeqCst))
                .then(|| (user.to_owned(), stored.clone()))
        }
    };
    let inner = RequireMutual::new(
        provider(),
        target,
        config,
        lookup,
        |request: Request<Body>, user: String| async move {
            let data = request.body.collect().await.unwrap();
            let mut body = format!("{user} ").into_bytes();
            body.extend(data);
            Response::new(ResponseHead::new(StatusCode::OK), Body::from(body))
        },
    )
    .unwrap()
    .max_sessions(setup.max_sessions)
    .session_lifetime(setup.lifetime);
    let seen = Seen::default();
    let mode = Arc::new(Mutex::new(setup.mode));
    let service = Tamper {
        inner,
        mode: mode.clone(),
        seen: seen.clone(),
    };
    tokio::spawn(listener.serve(service));
    Started {
        base: format!("http://127.0.0.1:{port}"),
        seen,
        mode,
        known,
    }
}

fn authenticator(base: &str, username: &str, password: &str) -> MutualAuthenticator {
    let space = ProtectionSpace::new(base).unwrap().with_realm(REALM);
    MutualAuthenticator::new(provider(), space, username, password)
        .unwrap()
        .allow_insecure_http(true)
}

fn client(authenticator: MutualAuthenticator) -> Client {
    Client::builder().authenticator(authenticator).build()
}

fn request(method: Method, uri: &str, body: &'static str) -> Request<Body> {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(method, uri), Body::from(body))
}

async fn text(response: Response<Body>) -> String {
    String::from_utf8(response.body.collect().await.unwrap()).unwrap()
}

/// A request the server got: without credentials, a req-KEX-C1, or a
/// req-VFY-C with its `sid` and `nc`.
#[derive(Debug, PartialEq, Eq)]
enum Try {
    Plain,
    Kex,
    Vfy(String, u64),
}

fn tries(seen: &Seen) -> Vec<Try> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|(c, _)| match c {
            None => Try::Plain,
            Some(c) if c.param("kc1").is_some() => Try::Kex,
            Some(c) => {
                let text = |name| String::from_utf8(c.param(name).unwrap().to_vec()).unwrap();
                Try::Vfy(text("sid"), text("nc").parse().unwrap())
            }
        })
        .collect()
}

/// The `sid` of the req-VFY-C at `i`.
fn sid(tries: &[Try], i: usize) -> String {
    match &tries[i] {
        Try::Vfy(sid, _) => sid.clone(),
        other => panic!("not a req-VFY-C: {other:?}"),
    }
}

fn assert_authentication_error(error: &whitetext::Error) {
    assert!(
        matches!(error.kind(), ErrorKind::Authentication(_)),
        "{error:?}"
    );
}

/// The Mutual challenge of `response`.
fn challenge(response: &Response<Body>) -> MutualChallenge {
    let value = response
        .headers()
        .get(HeaderName::WWW_AUTHENTICATE)
        .unwrap();
    let challenge = Challenge::parse_list(value.as_bytes()).unwrap().remove(0);
    MutualChallenge::parse(&challenge, &Limits::default()).unwrap()
}

fn reason(response: &Response<Body>) -> Reason {
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    match challenge(response) {
        MutualChallenge::Init(init) => init.reason,
        MutualChallenge::KexS1(_) => panic!("a 401-KEX-S1"),
    }
}

#[tokio::test]
async fn exchanges_verify_the_server_and_sessions_are_reused() {
    let s = start(Setup {
        path: Some("/api/"),
        ..Setup::default()
    })
    .await;
    let client = client(authenticator(&s.base, "user", "pencil"));
    let response = client.get(&format!("{}/api/a", s.base)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains(HeaderName::AUTHENTICATION_INFO));
    assert_eq!(text(response).await, "user ");
    let seen = tries(&s.seen);
    assert_eq!(seen[..2], [Try::Plain, Try::Kex]);
    let session = sid(&seen, 2);
    assert_eq!(seen[2], Try::Vfy(session.clone(), 1));

    // The same path, another path in `path`, then the first again: one
    // round trip each on the session, with the next nonce number.
    for (path, nc) in [("/api/a", 2), ("/api/b?q", 3), ("/api/a", 4)] {
        let response = client.get(&format!("{}{path}", s.base)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(tries(&s.seen).pop().unwrap(), Try::Vfy(session.clone(), nc));
    }
    assert_eq!(s.seen.lock().unwrap().len(), 6);

    // Outside `path`: the 401-INIT of the realm gets the session's
    // req-VFY-C, and the path is remembered (RFC 8120 §5.1).
    for (path, expected) in [
        ("/other", vec![Try::Plain, Try::Vfy(session.clone(), 5)]),
        ("/other", vec![Try::Vfy(session.clone(), 6)]),
        (
            "/api/../other",
            vec![Try::Plain, Try::Vfy(session.clone(), 7)],
        ),
    ] {
        let before = s.seen.lock().unwrap().len();
        let response = client.get(&format!("{}{path}", s.base)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(tries(&s.seen)[before..], expected, "{path}");
    }

    // Without `path`, the path of an authenticated request is covered.
    let s = start(Setup::default()).await;
    let client = self::client(authenticator(&s.base, "user", "pencil"));
    for _ in 0..2 {
        let response = client.get(&format!("{}/a", s.base)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    let response = client.get(&format!("{}/b", s.base)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let seen = tries(&s.seen);
    let session = sid(&seen, 2);
    assert_eq!(
        seen[3..],
        [
            Try::Vfy(session.clone(), 2),
            Try::Plain,
            Try::Vfy(session, 3)
        ]
    );
}

#[tokio::test]
async fn concurrent_requests_share_a_session() {
    let s = start(Setup::default()).await;
    let client = client(authenticator(&s.base, "user", "pencil"));
    let uri = format!("{}/a", s.base);
    assert_eq!(client.get(&uri).await.unwrap().status(), StatusCode::OK);
    let requests = (0..8).map(|_| {
        let (client, uri) = (client.clone(), uri.clone());
        tokio::spawn(async move { client.get(&uri).await.unwrap().status() })
    });
    for request in requests.collect::<Vec<_>>() {
        assert_eq!(request.await.unwrap(), StatusCode::OK);
    }
    // One req-VFY-C each, with nonce numbers 2 to 9 in some order.
    let seen = tries(&s.seen);
    let session = sid(&seen, 2);
    let mut numbers: Vec<u64> = seen[3..]
        .iter()
        .map(|t| match t {
            Try::Vfy(sid, nc) if *sid == session => *nc,
            other => panic!("{other:?}"),
        })
        .collect();
    numbers.sort_unstable();
    assert_eq!(numbers, (2..=9).collect::<Vec<_>>());
}

#[tokio::test]
async fn a_user_the_lookup_forgets_loses_the_session() {
    let s = start(Setup::default()).await;
    let client = client(authenticator(&s.base, "user", "pencil"));
    let uri = format!("{}/a", s.base);
    assert_eq!(client.get(&uri).await.unwrap().status(), StatusCode::OK);
    s.known.store(false, Ordering::SeqCst);
    // A 401-INIT to the req-VFY-C goes to the caller, without a new
    // exchange.
    let response = client.get(&uri).await.unwrap();
    assert_eq!(reason(&response), Reason::AuthFailed);
    assert_eq!(tries(&s.seen)[3..], [Try::Vfy(sid(&tries(&s.seen), 2), 2)]);
    // Both sides dropped the session.
    s.known.store(true, Ordering::SeqCst);
    assert_eq!(client.get(&uri).await.unwrap().status(), StatusCode::OK);
    assert_eq!(tries(&s.seen)[4..6], [Try::Plain, Try::Kex]);
}

#[tokio::test]
async fn the_body_is_sent_again_across_the_rounds() {
    let s = start(Setup::default()).await;
    let client = client(authenticator(&s.base, "user", "pencil"));
    let response = client
        .request(request(
            Method::POST,
            &format!("{}/upload", s.base),
            "payload",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text(response).await, "user payload");
    let bodies: Vec<Vec<u8>> = s
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|(_, b)| b.clone())
        .collect();
    assert_eq!(bodies, vec![b"payload".to_vec(); 3]);
}

#[tokio::test]
async fn a_forgotten_session_gets_a_new_key_exchange() {
    let s = start(Setup {
        lifetime: Duration::from_millis(200),
        ..Setup::default()
    })
    .await;
    let client = client(authenticator(&s.base, "user", "pencil"));
    let uri = format!("{}/a", s.base);
    assert_eq!(client.get(&uri).await.unwrap().status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(400)).await;
    // The server expired the session: 401-STALE, and one new exchange.
    let response = client.get(&uri).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let seen = tries(&s.seen);
    let (old, new) = (sid(&seen, 2), sid(&seen, 5));
    assert_eq!(
        seen[3..],
        [Try::Vfy(old.clone(), 2), Try::Kex, Try::Vfy(new.clone(), 1)]
    );
    assert_ne!(old, new);
    // The new session is the one kept.
    assert_eq!(client.get(&uri).await.unwrap().status(), StatusCode::OK);
    assert_eq!(tries(&s.seen).pop().unwrap(), Try::Vfy(new, 2));
}

#[tokio::test]
async fn the_session_store_is_bounded() {
    let s = start(Setup {
        max_sessions: 1,
        ..Setup::default()
    })
    .await;
    let uri = format!("{}/a", s.base);
    let first = client(authenticator(&s.base, "user", "pencil"));
    let second = client(authenticator(&s.base, "user", "pencil"));
    assert_eq!(first.get(&uri).await.unwrap().status(), StatusCode::OK);
    // The second session pushes the first out.
    assert_eq!(second.get(&uri).await.unwrap().status(), StatusCode::OK);
    assert_eq!(first.get(&uri).await.unwrap().status(), StatusCode::OK);
    let seen = tries(&s.seen);
    assert_eq!(seen.len(), 9);
    assert_eq!(seen[6..8], [Try::Vfy(sid(&seen, 2), 2), Try::Kex]);
    assert_eq!(seen[8], Try::Vfy(sid(&seen, 8), 1));
}

#[tokio::test]
async fn wrong_passwords_and_unknown_users_get_the_same_answers() {
    let s = start(Setup::default()).await;
    let uri = format!("{}/a", s.base);
    let mut answers = Vec::new();
    for (user, password) in [("user", "wrong"), ("nobody", "pencil")] {
        let response = client(authenticator(&s.base, user, password))
            .get(&uri)
            .await
            .unwrap();
        // The req-VFY-C went once, and was refused with a 401-INIT.
        assert_eq!(reason(&response), Reason::AuthFailed);
        let www: Vec<HeaderValue> = response
            .headers()
            .get_all(HeaderName::WWW_AUTHENTICATE)
            .cloned()
            .collect();
        answers.push(www);
    }
    assert_eq!(answers[0], answers[1]);
    let seen = tries(&s.seen);
    for attempt in seen.chunks(3) {
        assert_eq!(attempt[..2], [Try::Plain, Try::Kex]);
        assert!(matches!(attempt[2], Try::Vfy(_, 1)));
    }
    assert_eq!(seen.len(), 6);
}

#[tokio::test]
async fn credentials_stay_in_their_space_and_scope() {
    let s = start(Setup::default()).await;
    let uri = format!("{}/a", s.base);
    let elsewhere = [
        ProtectionSpace::new(&s.base).unwrap().with_realm("other"),
        ProtectionSpace::new("http://127.0.0.1:1").unwrap(),
        ProtectionSpace::new(&s.base.replace("http:", "https:")).unwrap(),
    ];
    for space in elsewhere {
        let authenticator = MutualAuthenticator::new(provider(), space, "user", "pencil")
            .unwrap()
            .allow_insecure_http(true);
        let response = client(authenticator).get(&uri).await.unwrap();
        assert_eq!(reason(&response), Reason::Initial);
    }
    // Not over `http` without the opt-in.
    let space = ProtectionSpace::new(&s.base).unwrap();
    let plain = MutualAuthenticator::new(provider(), space, "user", "pencil").unwrap();
    let response = client(plain).get(&uri).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        tries(&s.seen),
        [Try::Plain, Try::Plain, Try::Plain, Try::Plain]
    );

    // An `auth-scope` that does not cover the server the client reached.
    let s = start(Setup {
        host: "localhost",
        scope: Some("localhost"),
        ..Setup::default()
    })
    .await;
    let response = client(authenticator(&s.base, "user", "pencil"))
        .get(&format!("{}/a", s.base))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(tries(&s.seen), [Try::Plain]);
}

#[tokio::test]
async fn a_forged_or_missing_vks_fails_the_request() {
    for mode in [Mode::Strip, Mode::Corrupt, Mode::OtherSid] {
        let s = start(Setup {
            mode,
            ..Setup::default()
        })
        .await;
        let client = client(authenticator(&s.base, "user", "pencil"));
        let uri = format!("{}/a", s.base);
        assert_authentication_error(&client.get(&uri).await.unwrap_err());
        assert_eq!(s.seen.lock().unwrap().len(), 3);
        // The session was not kept.
        *s.mode.lock().unwrap() = Mode::Keep;
        assert_eq!(client.get(&uri).await.unwrap().status(), StatusCode::OK);
        assert_eq!(tries(&s.seen)[3..5], [Try::Plain, Try::Kex]);

        // Nor is a kept session after a forged answer.
        *s.mode.lock().unwrap() = mode;
        assert_authentication_error(&client.get(&uri).await.unwrap_err());
        assert!(matches!(tries(&s.seen)[6], Try::Vfy(_, 2)));
        *s.mode.lock().unwrap() = Mode::Keep;
        assert_eq!(client.get(&uri).await.unwrap().status(), StatusCode::OK);
        assert_eq!(tries(&s.seen)[7..9], [Try::Plain, Try::Kex]);
    }
}

#[tokio::test]
async fn a_skipped_exchange_fails_the_request() {
    let s = start(Setup {
        mode: Mode::Skip,
        ..Setup::default()
    })
    .await;
    let error = client(authenticator(&s.base, "user", "pencil"))
        .get(&format!("{}/a", s.base))
        .await
        .unwrap_err();
    assert_authentication_error(&error);
    assert_eq!(tries(&s.seen), [Try::Plain, Try::Kex]);
}

/// Sends `authorization` to `uri` without an authenticator.
async fn send(uri: &str, authorization: &HeaderValue) -> Response<Body> {
    let mut sent = request(Method::GET, uri, "");
    sent.headers_mut()
        .insert(HeaderName::AUTHORIZATION, authorization.clone());
    Client::new().request(sent).await.unwrap()
}

#[tokio::test]
async fn a_replayed_nonce_number_is_refused() {
    let s = start(Setup::default()).await;
    let uri = format!("{}/a", s.base);
    let client = client(authenticator(&s.base, "user", "pencil"));
    assert_eq!(client.get(&uri).await.unwrap().status(), StatusCode::OK);
    let replayed = s.seen.lock().unwrap()[2].0.clone().unwrap();
    let response = send(&uri, &replayed.to_header_value()).await;
    assert_eq!(reason(&response), Reason::StaleSession);
    // The replay ended the session: the client's next request gets
    // 401-STALE, and a new exchange.
    assert_eq!(client.get(&uri).await.unwrap().status(), StatusCode::OK);
    let seen = tries(&s.seen);
    assert_eq!(seen[4..6], [Try::Vfy(sid(&seen, 2), 2), Try::Kex]);
    assert_ne!(sid(&seen, 6), sid(&seen, 2));
}

#[tokio::test]
async fn malformed_and_foreign_credentials() {
    let s = start(Setup::default()).await;
    let uri = format!("{}/a", s.base);
    let kex = format!(
        "version=1, algorithm=iso-kam3-ec-p256-sha256, validation=host, \
         auth-scope=\"{}\", realm=\"api\"",
        s.base
    );
    let cases: [(String, StatusCode, Option<Reason>); 7] = [
        (format!("Mutual {kex}"), StatusCode::BAD_REQUEST, None),
        (
            format!("Mutual {kex}, user=\"user\", kc1=zz"),
            StatusCode::BAD_REQUEST,
            None,
        ),
        (
            format!("Mutual {kex}, sid=00, nc=1, vkc=00"),
            StatusCode::BAD_REQUEST,
            None,
        ),
        ("Mutual abc==".to_owned(), StatusCode::BAD_REQUEST, None),
        (
            "Basic dXNlcjpwZW5jaWw=".to_owned(),
            StatusCode::UNAUTHORIZED,
            Some(Reason::Initial),
        ),
        // A valid req-VFY-C shape for a session the server never made.
        (
            format!("Mutual {kex}, sid=0011, nc=1, vkc={}", "ab".repeat(32)),
            StatusCode::UNAUTHORIZED,
            Some(Reason::StaleSession),
        ),
        // A req-KEX-C1 of an algorithm the server does not know.
        (
            format!(
                "Mutual {}, user=\"user\", kc1=00",
                kex.replace("iso-kam3-ec-p256-sha256", "unknown")
            ),
            StatusCode::UNAUTHORIZED,
            Some(Reason::InvalidParameters),
        ),
    ];
    for (value, expected, reason) in cases {
        let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
        let response = send(&uri, &value).await;
        assert_eq!(response.status(), expected, "{value:?}");
        if let Some(expected) = reason {
            assert_eq!(self::reason(&response), expected, "{value:?}");
        }
    }
}

/// Two realms on one server: `a` for the paths under `/a/`, which its
/// 401-KEX-S1 says covers the whole server, and `b` for the others.
struct Realms<A, B> {
    a: A,
    b: B,
}

impl<A: Service, B: Service> Service for Realms<A, B> {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        let in_a = request
            .head
            .path
            .as_ref()
            .is_some_and(|p| p.path().starts_with("/a/"));
        if in_a {
            self.a.call(request).await
        } else {
            self.b.call(request).await
        }
    }
}

/// A Mutual guard of realm `name` for `user` with `pencil`.
fn guard(target: &Target, name: &str, path: Option<&str>) -> impl Service + use<> {
    let realm = AuthRealm::new(
        Algorithm::IsoKam3EcP256Sha256,
        Validation::Host,
        name.as_bytes(),
    );
    let stored = StoredCredentials::derive(provider(), &realm, target, "user", "pencil").unwrap();
    let mut config = ServerConfig::new(realm);
    config.path = path.map(str::to_owned);
    RequireMutual::new(
        provider(),
        target.clone(),
        config,
        move |user: &str| (user == "user").then(|| (user.to_owned(), stored.clone())),
        |_: Request<Body>, user: String| async move {
            Response::new(ResponseHead::new(StatusCode::OK), Body::from(user))
        },
    )
    .unwrap()
}

#[tokio::test]
async fn a_request_in_another_realm_keeps_the_session() {
    let listener = Server::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = Target::new("http", "127.0.0.1", port).unwrap();
    let seen = Seen::default();
    let service = Tamper {
        inner: Realms {
            a: guard(&target, "a", Some("/")),
            b: guard(&target, "b", None),
        },
        mode: Arc::new(Mutex::new(Mode::Keep)),
        seen: seen.clone(),
    };
    tokio::spawn(listener.serve(service));
    let base = format!("http://127.0.0.1:{port}");
    // Any realm of the origin.
    let space = ProtectionSpace::new(&base).unwrap();
    let authenticator = MutualAuthenticator::new(provider(), space, "user", "pencil")
        .unwrap()
        .allow_insecure_http(true);
    let client = client(authenticator);
    let get = async |path: &str| {
        let before = seen.lock().unwrap().len();
        let response = client.get(&format!("{base}{path}")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        tries(&seen).split_off(before)
    };
    let first = get("/a/1").await;
    assert_eq!(first[..2], [Try::Plain, Try::Kex]);
    let a = sid(&first, 2);
    // Realm `a`'s `path` covers `/b/1` too, but realm `b` answers it:
    // its 401-INIT gets a key exchange of `b`, and `a`'s session stays.
    let other = get("/b/1").await;
    assert_eq!(other[..2], [Try::Vfy(a.clone(), 2), Try::Kex]);
    let b = sid(&other, 2);
    assert_ne!(a, b);
    assert_eq!(get("/a/2").await, [Try::Vfy(a.clone(), 3)]);
    // Two sessions cover `/b/1` now: it goes without credentials, and
    // the 401-INIT of `b` gets `b`'s session.
    assert_eq!(get("/b/1").await, [Try::Plain, Try::Vfy(b.clone(), 2)]);
    // A path that only `a`'s `path` covers, in realm `b`: the 401-INIT
    // of `b` gets `b`'s kept session, and both sessions stay in use.
    assert_eq!(
        get("/b/2").await,
        [Try::Vfy(a.clone(), 4), Try::Vfy(b.clone(), 3)]
    );
    assert_eq!(get("/a/3").await, [Try::Vfy(a, 5)]);
    assert_eq!(get("/b/2").await, [Try::Plain, Try::Vfy(b, 4)]);
}

#[tokio::test]
async fn names_and_passwords_are_checked_when_built() {
    let space = ProtectionSpace::new("https://example.org").unwrap();
    for (user, password) in [("", "pencil"), ("user", ""), (" user", "pencil")] {
        assert!(MutualAuthenticator::new(provider(), space.clone(), user, password).is_err());
    }
    let authenticator = MutualAuthenticator::new(provider(), space, "user", "secretpw").unwrap();
    let debug = format!("{authenticator:?}");
    assert!(!debug.contains("secretpw") && !debug.contains("\"user\""));
}

#[tokio::test]
async fn tls_validation_is_refused() {
    let target = Target::new("https", "example.org", 443).unwrap();
    let realm = AuthRealm::new(
        Algorithm::IsoKam3EcP256Sha256,
        Validation::TlsServerEndPoint,
        b"r",
    );
    let service = RequireMutual::new(
        provider(),
        target.with_channel_binding(Validation::TlsServerEndPoint, vec![1; 32]),
        ServerConfig::new(realm),
        |_: &str| None::<((), StoredCredentials)>,
        |_: Request<Body>, (): ()| async {
            Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
        },
    );
    assert!(service.is_err());
}

#[tokio::test]
async fn a_path_that_clients_would_refuse_is_refused_when_built() {
    let target = Target::new("http", "127.0.0.1", 8080).unwrap();
    for (path, fits) in [
        ("/a /b", true),
        ("/a\r\n/b", false),
        (&*"/".repeat(2049), false),
    ] {
        let mut config = ServerConfig::new(realm());
        config.path = Some(path.to_owned());
        let service = RequireMutual::new(
            provider(),
            target.clone(),
            config,
            |_: &str| None::<((), StoredCredentials)>,
            |_: Request<Body>, (): ()| async {
                Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
            },
        );
        assert_eq!(service.is_ok(), fits, "{path:?}");
    }
}

#[cfg(feature = "cache")]
mod revalidation {
    use super::*;
    use whitetext::client::MemoryCache;

    /// A resource to revalidate: stored, but checked with the server
    /// before each use.
    async fn resource(request: Request<Body>, _: String) -> Response<Body> {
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

    async fn get(client: &Client, uri: &str) -> Result<StatusCode, whitetext::Error> {
        let response = client.get(uri).await?;
        let status = response.status();
        response.body.collect().await?;
        Ok(status)
    }

    #[tokio::test]
    async fn the_vks_of_a_304_is_checked() {
        let listener = Server::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = Target::new("http", "127.0.0.1", port).unwrap();
        let stored =
            StoredCredentials::derive(provider(), &realm(), &target, "user", "pencil").unwrap();
        let lookup = move |user: &str| (user == "user").then(|| (user.to_owned(), stored.clone()));
        let inner = RequireMutual::new(
            provider(),
            target,
            ServerConfig::new(realm()),
            lookup,
            resource,
        )
        .unwrap();
        let mode = Arc::new(Mutex::new(Mode::Keep));
        let service = Tamper {
            inner,
            mode: mode.clone(),
            seen: Seen::default(),
        };
        tokio::spawn(listener.serve(service));
        let base = format!("http://127.0.0.1:{port}");
        let uri = format!("{base}/r");
        let client = Client::builder()
            .authenticator(authenticator(&base, "user", "pencil"))
            .cache(MemoryCache::new(1 << 20))
            .build();
        assert_eq!(get(&client, &uri).await.unwrap(), StatusCode::OK);
        // Revalidated with a `304` that carries the proof.
        assert_eq!(get(&client, &uri).await.unwrap(), StatusCode::OK);
        for forged in [Mode::Corrupt, Mode::Strip] {
            *mode.lock().unwrap() = forged;
            assert_authentication_error(&get(&client, &uri).await.unwrap_err());
        }
        *mode.lock().unwrap() = Mode::Keep;
        assert_eq!(get(&client, &uri).await.unwrap(), StatusCode::OK);
    }
}
