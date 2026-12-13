//! SCRAM authentication (RFC 7804) between `client::ScramAuthenticator`
//! and `server::RequireScram` over loopback, with a service in front of
//! the server that records requests and can change its answers.

#![cfg(all(feature = "h1", feature = "scram", feature = "rustcrypto"))]
// Test helpers outside `#[test]` functions fail loudly too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use whitetext::auth::{Challenge, Credentials};
use whitetext::client::{Client, ProtectionSpace, ScramAuthenticator};
use whitetext::security::crypto::rustcrypto::provider;
use whitetext::security::scram::{
    self, Limits, Mechanism, SALT_LEN, ScramChallenge, ScramCredentials, StoredCredentials,
};
use whitetext::server::{RequireScram, Server, Service};
use whitetext::{
    Body, ErrorKind, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

const REALM: &str = "api";
const SECRET: [u8; 32] = [0x42; 32];

/// How [`Tamper`] changes the server's answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// As the server gave them.
    Keep,
    /// Without `Authentication-Info`.
    Strip,
    /// With another server signature.
    Corrupt,
    /// With another `sid` in `Authentication-Info`.
    OtherSid,
    /// `Authentication-Info` in one field line per parameter.
    Split,
    /// A `200` to the client-first-message, without the exchange.
    Skip,
}

/// The `Authorization` and the body of each request the server got.
type Seen = Arc<Mutex<Vec<(Option<Credentials>, Vec<u8>)>>>;

struct Tamper<S> {
    inner: S,
    mode: Arc<Mutex<Mode>>,
    seen: Seen,
}

impl<S: Service> Service for Tamper<S> {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        let (head, body) = request.into_parts();
        let body = body.collect().await.unwrap();
        let credentials = head
            .headers
            .get(HeaderName::AUTHORIZATION)
            .map(|v| Credentials::parse(v.as_bytes()).unwrap());
        let first = credentials
            .as_ref()
            .is_some_and(|c| c.param("sid").is_none());
        self.seen.lock().unwrap().push((credentials, body.clone()));
        if first && *self.mode.lock().unwrap() == Mode::Skip {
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
        let mode = *self.mode.lock().unwrap();
        let changed = match mode {
            Mode::Keep | Mode::Skip => return response,
            Mode::Strip => vec![],
            Mode::Corrupt => {
                // `data` holds `v=` and the signature, in base64: a
                // character in the middle changes the signature.
                let at = info.find("data=").unwrap() + 12;
                let flipped = if &info[at..=at] == "A" { "B" } else { "A" };
                vec![format!("{}{flipped}{}", &info[..at], &info[at + 1..])]
            }
            Mode::OtherSid => {
                let at = info.find("sid=").unwrap() + 4;
                let flipped = if &info[at..=at] == "A" { "B" } else { "A" };
                vec![format!("{}{flipped}{}", &info[..at], &info[at + 1..])]
            }
            Mode::Split => info.split(", ").map(str::to_owned).collect(),
        };
        let headers = response.headers_mut();
        headers.remove(HeaderName::AUTHENTICATION_INFO);
        for line in changed {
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
    mechanisms: &'static [Mechanism],
    mode: Mode,
    max_sessions: usize,
    lifetime: Duration,
    case_mapped: bool,
    /// The lookup answers with the credentials of the other mechanism.
    wrong_mechanism: bool,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            mechanisms: &[Mechanism::ScramSha256],
            mode: Mode::Keep,
            max_sessions: whitetext::server::DEFAULT_MAX_SESSIONS,
            lifetime: Duration::from_secs(60),
            case_mapped: false,
            wrong_mechanism: false,
        }
    }
}

/// A server for `REALM` that knows `user` with `pencil` for both
/// mechanisms, answers with the user and the request body, and counts
/// the lookups.
async fn start(setup: Setup) -> (String, Seen, Arc<AtomicUsize>) {
    let stored: Vec<StoredCredentials> = Mechanism::ALL
        .iter()
        .map(|&m| StoredCredentials::generate(provider(), m, "pencil", 4096).unwrap())
        .collect();
    let lookups = Arc::new(AtomicUsize::new(0));
    let counter = lookups.clone();
    let wrong = setup.wrong_mechanism;
    let lookup = move |user: &str, mechanism: Mechanism| {
        counter.fetch_add(1, Ordering::SeqCst);
        let stored = stored
            .iter()
            .find(|s| (s.mechanism() == mechanism) != wrong)?;
        (user == "user").then(|| (format!("{user}/{mechanism}"), stored.clone()))
    };
    let inner = RequireScram::new(
        provider(),
        REALM,
        &SECRET,
        lookup,
        |request: Request<Body>, user: String| async move {
            let data = request.body.collect().await.unwrap();
            let mut body = format!("{user} ").into_bytes();
            body.extend(data);
            Response::new(ResponseHead::new(StatusCode::OK), Body::from(body))
        },
    )
    .unwrap()
    .mechanisms(setup.mechanisms)
    .unwrap()
    .max_sessions(setup.max_sessions)
    .session_lifetime(setup.lifetime)
    .username_case_mapped(setup.case_mapped);
    let seen = Seen::default();
    let service = Tamper {
        inner,
        mode: Arc::new(Mutex::new(setup.mode)),
        seen: seen.clone(),
    };
    let listener = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(listener.serve(service));
    (format!("http://{addr}"), seen, lookups)
}

fn authenticator(space: ProtectionSpace, username: &str, password: &str) -> ScramAuthenticator {
    ScramAuthenticator::new(provider(), space, username, password).unwrap()
}

fn client(authenticator: ScramAuthenticator) -> Client {
    Client::builder()
        .authenticator(authenticator.allow_insecure_http(true))
        .build()
}

fn request(method: Method, uri: &str, body: &'static str) -> Request<Body> {
    let uri = Uri::from_bytes(uri.as_bytes()).unwrap();
    Request::new(RequestHead::from_uri(method, uri), Body::from(body))
}

async fn text(response: Response<Body>) -> String {
    String::from_utf8(response.body.collect().await.unwrap()).unwrap()
}

/// The schemes and `sid`s of the `Authorization` of each request seen.
fn tries(seen: &Seen) -> Vec<Option<(String, bool)>> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|(c, _)| {
            c.as_ref()
                .map(|c| (c.scheme().to_owned(), c.param("sid").is_some()))
        })
        .collect()
}

fn space(base: &str) -> ProtectionSpace {
    ProtectionSpace::new(base).unwrap().with_realm(REALM)
}

fn sha256(sid: bool) -> Option<(String, bool)> {
    Some(("SCRAM-SHA-256".to_owned(), sid))
}

fn assert_authentication_error(error: &whitetext::Error) {
    assert!(
        matches!(error.kind(), ErrorKind::Authentication(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn round_trip_with_the_server_proof() {
    let (base, seen, lookups) = start(Setup::default()).await;
    let space = ProtectionSpace::new(&base).unwrap().with_realm(REALM);
    let client = client(authenticator(space, "user", "pencil"));
    let response = client.get(&format!("{base}/a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains(HeaderName::AUTHENTICATION_INFO));
    assert_eq!(text(response).await, "user/SCRAM-SHA-256 ");
    assert_eq!(tries(&seen), [None, sha256(false), sha256(true)]);
    // The first credentials name the realm of the challenge.
    let first = seen.lock().unwrap()[1].0.clone().unwrap();
    assert_eq!(first.param("realm"), Some(REALM.as_bytes()));
    // One lookup per client-first-message.
    assert_eq!(lookups.load(Ordering::SeqCst), 1);
    // Each request runs its own exchange.
    let response = client.get(&format!("{base}/b")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(seen.lock().unwrap().len(), 6);
}

#[tokio::test]
async fn the_body_is_sent_again_across_the_rounds() {
    let (base, seen, _) = start(Setup::default()).await;
    let space = ProtectionSpace::new(&base).unwrap();
    let client = client(authenticator(space, "user", "pencil"));
    let response = client
        .request(request(Method::POST, &format!("{base}/upload"), "payload"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text(response).await, "user/SCRAM-SHA-256 payload");
    let bodies: Vec<Vec<u8>> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|(_, b)| b.clone())
        .collect();
    assert_eq!(bodies, vec![b"payload".to_vec(); 3]);
}

#[tokio::test]
async fn wrong_passwords_and_unknown_users_get_the_same_answers() {
    let (base, seen, _) = start(Setup::default()).await;
    let uri = format!("{base}/a");
    let mut finals = Vec::new();
    for (user, password) in [("user", "wrong"), ("nobody", "pencil")] {
        let space = ProtectionSpace::new(&base).unwrap();
        let response = client(authenticator(space, user, password))
            .get(&uri)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        // The proof went once, and was refused with the first challenge.
        let www: Vec<HeaderValue> = response
            .headers()
            .get_all(HeaderName::WWW_AUTHENTICATE)
            .cloned()
            .collect();
        finals.push(www);
    }
    assert_eq!(finals[0], finals[1]);
    assert_eq!(
        tries(&seen),
        [
            None,
            sha256(false),
            sha256(true),
            None,
            sha256(false),
            sha256(true)
        ]
    );
    // The server-first-messages look alike: a salt of the same length,
    // the same iteration count.
    let known = server_first(&uri, "user").await.2;
    let unknown = server_first(&uri, "nobody").await.2;
    let shape = |message: &str| {
        let salt = message
            .split(',')
            .find_map(|a| a.strip_prefix("s="))
            .unwrap();
        let salt = whitetext::encoding::BASE64.decode(salt.as_bytes()).unwrap();
        let iterations = message.split(',').find_map(|a| a.strip_prefix("i="));
        (salt.len(), iterations.unwrap().to_owned())
    };
    assert_eq!(shape(&known), (SALT_LEN, "4096".to_owned()));
    assert_eq!(shape(&unknown), shape(&known));
    // An unknown user's salt is the same from one exchange to the next.
    assert_eq!(unknown_salt(&uri).await, unknown_salt(&uri).await);
}

async fn unknown_salt(uri: &str) -> String {
    salt(uri, "nobody").await
}

/// The salt that the server-first-message gives `user`.
async fn salt(uri: &str, user: &str) -> String {
    let message = server_first(uri, user).await.2;
    let salt = message.split(',').find_map(|a| a.strip_prefix("s="));
    salt.unwrap().to_owned()
}

#[tokio::test]
async fn credentials_stay_in_their_protection_space() {
    let (base, seen, _) = start(Setup::default()).await;
    let uri = format!("{base}/a");
    let elsewhere = [
        ProtectionSpace::new(&base).unwrap().with_realm("other"),
        ProtectionSpace::new("http://127.0.0.1:1").unwrap(),
        ProtectionSpace::new(&base.replace("http:", "https:")).unwrap(),
    ];
    for space in elsewhere {
        let response = client(authenticator(space, "user", "pencil"))
            .get(&uri)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    // Not over `http` without the opt-in.
    let space = ProtectionSpace::new(&base).unwrap();
    let plain = Client::builder()
        .authenticator(authenticator(space, "user", "pencil"))
        .build();
    let response = plain.get(&uri).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(tries(&seen), [None, None, None, None]);
}

#[tokio::test]
async fn a_forged_or_missing_server_proof_fails_the_request() {
    for mode in [Mode::Strip, Mode::Corrupt, Mode::OtherSid] {
        let (base, seen, _) = start(Setup {
            mode,
            ..Setup::default()
        })
        .await;
        let space = ProtectionSpace::new(&base).unwrap();
        let error = client(authenticator(space, "user", "pencil"))
            .get(&format!("{base}/a"))
            .await
            .unwrap_err();
        assert_authentication_error(&error);
        assert_eq!(seen.lock().unwrap().len(), 3);
    }
}

#[tokio::test]
async fn the_server_proof_may_span_field_lines() {
    let (base, _, _) = start(Setup {
        mode: Mode::Split,
        ..Setup::default()
    })
    .await;
    let space = ProtectionSpace::new(&base).unwrap();
    let response = client(authenticator(space, "user", "pencil"))
        .get(&format!("{base}/a"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn sha1_only_by_opt_in_and_never_over_sha256() {
    let (base, seen, _) = start(Setup {
        mechanisms: &[Mechanism::ScramSha1],
        ..Setup::default()
    })
    .await;
    let uri = format!("{base}/a");
    let space = ProtectionSpace::new(&base).unwrap();
    let response = client(authenticator(space.clone(), "user", "pencil"))
        .get(&uri)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(tries(&seen), [None]);
    let legacy = authenticator(space.clone(), "user", "pencil").allow_sha1(true);
    let response = client(legacy).get(&uri).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text(response).await, "user/SCRAM-SHA-1 ");

    // Both offered: SCRAM-SHA-256, in whatever order.
    let (base, seen, _) = start(Setup {
        mechanisms: &[Mechanism::ScramSha1, Mechanism::ScramSha256],
        ..Setup::default()
    })
    .await;
    let space = ProtectionSpace::new(&base).unwrap();
    let legacy = authenticator(space, "user", "pencil").allow_sha1(true);
    let response = client(legacy).get(&format!("{base}/a")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(tries(&seen), [None, sha256(false), sha256(true)]);
}

/// Sends `authorization` to `uri` without an authenticator.
async fn send(uri: &str, authorization: &Credentials) -> Response<Body> {
    let mut sent = request(Method::GET, uri, "");
    sent.headers_mut()
        .insert(HeaderName::AUTHORIZATION, authorization.to_header_value());
    Client::new().request(sent).await.unwrap()
}

/// Starts an exchange for `user` by hand: the client and the
/// server-first-message, with its `sid`.
async fn server_first(uri: &str, user: &str) -> (scram::Client, String, String) {
    let mechanism = Mechanism::ScramSha256;
    let client = scram::Client::new(provider(), mechanism, user, "pencil").unwrap();
    let response = send(uri, &client.credentials(None).unwrap()).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let value = response
        .headers()
        .get(HeaderName::WWW_AUTHENTICATE)
        .unwrap();
    let challenge = Challenge::parse_list(value.as_bytes()).unwrap().remove(0);
    let challenge = ScramChallenge::parse(&challenge, &Limits::default()).unwrap();
    let data = String::from_utf8(challenge.data.unwrap()).unwrap();
    (client, challenge.sid.unwrap(), data)
}

/// Starts an exchange by hand and computes its client-final-message.
async fn client_final(uri: &str) -> Credentials {
    let (client, sid, data) = server_first(uri, "user").await;
    let client = client.handle_server_first(data.as_bytes()).unwrap();
    client.credentials(Some(&sid)).unwrap()
}

#[tokio::test]
async fn a_session_is_used_once() {
    let (base, _, _) = start(Setup::default()).await;
    let uri = format!("{base}/a");
    let last = client_final(&uri).await;
    assert_eq!(send(&uri, &last).await.status(), StatusCode::OK);
    let replay = send(&uri, &last).await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    // The first challenge again.
    let value = replay.headers().get(HeaderName::WWW_AUTHENTICATE).unwrap();
    let challenge = Challenge::parse_list(value.as_bytes()).unwrap().remove(0);
    let challenge = ScramChallenge::parse(&challenge, &Limits::default()).unwrap();
    assert_eq!(challenge.realm.as_deref(), Some(REALM.as_bytes()));
    assert!(challenge.sid.is_none() && challenge.data.is_none());
    // A wrong proof spends the session too.
    let last = client_final(&uri).await;
    let mut wrong = ScramCredentials::parse(&last, &Limits::default()).unwrap();
    let at = wrong.data.len() - 3;
    wrong.data[at] = if wrong.data[at] == b'A' { b'B' } else { b'A' };
    let wrong = wrong.to_credentials().unwrap();
    assert_eq!(send(&uri, &wrong).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(send(&uri, &last).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_session_store_is_bounded() {
    let (base, _, _) = start(Setup {
        max_sessions: 2,
        ..Setup::default()
    })
    .await;
    let uri = format!("{base}/a");
    let first = client_final(&uri).await;
    let second = client_final(&uri).await;
    let third = client_final(&uri).await;
    // The oldest made room for the third.
    assert_eq!(send(&uri, &first).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(send(&uri, &second).await.status(), StatusCode::OK);
    assert_eq!(send(&uri, &third).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn sessions_expire() {
    let (base, _, _) = start(Setup {
        lifetime: Duration::from_millis(200),
        ..Setup::default()
    })
    .await;
    let uri = format!("{base}/a");
    let late = client_final(&uri).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(send(&uri, &late).await.status(), StatusCode::UNAUTHORIZED);
    let timely = client_final(&uri).await;
    assert_eq!(send(&uri, &timely).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn malformed_and_foreign_credentials() {
    let (base, _, _) = start(Setup::default()).await;
    let uri = format!("{base}/a");
    let cases: [(&[u8], StatusCode); 6] = [
        (b"SCRAM-SHA-256 data=\"!!!\"", StatusCode::BAD_REQUEST),
        // `n,,` without a user: no client-first-message.
        (b"SCRAM-SHA-256 data=\"biws\"", StatusCode::BAD_REQUEST),
        // `y,,n=user,r=abc`: a channel binding flag other than `n`.
        (
            b"SCRAM-SHA-256 data=\"eSwsbj11c2VyLHI9YWJj\"",
            StatusCode::BAD_REQUEST,
        ),
        (b"SCRAM-SHA-256 abc==", StatusCode::BAD_REQUEST),
        (b"Basic dXNlcjpwZW5jaWw=", StatusCode::UNAUTHORIZED),
        // A mechanism the server does not offer.
        (
            b"SCRAM-SHA-1 data=\"biwsbj11c2VyLHI9YWJj\"",
            StatusCode::UNAUTHORIZED,
        ),
    ];
    for (value, expected) in cases {
        let mut sent = request(Method::GET, &uri, "");
        sent.headers_mut().insert(
            HeaderName::AUTHORIZATION,
            HeaderValue::from_bytes(value).unwrap(),
        );
        let response = Client::new().request(sent).await.unwrap();
        assert_eq!(
            response.status(),
            expected,
            "{}",
            String::from_utf8_lossy(value)
        );
    }
}

#[tokio::test]
async fn names_and_passwords_are_checked_when_built() {
    let space = ProtectionSpace::new("https://example.org").unwrap();
    for (user, password) in [("", "pencil"), ("user", ""), (" user", "pencil")] {
        assert!(ScramAuthenticator::new(provider(), space.clone(), user, password).is_err());
    }
    let authenticator = authenticator(space, "user", "secretpw");
    let debug = format!("{authenticator:?}");
    assert!(!debug.contains("secretpw") && !debug.contains("\"user\""));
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

    async fn start_cached() -> (String, Arc<Mutex<Mode>>) {
        let stored =
            StoredCredentials::generate(provider(), Mechanism::ScramSha256, "pencil", 4096)
                .unwrap();
        let lookup = move |user: &str, _: Mechanism| {
            (user == "user").then(|| (user.to_owned(), stored.clone()))
        };
        let inner = RequireScram::new(provider(), REALM, &SECRET, lookup, resource).unwrap();
        let mode = Arc::new(Mutex::new(Mode::Keep));
        let service = Tamper {
            inner,
            mode: mode.clone(),
            seen: Seen::default(),
        };
        let listener = Server::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(listener.serve(service));
        (format!("http://{addr}"), mode)
    }

    async fn get(client: &Client, uri: &str) -> Result<StatusCode, whitetext::Error> {
        let response = client.get(uri).await?;
        let status = response.status();
        response.body.collect().await?;
        Ok(status)
    }

    #[tokio::test]
    async fn the_proof_of_a_304_is_checked() {
        let (base, mode) = start_cached().await;
        let uri = format!("{base}/r");
        let space = ProtectionSpace::new(&base).unwrap();
        let client = Client::builder()
            .authenticator(authenticator(space, "user", "pencil").allow_insecure_http(true))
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

#[tokio::test]
async fn case_mapped_names_tell_no_users_apart() {
    let (base, _, _) = start(Setup {
        case_mapped: true,
        ..Setup::default()
    })
    .await;
    let uri = format!("{base}/r");
    // The spellings of a known user and of an unknown one get one salt
    // each, as they would with names compared without regard to case.
    assert_eq!(salt(&uri, "user").await, salt(&uri, "USER").await);
    assert_eq!(salt(&uri, "nobody").await, salt(&uri, "NoBody").await);
    let response = client(authenticator(space(&base), "USER", "pencil"))
        .request(request(Method::GET, &uri, ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text(response).await, "user/SCRAM-SHA-256 ");
}

#[tokio::test]
async fn credentials_of_another_mechanism_count_as_an_unknown_user() {
    let (base, _, _) = start(Setup {
        wrong_mechanism: true,
        ..Setup::default()
    })
    .await;
    let uri = format!("{base}/r");
    // A server-first-message, not a `500`, and then the proof fails.
    let response = client(authenticator(space(&base), "user", "pencil"))
        .request(request(Method::GET, &uri, ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_skipped_exchange_fails_the_request() {
    let (base, seen, _) = start(Setup {
        mode: Mode::Skip,
        ..Setup::default()
    })
    .await;
    let error = client(authenticator(space(&base), "user", "pencil"))
        .request(request(Method::GET, &format!("{base}/r"), ""))
        .await
        .unwrap_err();
    assert_authentication_error(&error);
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn long_client_first_messages_are_refused() {
    let (base, _, lookups) = start(Setup::default()).await;
    let nonce = "a".repeat(whitetext::server::MAX_CLIENT_FIRST_LEN);
    let data = format!("n,,n=user,r={nonce}").into_bytes();
    let credentials = ScramCredentials::new(Mechanism::ScramSha256, data)
        .to_credentials()
        .unwrap();
    let response = send(&format!("{base}/r"), &credentials).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(lookups.load(Ordering::SeqCst), 0);
}
