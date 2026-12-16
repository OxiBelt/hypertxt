//! Caching extension scenarios: immutable responses (RFC 8246), stale
//! content (RFC 5861), `Cache-Status` (RFC 9211), targeted cache control
//! (RFC 9213), cache groups (RFC 9875), freshening with `HEAD` (RFC 9111
//! §4.3.5), live content (RFC 8673) and Memento (RFC 7089).
//!
//! - The semantics server serves the routes under [`PREFIX`] ([`answer`]);
//! - `caching-client <protocol> <base>` checks the client's cache, live
//!   content and Memento against them, and prints a `PASS` or `FAIL` line
//!   per check; it fails when any check failed.

use std::sync::OnceLock;
use std::time::Duration;

use whitetext::cache::CacheOptions;
use whitetext::client::{Client, MemoryCache};
use whitetext::date::HttpDate;
use whitetext::memento::{self, Memento, TimeMap};
use whitetext::server::{LiveContent, timegate_response, timemap_response};
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

use crate::H2C;

/// The routes of these scenarios start with it.
pub(crate) const PREFIX: &str = "/caching/";
/// The body of the cacheable routes.
const BODY: &str = "cached\n";
/// The Mementos' datetimes, in order, of `/caching/web/N`.
pub(crate) const MEMENTOS: [&str; 3] = [
    "Tue, 20 Jun 2000 18:02:59 GMT",
    "Wed, 21 Jun 2000 01:17:31 GMT",
    "Tue, 27 Oct 2009 20:49:54 GMT",
];
/// The live content held at first, before lines are appended.
const LIVE_START: usize = 64;
/// How long the client waits for all checks.
const TIMEOUT: Duration = Duration::from_secs(40);

type Failure = String;

/// Live content that grows by a line every 100 ms while the server runs.
fn live() -> &'static LiveContent {
    static LIVE: OnceLock<LiveContent> = OnceLock::new();
    LIVE.get_or_init(|| {
        let content = LiveContent::new(1 << 20);
        content.append(&[b'.'; LIVE_START]);
        let appended = content.clone();
        tokio::spawn(async move {
            let mut n = 0u64;
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                appended.append(format!("line {n}\n").as_bytes());
                n += 1;
            }
        });
        content
    })
}

/// Starts what the routes need; call once the runtime runs.
pub(crate) fn start() {
    live();
}

fn timemap() -> Option<TimeMap> {
    let mut map = TimeMap::new("/caching/page").ok()?;
    for (i, datetime) in MEMENTOS.iter().enumerate() {
        let datetime = memento::parse_datetime(datetime.as_bytes()).ok()?;
        map = map.with_memento(Memento::new(format!("/caching/web/{i}"), datetime).ok()?);
    }
    map.with_timegate("/caching/timegate").ok()
}

fn with(mut head: ResponseHead, fields: &[(HeaderName, &'static str)]) -> ResponseHead {
    for (name, value) in fields {
        head.headers
            .append(name.clone(), HeaderValue::from_static(value));
    }
    head
}

/// The answer to a request for `path` under [`PREFIX`].
pub(crate) fn answer(request: &RequestHead, path: &str) -> Response<Body> {
    let ok = ResponseHead::new(StatusCode::OK);
    let cc = HeaderName::CACHE_CONTROL;
    let cacheable = |head: ResponseHead| {
        let body = if request.method == Method::HEAD {
            Body::empty()
        } else {
            Body::from(BODY)
        };
        let mut head = head;
        head.headers
            .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_static("7"));
        Response::new(head, body)
    };
    let not_modified = request.headers.contains(HeaderName::IF_NONE_MATCH);
    match (&request.method, path) {
        (_, "/caching/immutable") if not_modified => Response::new(
            with(
                ResponseHead::new(StatusCode::NOT_MODIFIED),
                &[(HeaderName::ETAG, "\"imm\"")],
            ),
            Body::empty(),
        ),
        (_, "/caching/immutable") => cacheable(with(
            ok,
            &[
                (cc, "max-age=600, immutable"),
                (HeaderName::ETAG, "\"imm\""),
            ],
        )),
        (_, "/caching/swr") => cacheable(with(ok, &[(cc, "max-age=1, stale-while-revalidate=60")])),
        (_, "/caching/targeted") => cacheable(with(
            ok,
            &[
                (cc, "no-store"),
                (HeaderName::CDN_CACHE_CONTROL, "max-age=600"),
            ],
        )),
        (&Method::POST, "/caching/groups/a") => {
            Response::new(ResponseHead::new(StatusCode::NO_CONTENT), Body::empty())
        }
        (_, "/caching/groups/a" | "/caching/groups/b") => cacheable(with(
            ok,
            &[(cc, "max-age=600"), (HeaderName::CACHE_GROUPS, "\"e2e\"")],
        )),
        (_, "/caching/head") => {
            let control = if request.method == Method::HEAD {
                "max-age=600"
            } else {
                "max-age=1"
            };
            cacheable(with(ok, &[(cc, control)]))
        }
        (_, "/caching/live") => live().respond(
            request,
            with(ok, &[(HeaderName::CONTENT_TYPE, "text/plain")]),
        ),
        (_, path) => memento_answer(request, path),
    }
}

fn memento_answer(request: &RequestHead, path: &str) -> Response<Body> {
    let Some(map) = timemap() else {
        return Response::new(
            ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR),
            Body::empty(),
        );
    };
    match path {
        "/caching/timegate" => timegate_response(request, &map, Some("/caching/timemap")),
        "/caching/timemap" => timemap_response(request, &map, Some("/caching/timemap")),
        "/caching/page" => {
            let mut head = ResponseHead::new(StatusCode::OK);
            if let Ok(links) =
                memento::original_links(Some("/caching/timegate"), Some("/caching/timemap"))
            {
                head.headers
                    .append(HeaderName::LINK, whitetext::link::to_header_value(&links));
            }
            Response::new(head, Body::from("now\n"))
        }
        _ => {
            let index = path
                .strip_prefix("/caching/web/")
                .and_then(|i| i.parse::<usize>().ok());
            match index {
                Some(i) if i < map.mementos().len() => {
                    let mut head = ResponseHead::new(StatusCode::OK);
                    memento::memento_fields(
                        &mut head.headers,
                        &map,
                        i,
                        Some("/caching/timegate"),
                        Some("/caching/timemap"),
                    );
                    Response::new(head, Body::from(format!("state {i}\n")))
                }
                _ => Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty()),
            }
        }
    }
}

/// Runs the client checks against the semantics server at `base`.
pub(crate) async fn client(protocol: &str, base: &str) -> Result<(), Failure> {
    let h2 = protocol == H2C;
    let checks = async {
        let results = [
            ("immutable", immutable(h2, base).await),
            ("stale-while-revalidate", stale(h2, base).await),
            ("cache-status", cache_status(h2, base).await),
            ("targeted", targeted(h2, base).await),
            ("cache-groups", groups(h2, base).await),
            ("head-freshening", head(h2, base).await),
            ("live", live_content(h2, base).await),
            ("memento", find_memento(h2, base).await),
        ];
        let mut failed = Vec::new();
        for (name, result) in results {
            match result {
                Ok(()) => println!("PASS {name}"),
                Err(failure) => {
                    println!("FAIL {name}: {failure}");
                    failed.push(name);
                }
            }
        }
        if failed.is_empty() {
            Ok(())
        } else {
            Err(format!("checks failed: {}", failed.join(", ")))
        }
    };
    tokio::time::timeout(TIMEOUT, checks)
        .await
        .map_err(|_| format!("no result within {TIMEOUT:?}"))?
}

fn cached_client(h2: bool, cache: MemoryCache) -> Client {
    Client::builder()
        .http2_prior_knowledge(h2)
        .cache(cache)
        .build()
}

/// `method base + path` with `fields`; the response head and body.
async fn send(
    client: &Client,
    method: Method,
    base: &str,
    path: &str,
    fields: &[(HeaderName, &'static str)],
) -> Result<(ResponseHead, Vec<u8>), Failure> {
    let url = format!("{base}{path}");
    let uri = Uri::from_bytes(url.as_bytes()).map_err(|_| format!("invalid URL {url}"))?;
    let mut head = RequestHead::from_uri(method.clone(), uri);
    for (name, value) in fields {
        head.headers
            .append(name.clone(), HeaderValue::from_static(value));
    }
    let response = client
        .request(Request::new(head, Body::empty()))
        .await
        .map_err(|error| format!("{method} {path}: {error}"))?;
    let (head, body) = response.into_parts();
    let body = body
        .collect_limited(crate::MAX_BODY)
        .await
        .map_err(|error| format!("{method} {path}: {error}"))?;
    Ok((head, body))
}

/// Whether the response came from the cache: it has an `Age`.
fn from_cache(head: &ResponseHead) -> bool {
    head.headers.contains(HeaderName::AGE)
}

fn expect(what: &str, ok: bool) -> Result<(), Failure> {
    if ok { Ok(()) } else { Err(what.to_owned()) }
}

/// A reload (`max-age=0`) of a fresh immutable response comes from the
/// cache; a force reload (`no-cache`) goes to the server (RFC 8246 §2).
async fn immutable(h2: bool, base: &str) -> Result<(), Failure> {
    let options = CacheOptions::private().immutable_over_http(true);
    let cache = MemoryCache::new(1 << 20)
        .with_options(options)
        .cache_status("e2e")
        .map_err(|error| format!("cache name: {error}"))?;
    let client = cached_client(h2, cache);
    let path = "/caching/immutable";
    send(&client, Method::GET, base, path, &[]).await?;
    let (head, body) = send(
        &client,
        Method::GET,
        base,
        path,
        &[(HeaderName::CACHE_CONTROL, "max-age=0")],
    )
    .await?;
    expect(
        "reload not served from the cache",
        from_cache(&head) && body == BODY.as_bytes(),
    )?;
    let (head, _) = send(
        &client,
        Method::GET,
        base,
        path,
        &[(HeaderName::CACHE_CONTROL, "no-cache")],
    )
    .await?;
    // Revalidated with a `304`, which `Cache-Status` shows.
    let member = head
        .headers
        .get(HeaderName::CACHE_STATUS)
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .unwrap_or_default();
    expect(
        &format!("force reload not sent to the server: Cache-Status {member:?}"),
        head.status == StatusCode::OK
            && member.contains("fwd=request")
            && member.contains("fwd-status=304"),
    )
}

/// Within `stale-while-revalidate`, a stale response is served at once
/// (RFC 5861 §3).
async fn stale(h2: bool, base: &str) -> Result<(), Failure> {
    let client = cached_client(h2, MemoryCache::new(1 << 20));
    let path = "/caching/swr";
    send(&client, Method::GET, base, path, &[]).await?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (head, body) = send(&client, Method::GET, base, path, &[]).await?;
    expect(
        "stale response not served",
        from_cache(&head) && body == BODY.as_bytes(),
    )
}

/// The cache adds its `Cache-Status` member: `fwd=uri-miss` and `stored`
/// first, then `hit` (RFC 9211).
async fn cache_status(h2: bool, base: &str) -> Result<(), Failure> {
    let cache = MemoryCache::new(1 << 20)
        .cache_status("e2e")
        .map_err(|error| format!("cache name: {error}"))?;
    let client = cached_client(h2, cache);
    let path = "/caching/groups/b";
    let member = |head: &ResponseHead| {
        head.headers
            .get(HeaderName::CACHE_STATUS)
            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
            .unwrap_or_default()
    };
    let (head, _) = send(&client, Method::GET, base, path, &[]).await?;
    let first = member(&head);
    expect(
        &format!("first Cache-Status {first:?}"),
        first.starts_with("e2e;") && first.contains("fwd=uri-miss") && first.contains("stored"),
    )?;
    let (head, _) = send(&client, Method::GET, base, path, &[]).await?;
    let second = member(&head);
    expect(
        &format!("second Cache-Status {second:?}"),
        second.starts_with("e2e;") && second.contains("hit"),
    )
}

/// `CDN-Cache-Control` rules a cache that targets it, which stores what
/// `Cache-Control: no-store` forbids others (RFC 9213 §2).
async fn targeted(h2: bool, base: &str) -> Result<(), Failure> {
    let path = "/caching/targeted";
    let options = CacheOptions::private().targets([HeaderName::CDN_CACHE_CONTROL]);
    let client = cached_client(h2, MemoryCache::new(1 << 20).with_options(options));
    send(&client, Method::GET, base, path, &[]).await?;
    let (head, _) = send(&client, Method::GET, base, path, &[]).await?;
    expect("targeted response not stored", from_cache(&head))?;
    let client = cached_client(h2, MemoryCache::new(1 << 20));
    send(&client, Method::GET, base, path, &[]).await?;
    let (head, _) = send(&client, Method::GET, base, path, &[]).await?;
    expect("no-store response stored", !from_cache(&head))
}

/// A `POST` to one member of a group invalidates the others (RFC 9875
/// §2).
async fn groups(h2: bool, base: &str) -> Result<(), Failure> {
    let client = cached_client(h2, MemoryCache::new(1 << 20));
    send(&client, Method::GET, base, "/caching/groups/a", &[]).await?;
    send(&client, Method::GET, base, "/caching/groups/b", &[]).await?;
    let (head, _) = send(&client, Method::GET, base, "/caching/groups/b", &[]).await?;
    expect("group member not stored", from_cache(&head))?;
    send(&client, Method::POST, base, "/caching/groups/a", &[]).await?;
    let (head, _) = send(&client, Method::GET, base, "/caching/groups/b", &[]).await?;
    expect("group member not invalidated", !from_cache(&head))
}

/// A `200` to `HEAD` with the same length freshens the stored `GET`
/// response (RFC 9111 §4.3.5).
async fn head(h2: bool, base: &str) -> Result<(), Failure> {
    let client = cached_client(h2, MemoryCache::new(1 << 20));
    let path = "/caching/head";
    send(&client, Method::GET, base, path, &[]).await?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    send(&client, Method::HEAD, base, path, &[]).await?;
    let (head, body) = send(&client, Method::GET, base, path, &[]).await?;
    expect(
        "GET not freshened by HEAD",
        from_cache(&head) && body == BODY.as_bytes(),
    )
}

/// Live content from position 0 comes as it is appended (RFC 8673 §2.2).
async fn live_content(h2: bool, base: &str) -> Result<(), Failure> {
    let client = Client::builder().http2_prior_knowledge(h2).build();
    let mut live = client
        .get_live(&format!("{base}/caching/live"), 0)
        .await
        .map_err(|error| format!("get_live: {error}"))?;
    expect(&format!("not live: {:?}", live.content_range), live.live)?;
    let mut received = 0;
    while received <= LIVE_START + 200 {
        let Some(data) = live.response.body.data().await else {
            return Err(format!("live body ended after {received} bytes"));
        };
        received += data.map_err(|error| format!("live body: {error}"))?.len();
    }
    Ok(())
}

/// From the Original Resource through its TimeGate to the Memento closest
/// to a datetime (RFC 7089 §4).
async fn find_memento(h2: bool, base: &str) -> Result<(), Failure> {
    let client = Client::builder().http2_prior_knowledge(h2).build();
    let datetime =
        HttpDate::parse(b"Thu, 31 May 2007 20:35:00 GMT").map_err(|_| "date".to_owned())?;
    let found = client
        .get_memento(&format!("{base}/caching/page"), datetime)
        .await
        .map_err(|error| format!("get_memento: {error}"))?;
    let path = found.uri.path_and_query().path().to_owned();
    expect(
        &format!("ended at {path}"),
        found.is_memento() && path == "/caching/web/2",
    )?;
    let body = found
        .response
        .body
        .collect_limited(crate::MAX_BODY)
        .await
        .map_err(|error| format!("Memento body: {error}"))?;
    expect("Memento body", body == b"state 2\n")
}
