//! The client's HTTP cache (RFC 9111), on the policy of
//! `whitetext_core::cache`.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use whitetext_core::cache::{
    BeforeRequest, CacheControl, CacheKey, CacheOptions, CachePolicy, Revalidation, invalidated,
};
use whitetext_core::date::HttpDate;
use whitetext_core::uri::Reference;
use whitetext_core::{
    HeaderName, Method, Request, RequestHead, Response, ResponseHead, StatusCode, Uri,
};

use super::{Client, Commit, Confirmation, OnInformational, Source};
#[cfg(feature = "cache-status")]
#[path = "cache_status.rs"]
mod status;
use crate::body::{Body, Frame};
use crate::clock;
use crate::error::Error;
use tokio::sync::oneshot;

/// Request fields with which the caller validates or selects on its own:
/// such requests go to the origin as they are.
const OWN_PRECONDITIONS: [HeaderName; 6] = [
    HeaderName::IF_MATCH,
    HeaderName::IF_NONE_MATCH,
    HeaderName::IF_MODIFIED_SINCE,
    HeaderName::IF_UNMODIFIED_SINCE,
    HeaderName::IF_RANGE,
    HeaderName::RANGE,
];

/// A private HTTP cache held in memory (RFC 9111), for
/// [`Builder::cache`](super::Builder::cache).
///
/// The client answers a request from the cache while the stored response
/// is fresh (or stale within the request's `max-stale`), revalidates it
/// with a conditional request when it is stale, and stores the responses
/// that [`CachePolicy::is_storable`] allows. The cache reads such a body
/// a few frames ahead of the caller and stores it once it has received
/// it whole; it does not store a body larger than
/// [`max_body`](Self::max_body), or one whose reader dropped it first.
///
/// `GET` and `HEAD` are answered from the cache, and so is `QUERY` (RFC
/// 10008 §2.7) when [`CacheOptions::method`] makes it cacheable. A QUERY
/// request is keyed on its content and on the fields that describe it
/// (`Content-Type`, `Content-Encoding`, `Content-Language` and
/// `Content-Location`), compared byte for byte and not normalized (so
/// `Text/Plain` and `text/plain` are kept apart); only content held in memory
/// ([`Body::full`]), without trailers and of at most
/// [`max_body`](Self::max_body) bytes, is cached, and the key's copy of
/// it counts towards the cache's size. Other methods go to the origin.
/// Responses to unsafe methods invalidate what they change (§4.4).
/// Requests with their own preconditions or `Range` go to the origin
/// untouched, and so do targets that normalization would change (such as
/// `/a/%2e%2e/b`), so that a response is only stored under the target it
/// was sent to. A request with `only-if-cached` that the cache cannot
/// answer gets a `504 Gateway Timeout` (§5.2.1.7).
///
/// With the `immutable` feature, a fresh response with `Cache-Control:
/// immutable` (RFC 8246) answers a reload (a request `max-age`, such as
/// `max-age=0`) from the cache; a force reload (request `no-cache`) still
/// revalidates it. As RFC 8246 §3 asks, this holds for `https` targets
/// and, since whitetext has no TLS yet, for `http` ones only once
/// [`CacheOptions::immutable_over_http`] allows them in
/// [`with_options`](Self::with_options), and only for content whose end
/// was known (not read until the connection closed).
///
/// With the `stale-content` feature (RFC 5861), a response stale by no
/// more than its `stale-while-revalidate` is served at once and
/// revalidated in the background, once at a time (requests with
/// `Authorization` revalidate in the foreground instead, so that an
/// authentication session sees the answer); and when revalidation fails
/// (an error or a `5xx`), a stale response is served only within the
/// `stale-if-error` of the request, else of the response.
///
/// With the `targeted-cache-control` feature (RFC 9213), the cache obeys
/// the targeted fields of [`CacheOptions::targets`]: a cache that serves
/// as a CDN would set `[HeaderName::CDN_CACHE_CONTROL]`. A client's cache
/// is no CDN, so the list is empty unless set.
///
/// A private cache serves stored responses whatever the request's
/// credentials: do not share one between users. When the cache holds
/// more than its size, the least recently used responses are dropped.
/// Each response being stored also buffers up to `max_body` bytes until
/// it is complete. Cloning a cache shares it.
#[derive(Clone, Debug)]
pub struct MemoryCache {
    store: Arc<Mutex<Store>>,
    options: CacheOptions,
    max_body: usize,
    /// The name of the cache in `Cache-Status` (RFC 9211), if it adds a
    /// member.
    #[cfg(feature = "cache-status")]
    status_name: Option<Arc<whitetext_core::cache_status::Entry>>,
}

#[derive(Debug)]
struct Store {
    entries: Vec<Entry>,
    bytes: usize,
    max_bytes: usize,
    clock: u64,
    /// The stored responses being revalidated in the background (RFC
    /// 5861 §3).
    #[cfg(feature = "stale-content")]
    revalidating: std::collections::BTreeSet<u64>,
}

#[derive(Debug)]
struct Entry {
    id: u64,
    key: CacheKey,
    policy: CachePolicy,
    body: Arc<Vec<u8>>,
    size: usize,
    used: u64,
}

/// A stored response chosen for a request.
struct Hit {
    id: u64,
    policy: CachePolicy,
    body: Arc<Vec<u8>>,
    decision: BeforeRequest,
}

impl MemoryCache {
    /// A private cache of at most `max_bytes` (bodies and fields), which
    /// stores responses to `GET` of up to an eighth of that size.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            store: Arc::new(Mutex::new(Store {
                entries: Vec::new(),
                bytes: 0,
                max_bytes,
                clock: 0,
                #[cfg(feature = "stale-content")]
                revalidating: std::collections::BTreeSet::new(),
            })),
            options: CacheOptions::private(),
            max_body: max_bytes / 8,
            #[cfg(feature = "cache-status")]
            status_name: None,
        }
    }

    /// This cache with `options` (such as heuristic freshness). A
    /// client's cache serves one user: keep it private
    /// ([`CacheOptions::private`]) unless the client serves many users,
    /// as a proxy does. Methods other than `GET`, `HEAD` and `QUERY` are
    /// not cached by the client, whatever `options` allow; `QUERY` is
    /// cached once `options` make it cacheable
    /// (`CacheOptions::private().method(Method::QUERY)`).
    pub fn with_options(mut self, options: CacheOptions) -> Self {
        self.options = options;
        self
    }

    /// This cache storing bodies of at most `max_body` bytes.
    pub fn max_body(mut self, max_body: usize) -> Self {
        self.max_body = max_body;
        self
    }

    /// This cache adding a `Cache-Status` member (RFC 9211) named `name`
    /// to every response that it handles, as the cache closest to the
    /// caller: `hit` with the `ttl` left (negative when stale) for a
    /// stored response, including one served stale while it revalidates
    /// or because the server failed; and for a request that went forward,
    /// `fwd` with why (`uri-miss`, `vary-miss`, `stale`, `request` when
    /// the request's directives refused a fresh response, `method` for a
    /// method the cache does not store, `bypass` for requests with their
    /// own preconditions or `Range` and targets it does not store),
    /// `fwd-status=304` for a revalidation, the `ttl` of a response it may
    /// store, and `stored` (whether it keeps a copy to store, which it
    /// drops if the body is larger than [`max_body`](Self::max_body) or
    /// the caller drops it first). The `504` it makes for
    /// `only-if-cached` gets no member (§2). `name` is written as a Token
    /// if it is one, else as a String.
    ///
    /// # Errors
    ///
    /// `name` is neither a Token nor printable ASCII.
    #[cfg(feature = "cache-status")]
    pub fn cache_status(
        mut self,
        name: &str,
    ) -> Result<Self, whitetext_core::cache_status::InvalidCacheStatus> {
        self.status_name = Some(Arc::new(whitetext_core::cache_status::Entry::new(name)?));
        Ok(self)
    }

    /// The number of stored responses.
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// Whether no response is stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drops every stored response.
    pub fn clear(&self) {
        let mut store = self.lock();
        store.entries.clear();
        store.bytes = 0;
    }

    fn lock(&self) -> MutexGuard<'_, Store> {
        // A panic while the lock was held leaves consistent entries.
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The most recently received stored response that can serve
    /// `request`, or why there is none.
    fn lookup(&self, key: &CacheKey, request: &RequestHead, now: HttpDate) -> Result<Hit, Miss> {
        let mut store = self.lock();
        store.clock += 1;
        let clock = store.clock;
        let mut miss = Miss::Uri;
        let entry = store
            .entries
            .iter_mut()
            .filter(|entry| entry.key == *key)
            .map(|entry| {
                miss = Miss::Vary;
                let decision = entry.policy.before_request(request, now);
                (entry, decision)
            })
            .filter(|(_, decision)| *decision != BeforeRequest::Mismatch)
            .max_by_key(|(entry, _)| entry.policy.times().1);
        let (entry, decision) = entry.ok_or(miss)?;
        entry.used = clock;
        Ok(Hit {
            id: entry.id,
            policy: entry.policy.clone(),
            body: entry.body.clone(),
            decision,
        })
    }

    /// Stores `body` for `policy` under `key`, replacing the responses
    /// that `request` would have chosen.
    fn insert(&self, key: CacheKey, request: &RequestHead, policy: CachePolicy, body: Vec<u8>) {
        let size = body.len() + head_size(policy.head()) + key_size(&key);
        let mut store = self.lock();
        if size > store.max_bytes {
            return;
        }
        let now = policy.times().1;
        store.remove_where(|entry| {
            entry.key == key && entry.policy.before_request(request, now) != BeforeRequest::Mismatch
        });
        store.clock += 1;
        let clock = store.clock;
        store.bytes += size;
        store.entries.push(Entry {
            id: clock,
            key,
            policy,
            body: Arc::new(body),
            size,
            used: clock,
        });
        store.evict();
    }

    /// Replaces the policy of the stored response `id` (after a `304`).
    fn update(&self, id: u64, policy: CachePolicy) {
        let mut store = self.lock();
        let mut grown = 0;
        if let Some(entry) = store.entries.iter_mut().find(|entry| entry.id == id) {
            let size = entry.body.len() + head_size(policy.head()) + key_size(&entry.key);
            grown = size as isize - entry.size as isize;
            entry.size = size;
            entry.policy = policy;
        }
        store.bytes = store.bytes.saturating_add_signed(grown);
        store.evict();
    }

    fn remove(&self, id: u64) {
        self.lock().remove_where(|entry| entry.id == id);
    }

    /// Drops the responses stored for `uri`, whatever their request
    /// content.
    fn invalidate(&self, uri: &Reference) {
        self.lock().remove_where(|entry| entry.key.uri() == uri);
    }
}

impl Store {
    /// Drops the least recently used responses while the store is too
    /// large.
    fn evict(&mut self) {
        while self.bytes > self.max_bytes {
            let Some(oldest) = self.entries.iter().min_by_key(|e| e.used).map(|e| e.id) else {
                break;
            };
            self.remove_where(|entry| entry.id == oldest);
        }
    }

    fn remove_where(&mut self, mut remove: impl FnMut(&Entry) -> bool) {
        let mut freed = 0;
        self.entries.retain(|entry| {
            let gone = remove(entry);
            if gone {
                freed += entry.size;
            }
            !gone
        });
        self.bytes -= freed;
    }
}

/// The memory a key's copy of the request content takes.
fn key_size(key: &CacheKey) -> usize {
    key.content_digest().map_or(0, <[u8]>::len)
}

/// An estimate of the memory a stored head takes.
fn head_size(head: &ResponseHead) -> usize {
    head.headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 32)
        .sum::<usize>()
        + 64
}

impl Hit {
    /// The stored response, as served at `now` to a request with
    /// `method`.
    fn response(&self, policy: &CachePolicy, now: HttpDate, method: &Method) -> Response<Body> {
        let body = if *method == Method::HEAD {
            Body::empty()
        } else {
            Body::shared(self.body.clone())
        };
        Response::new(policy.response_head(now), body)
    }
}

/// Sends `request` through `cache`, with where the response came from,
/// and the cache's `Cache-Status` member if it adds one (RFC 9211).
pub(super) async fn send(
    client: &Client,
    cache: &MemoryCache,
    request: Request<Body>,
    on_informational: Option<&OnInformational>,
) -> Result<(Response<Body>, Source), Error> {
    #[cfg_attr(not(feature = "cache-status"), allow(unused_mut))]
    let (mut response, source, handling) = handle(client, cache, request, on_informational).await?;
    #[cfg(feature = "cache-status")]
    if let Some(name) = &cache.status_name {
        status::add(name, handling, &mut response.head.headers);
    }
    #[cfg(not(feature = "cache-status"))]
    let _ = handling;
    Ok((response, source))
}

/// Sends `request` through `cache`, with where the response came from
/// and how the cache handled it.
async fn handle(
    client: &Client,
    cache: &MemoryCache,
    request: Request<Body>,
    on_informational: Option<&OnInformational>,
) -> Result<(Response<Body>, Source, Handling), Error> {
    let (head, body) = request.into_parts();
    let control = CacheControl::from_headers(&head.headers).ok();
    let only_if_cached = control
        .as_ref()
        .is_some_and(|control| control.contains("only-if-cached"));
    let query = head.method == Method::QUERY;
    let cacheable = head.method == Method::GET
        || head.method == Method::HEAD
        || (query && cache.options.methods().contains(&head.method));
    let own = OWN_PRECONDITIONS
        .iter()
        .any(|name| head.headers.contains(name));
    let mut key = CacheKey::new(&head).filter(|key| sent_as(key, &head));
    if query && cacheable && !own {
        key = key.and_then(|key| with_content(key, &head, &body, cache.max_body));
    }
    let replay = body.try_clone();
    let (Some(key), Some(replay), true, false) = (key, replay, cacheable, own) else {
        if only_if_cached {
            return Ok((gateway_timeout(), Source::Stored, Handling::Local));
        }
        let reason = if cacheable {
            Reason::Bypass
        } else {
            Reason::Method
        };
        let response = forward(client, cache, head, body, on_informational).await?;
        return Ok((response, Source::Network(None), Handling::forwarded(reason)));
    };

    let now = clock::now();
    let hit = match cache.lookup(&key, &head, now) {
        Ok(hit) => hit,
        Err(_) if only_if_cached => {
            return Ok((gateway_timeout(), Source::Stored, Handling::Local));
        }
        Err(miss) => {
            let reason = match miss {
                Miss::Uri => Reason::UriMiss,
                Miss::Vary => Reason::VaryMiss,
            };
            return fetch(client, cache, key, head, body, on_informational, reason).await;
        }
    };
    let served = |policy: &CachePolicy, at: HttpDate| Handling::Hit {
        ttl: ttl(policy, at),
    };
    match hit.decision {
        BeforeRequest::Fresh | BeforeRequest::Stale => {
            let response = hit.response(&hit.policy, now, &head.method);
            return Ok((response, Source::Stored, served(&hit.policy, now)));
        }
        // Requests with credentials revalidate in the foreground, where
        // an authentication session checks the answer.
        #[cfg(feature = "stale-content")]
        BeforeRequest::StaleWhileRevalidate
            if !head.headers.contains(HeaderName::AUTHORIZATION) =>
        {
            let response = hit.response(&hit.policy, now, &head.method);
            let handling = served(&hit.policy, now);
            let no_store = control
                .as_ref()
                .is_some_and(|control| control.contains("no-store"));
            revalidate_in_background(client, cache, key, head, body, &hit, no_store);
            return Ok((response, Source::Stored, handling));
        }
        _ if only_if_cached => return Ok((gateway_timeout(), Source::Stored, Handling::Local)),
        _ => {}
    }

    // Revalidate: a fresh response because the request asked for it.
    let reason = if hit.policy.is_fresh(now) {
        Reason::Request
    } else {
        Reason::Stale
    };
    let conditional = hit.policy.revalidation_request(&head);
    let sent = clock::now();
    let response = match client
        .transmit(Request::new(conditional.clone(), body), on_informational)
        .await
    {
        Ok(response) => response,
        Err(error) => {
            let now = clock::now();
            if hit.policy.serves_stale_on_error(&head, now) {
                let response = hit.response(&hit.policy, now, &head.method);
                return Ok((response, Source::Stored, served(&hit.policy, now)));
            }
            return Err(error);
        }
    };
    let received = clock::now();
    if response.status().is_server_error() && hit.policy.serves_stale_on_error(&head, received) {
        let response = hit.response(&hit.policy, received, &head.method);
        return Ok((response, Source::Stored, served(&hit.policy, received)));
    }
    match hit
        .policy
        .after_revalidation(&conditional, &response.head, sent, received)
    {
        Revalidation::NotModified(updated) => {
            let served = hit.response(&updated, received, &head.method);
            let handling = Handling::Forwarded {
                reason,
                status: Some(StatusCode::NOT_MODIFIED.as_u16()),
                ttl: Some(ttl(&updated, received)),
                stored: None,
            };
            let no_store = control
                .as_ref()
                .is_some_and(|control| control.contains("no-store"));
            let (cache, id) = (cache.clone(), hit.id);
            // The `304` updates the stored response only once the caller
            // takes it: an authentication session may refuse it first.
            let commit = move || {
                if no_store {
                    // Nothing of a response to this request is stored
                    // (§5.2.1.5): the stored response stays as it was.
                } else if updated.is_storable() {
                    cache.update(id, updated);
                } else {
                    cache.remove(id);
                }
            };
            let confirmation = Confirmation {
                head: response.head.clone(),
                commit: Box::new(commit),
            };
            Ok((served, Source::Revalidated(confirmation), handling))
        }
        Revalidation::Modified(policy) => {
            let handling = Handling::received(reason, &policy, received);
            let (response, commit) = store(cache, key, &head, policy, response);
            let handling = handling.with_stored(commit.is_some());
            Ok((response, Source::Network(commit), handling))
        }
        // A `304` for another response: ask again without preconditions.
        _ => {
            cache.remove(hit.id);
            drop(response);
            fetch(client, cache, key, head, replay, on_informational, reason).await
        }
    }
}

/// Why a stored response could not be found for a request.
#[derive(Clone, Copy, Debug)]
enum Miss {
    /// Nothing is stored for its key.
    Uri,
    /// Responses are stored for its key, but `Vary` (or the method)
    /// selected none.
    Vary,
}

/// How the cache handled a request, for `Cache-Status` (RFC 9211 §2).
#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    not(feature = "cache-status"),
    allow(dead_code, reason = "read only to write `Cache-Status`")
)]
enum Handling {
    /// A stored response answered, fresh or stale (`ttl` seconds of
    /// freshness left, negative when stale).
    Hit { ttl: i64 },
    /// The request went forward.
    Forwarded {
        reason: Reason,
        /// The status of the next hop, when it is not the response's.
        status: Option<u16>,
        ttl: Option<i64>,
        /// Whether the cache keeps a copy of the response to store.
        stored: Option<bool>,
    },
    /// The cache made the response itself (`504` for `only-if-cached`).
    Local,
}

impl Handling {
    fn forwarded(reason: Reason) -> Self {
        Self::Forwarded {
            reason,
            status: None,
            ttl: None,
            stored: None,
        }
    }

    /// A response received at `received` for a forwarded request, with
    /// its freshness if it may be stored.
    fn received(reason: Reason, policy: &CachePolicy, received: HttpDate) -> Self {
        Self::Forwarded {
            reason,
            status: None,
            ttl: policy.is_storable().then(|| ttl(policy, received)),
            stored: None,
        }
    }

    fn with_stored(mut self, kept: bool) -> Self {
        if let Self::Forwarded { stored, .. } = &mut self {
            *stored = Some(kept);
        }
        self
    }
}

/// Why a request went forward (RFC 9211 §2.2).
#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    not(feature = "cache-status"),
    allow(dead_code, reason = "read only to write `Cache-Status`")
)]
enum Reason {
    /// The request is one the cache does not handle: its own
    /// preconditions or `Range`, or a target it does not store.
    Bypass,
    /// A method the cache does not store responses to.
    Method,
    UriMiss,
    VaryMiss,
    /// A fresh response was stored, but the request asked for more.
    Request,
    Stale,
}

/// The freshness left at `now`, negative when stale.
fn ttl(policy: &CachePolicy, now: HttpDate) -> i64 {
    // Both are at most 2^31.
    policy.freshness_lifetime() as i64 - policy.age(now) as i64
}

/// How long a background revalidation may take, its response body
/// included; after that it is dropped and the stored response stays.
#[cfg(feature = "stale-content")]
const BACKGROUND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Marks a stored response as being revalidated in the background until
/// dropped, also when the task is cancelled.
#[cfg(feature = "stale-content")]
struct Revalidating {
    cache: MemoryCache,
    id: u64,
}

#[cfg(feature = "stale-content")]
impl Drop for Revalidating {
    fn drop(&mut self) {
        self.cache.lock().revalidating.remove(&self.id);
    }
}

/// Revalidates the stored response of `hit` for `request` without
/// making the caller wait (RFC 5861 §3), unless it is being revalidated
/// already: a `304` updates it (unless `no_store`), a new response
/// replaces it if it may be stored and removes it otherwise, a `304` for
/// another response removes it, and errors (including `5xx`) and
/// revalidations that take longer than [`BACKGROUND_TIMEOUT`] leave it as
/// it is.
#[cfg(feature = "stale-content")]
fn revalidate_in_background(
    client: &Client,
    cache: &MemoryCache,
    key: CacheKey,
    mut request: RequestHead,
    body: Body,
    hit: &Hit,
    no_store: bool,
) {
    if !cache.lock().revalidating.insert(hit.id) {
        return;
    }
    // A `HEAD` served from a stored `GET` revalidates the `GET`.
    let body = if request.method == Method::HEAD {
        request.method = hit.policy.method().clone();
        Body::empty()
    } else {
        body
    };
    let (client, cache, policy, id) = (client.clone(), cache.clone(), hit.policy.clone(), hit.id);
    let marked = Revalidating {
        cache: cache.clone(),
        id,
    };
    let revalidation = async move {
        let conditional = policy.revalidation_request(&request);
        let sent = clock::now();
        let result = client
            .transmit(Request::new(conditional.clone(), body), None)
            .await;
        let received = clock::now();
        if let Ok(response) = result
            && !response.status().is_server_error()
        {
            match policy.after_revalidation(&conditional, &response.head, sent, received) {
                Revalidation::NotModified(_) if no_store => {}
                Revalidation::NotModified(updated) if updated.is_storable() => {
                    cache.update(id, updated);
                }
                Revalidation::Modified(policy) => {
                    let (response, commit) = store(&cache, key, &request, policy, response);
                    let Some(commit) = commit else {
                        // The origin replaced the stored response with one
                        // that may not be stored: neither is served.
                        cache.remove(id);
                        return;
                    };
                    commit();
                    // Read the body to its end, without keeping it, so
                    // that the copy is stored; past the largest body the
                    // cache keeps, the copy is gone and reading stops.
                    let mut body = response.body;
                    let mut read = 0usize;
                    while let Some(Ok(frame)) = body.frame().await {
                        if let Frame::Data(data) = &frame {
                            read = read.saturating_add(data.len());
                        }
                        if read > cache.max_body {
                            // Too large to keep: the origin replaced the
                            // stored response, which goes too.
                            cache.remove(id);
                            break;
                        }
                    }
                }
                _ => cache.remove(id),
            }
        }
    };
    tokio::spawn(async move {
        let _marked = marked;
        let _ = tokio::time::timeout(BACKGROUND_TIMEOUT, revalidation).await;
    });
}

/// The fields that describe request content (RFC 9110 §8), which the key
/// of a QUERY request covers with the content (RFC 10008 §2.7).
const CONTENT_FIELDS: [HeaderName; 4] = [
    HeaderName::CONTENT_TYPE,
    HeaderName::CONTENT_ENCODING,
    HeaderName::CONTENT_LANGUAGE,
    HeaderName::CONTENT_LOCATION,
];

/// `key` for a QUERY request with `body`: its content and the fields that
/// describe it, length-prefixed so that different requests never give
/// the same bytes. `None` (the request goes to the origin) when the
/// content is streamed, has trailers or is larger than `max`.
fn with_content(key: CacheKey, head: &RequestHead, body: &Body, max: usize) -> Option<CacheKey> {
    let content = body.in_memory()?;
    if body.trailers().is_some() || content.len() > max {
        return None;
    }
    let mut digest = Vec::with_capacity(content.len() + 64);
    let mut put = |bytes: &[u8]| {
        digest.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        digest.extend_from_slice(bytes);
    };
    for name in &CONTENT_FIELDS {
        let lines: Vec<_> = head.headers.get_all(name).collect();
        put(&(lines.len() as u64).to_be_bytes());
        for line in lines {
            put(line.as_bytes());
        }
    }
    put(content);
    Some(key.with_content_digest(digest))
}

/// Whether `key` names the target that `head` is sent with, so that a
/// response is never stored under a target its origin did not see.
fn sent_as(key: &CacheKey, head: &RequestHead) -> bool {
    let (Some(scheme), Some(authority), Some(path)) = (&head.scheme, &head.authority, &head.path)
    else {
        return false;
    };
    let uri = Uri::from_parts(Some(scheme.clone()), Some(authority.clone()), path.clone());
    Reference::from(&uri) == *key.uri()
}

/// Sends a request that the cache does not answer, then drops what its
/// response invalidates.
async fn forward(
    client: &Client,
    cache: &MemoryCache,
    head: RequestHead,
    body: Body,
    on_informational: Option<&OnInformational>,
) -> Result<Response<Body>, Error> {
    let request_head = (!head.method.is_safe()).then(|| head.clone());
    let response = client
        .transmit(Request::new(head, body), on_informational)
        .await?;
    if let Some(request_head) = request_head {
        for key in invalidated(&cache.options, &request_head, &response.head) {
            cache.invalidate(key.uri());
        }
    }
    Ok(response)
}

/// Sends a request that the cache cannot answer and stores the response
/// if it may, once the caller takes it.
async fn fetch(
    client: &Client,
    cache: &MemoryCache,
    key: CacheKey,
    head: RequestHead,
    body: Body,
    on_informational: Option<&OnInformational>,
    reason: Reason,
) -> Result<(Response<Body>, Source, Handling), Error> {
    let sent = clock::now();
    let response = client
        .transmit(Request::new(head.clone(), body), on_informational)
        .await?;
    let received = clock::now();
    let policy = CachePolicy::new(&cache.options, &head, &response.head, sent, received);
    let handling = Handling::received(reason, &policy, received);
    let (response, commit) = store(cache, key, &head, policy, response);
    let handling = handling.with_stored(commit.is_some());
    Ok((response, Source::Network(commit), handling))
}

/// `response`, whose body is copied as it is read if the response may be
/// stored, with what stores it: the copy goes into the cache only once
/// the body is complete and the commit ran, so a response that an
/// authentication session refused is never stored.
fn store(
    cache: &MemoryCache,
    key: CacheKey,
    request: &RequestHead,
    policy: CachePolicy,
    response: Response<Body>,
) -> (Response<Body>, Option<Commit>) {
    let max = cache.max_body;
    let too_large = response
        .body
        .length()
        .is_some_and(|length| length > max as u64);
    // A body still in a transfer coding (one that does not end in
    // `chunked`, read until the close) would be replayed without it, as
    // `Transfer-Encoding` is not stored (§3.1).
    let transfer_coded = response
        .head
        .headers
        .get_all(HeaderName::TRANSFER_ENCODING)
        .any(|value| {
            !value
                .as_bytes()
                .trim_ascii()
                .eq_ignore_ascii_case(b"chunked")
        });
    if !policy.is_storable() || too_large || transfer_coded {
        return (response, None);
    }
    let (taken, gate) = oneshot::channel::<()>();
    let commit: Commit = Box::new(move || {
        let _ = taken.send(());
    });
    let (head, mut body) = response.into_parts();
    let (mut tx, mut out) = Body::channel(4);
    if let Some(length) = body.length() {
        out = out.with_length(length);
    }
    let cache = cache.clone();
    let request = request.clone();
    tokio::spawn(async move {
        let mut copy = Some(Vec::new());
        loop {
            // Stop reading, and so release the connection, once the
            // reader dropped the body.
            let frame = tokio::select! {
                frame = body.frame() => frame,
                () = tx.channel_sender().closed() => return,
            };
            let Some(frame) = frame else {
                break;
            };
            match frame {
                Ok(Frame::Data(data)) => {
                    if let Some(kept) = &mut copy {
                        if kept.len() + data.len() > max {
                            copy = None;
                        } else {
                            kept.extend_from_slice(&data);
                        }
                    }
                    if tx.send_data(data).await.is_err() {
                        // The reader dropped the body: nothing complete
                        // to store.
                        return;
                    }
                }
                Ok(Frame::Trailers(trailers)) => {
                    let _ = tx.send_trailers(trailers).await;
                    // Trailer fields are not stored (§3.1).
                    if let Some(copy) = copy
                        && gate.await.is_ok()
                    {
                        cache.insert(key, &request, policy, copy);
                    }
                    return;
                }
                Err(error) => {
                    tx.abort(error).await;
                    return;
                }
            }
        }
        tx.finish();
        // Dropped without running when the caller refused the response.
        if let Some(copy) = copy
            && gate.await.is_ok()
        {
            cache.insert(key, &request, policy, copy);
        }
    });
    (Response::new(head, out), Some(commit))
}

/// The answer to `only-if-cached` when nothing stored can serve.
fn gateway_timeout() -> Response<Body> {
    Response::new(
        ResponseHead::new(StatusCode::GATEWAY_TIMEOUT),
        Body::empty(),
    )
}

#[cfg(test)]
mod tests {
    use whitetext_core::{Method, ResponseHead, StatusCode, Uri};

    use super::*;

    /// A stored response, and the commit that stores it, for a `GET` of
    /// `path` answered with a fresh `200`.
    fn stored(cache: &MemoryCache, path: &str) -> (Response<Body>, Option<Commit>) {
        let uri = Uri::from_bytes(format!("http://example.com{path}").as_bytes()).unwrap();
        let request = RequestHead::from_uri(Method::GET, uri);
        let mut head = ResponseHead::new(StatusCode::OK);
        head.headers.insert(
            HeaderName::CACHE_CONTROL,
            whitetext_core::HeaderValue::from_bytes(b"max-age=600").unwrap(),
        );
        let now = clock::now();
        let policy = CachePolicy::new(&cache.options, &request, &head, now, now);
        let key = CacheKey::new(&request).unwrap();
        store(
            cache,
            key,
            &request,
            policy,
            Response::new(head, Body::from("data")),
        )
    }

    #[tokio::test]
    async fn a_response_is_stored_only_once_taken() {
        let cache = MemoryCache::new(1 << 20);
        let (refused, commit) = stored(&cache, "/refused");
        // The whole body is read, and the copy is complete, before the
        // response is refused.
        assert_eq!(refused.body.collect().await.unwrap(), b"data");
        tokio::task::yield_now().await;
        drop(commit.unwrap());
        let (taken, commit) = stored(&cache, "/taken");
        commit.unwrap()();
        assert_eq!(taken.body.collect().await.unwrap(), b"data");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(cache.len(), 1);
    }
}
