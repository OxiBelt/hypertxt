//! Resumable uploads (draft-ietf-httpbis-resumable-upload-16) in front of
//! a service: upload resources kept in memory.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use whitetext_core::resumable_upload::server::{
    self as upload, BodyEnd, Finished, NotCreated, Rejection, RejectionKind, Upload,
};
use whitetext_core::resumable_upload::{Limits, upload_complete};
use whitetext_core::{
    HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead, StatusCode,
};

use super::{Informational, Service};
use crate::body::Body;

/// The default `max-size`: 8 MiB, since the representation is kept in
/// memory.
pub const DEFAULT_MAX_UPLOAD_SIZE: u64 = 8 * 1024 * 1024;
/// The default number of upload resources kept at once.
pub const DEFAULT_MAX_UPLOADS: usize = 64;
/// The default lifetime of an upload resource (`max-age`): one hour.
pub const DEFAULT_UPLOAD_LIFETIME: Duration = Duration::from_secs(3600);
/// The default amount of data between two progress interim responses.
pub const DEFAULT_PROGRESS_INTERVAL: u64 = 1024 * 1024;
/// The longest [`lifetime`](ResumableUploads::lifetime): 2^32 seconds.
const MAX_UPLOAD_LIFETIME: Duration = Duration::from_secs(1 << 32);
/// How long a client waits before retrying a creation refused for want of
/// room, in seconds.
const RETRY_AFTER: &str = "60";

/// Decides whether the target of a creation request offers resumption.
type Offer = dyn Fn(&RequestHead) -> bool + Send + Sync;

/// Wraps a [`Service`] with resumable uploads
/// (draft-ietf-httpbis-resumable-upload-16).
///
/// A request with `Upload-Complete` (`POST`, `PUT` or `PATCH` by default,
/// see [`offer`](Self::offer)) creates an upload resource under the
/// prefix, at an unguessable URI drawn from the operating system's random
/// source (§20.1). The resource is announced in a 104 (Upload Resumption
/// Supported) interim response when the request carries the draft's
/// interop version, with 104 progress responses every
/// [`progress_interval`](Self::progress_interval) bytes. The client
/// retrieves the offset (`HEAD`), appends (`PATCH` with
/// `application/partial-upload`) or cancels (`DELETE`) at that URI. Once
/// the representation is complete, the wrapped service gets the creation
/// request with the whole representation as its body (without
/// `Content-Length`, `Transfer-Encoding`, `Expect` and the upload fields,
/// and with the interim response sender of the request that completed
/// it), and its response, marked with `Upload-Complete: ?1`, answers the
/// request that completed the upload. `OPTIONS` responses for targets that
/// offer resumption carry `Upload-Limit` (§5.2).
///
/// The representation is kept in memory, bounded by `max-size` (default
/// [`DEFAULT_MAX_UPLOAD_SIZE`]); at most [`max_uploads`](Self::max_uploads)
/// upload resources exist at once (default [`DEFAULT_MAX_UPLOADS`]), each
/// for its [`lifetime`](Self::lifetime), which also ends transfers still
/// in progress, so the data held is at most their product. When all are in
/// use, a creation request that completes the upload goes to the wrapped
/// service as a conventional upload, and one that does not gets 503
/// (Service Unavailable) with `Retry-After`: its content is only part of
/// the representation. A new request to an upload resource ends the
/// transfer in progress (§10). Knowing an upload
/// resource's URI is enough to use it: put the wrapper behind
/// authentication when uploads are not public (§20.1), and check
/// authorization again when the upload completes (§20.4), which the
/// wrapped service does for the request it gets. A completed upload keeps
/// its URI, without its data, until its lifetime ends (at most
/// `max_uploads` of them, the oldest dropped first): a client that lost
/// the final response learns that the upload completed (`Upload-Complete:
/// ?1`), though the response is not replayed. The prefix claims only the
/// URIs of upload resources (the prefix, `/` and 32 hexadecimal digits);
/// other paths under it reach the wrapped service. A request that
/// completes the upload in one go and cannot get a 104 response (no
/// interop version, or HTTP/1.0) is passed on as a conventional upload,
/// without buffering.
///
/// ```no_run
/// # async fn run() -> std::io::Result<()> {
/// use whitetext::server::{ResumableUploads, Server};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let files = |request: Request<Body>| async move {
///     let size = request.body.length().unwrap_or(0);
///     Response::new(ResponseHead::new(StatusCode::CREATED), Body::from(format!("{size}")))
/// };
/// let service = ResumableUploads::new(files, "/uploads").max_uploads(16);
/// Server::bind("127.0.0.1:8080").await?.serve(service).await
/// # }
/// ```
pub struct ResumableUploads<S> {
    inner: S,
    prefix: String,
    limits: Limits,
    max_uploads: usize,
    lifetime: Duration,
    progress_interval: u64,
    offer: Arc<Offer>,
    store: Arc<Mutex<HashMap<String, Arc<Mutex<Entry>>>>>,
}

/// An upload resource and its data.
struct Entry {
    upload: Upload,
    /// The creation request, without its framing and upload fields.
    head: RequestHead,
    data: Vec<u8>,
    expires: Instant,
    /// Bumped by each request that supersedes the transfer in progress.
    generation: watch::Sender<u64>,
}

impl<S> ResumableUploads<S> {
    /// Wraps `inner`, with upload resources under `prefix` (an absolute
    /// path such as `/uploads`, without a trailing slash).
    pub fn new(inner: S, prefix: &str) -> Self {
        Self {
            inner,
            prefix: prefix.trim_end_matches('/').to_owned(),
            limits: Limits {
                max_size: Some(DEFAULT_MAX_UPLOAD_SIZE),
                ..Limits::none()
            },
            max_uploads: DEFAULT_MAX_UPLOADS,
            lifetime: DEFAULT_UPLOAD_LIFETIME,
            progress_interval: DEFAULT_PROGRESS_INTERVAL,
            offer: Arc::new(|head: &RequestHead| {
                [Method::POST, Method::PUT, Method::PATCH, Method::OPTIONS].contains(&head.method)
            }),
            store: Arc::default(),
        }
    }

    /// Sets the limits of new uploads (§5.1). `max-size` is always set,
    /// to [`DEFAULT_MAX_UPLOAD_SIZE`] when `limits` has none, since the
    /// data is kept in memory; `max-age` comes from
    /// [`lifetime`](Self::lifetime).
    pub fn limits(mut self, mut limits: Limits) -> Self {
        limits.max_size = limits.max_size.or(Some(DEFAULT_MAX_UPLOAD_SIZE));
        limits.max_age = None;
        if limits.is_consistent() {
            self.limits = limits;
        }
        self
    }

    /// Sets how many upload resources exist at once.
    pub fn max_uploads(mut self, max: usize) -> Self {
        self.max_uploads = max;
        self
    }

    /// Sets how long an upload resource lives after its creation, at most
    /// 2^32 seconds.
    pub fn lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime.min(MAX_UPLOAD_LIFETIME);
        self
    }

    /// Sets the data between two progress interim responses (`0`: none).
    pub fn progress_interval(mut self, bytes: u64) -> Self {
        self.progress_interval = bytes;
        self
    }

    /// Sets which requests with `Upload-Complete` create upload resources
    /// and which `OPTIONS` responses carry `Upload-Limit`; the others
    /// reach the wrapped service unchanged.
    pub fn offer<F>(mut self, offer: F) -> Self
    where
        F: Fn(&RequestHead) -> bool + Send + Sync + 'static,
    {
        self.offer = Arc::new(offer);
        self
    }

    /// The number of upload resources kept now, completed ones included.
    pub fn uploads(&self) -> usize {
        lock(&self.store).len()
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// The upload resource `request` targets, if it is under the prefix.
    fn resource_id<'a>(&self, head: &'a RequestHead) -> Option<&'a str> {
        let path = head.path.as_ref()?.path();
        let id = path.strip_prefix(self.prefix.as_str())?.strip_prefix('/')?;
        let hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
        (id.len() == 32 && id.bytes().all(hex)).then_some(id)
    }

    /// When a new upload resource expires.
    fn expiry(&self) -> Instant {
        let now = Instant::now();
        now.checked_add(self.lifetime)
            .unwrap_or(now + DEFAULT_UPLOAD_LIFETIME)
    }

    /// The live entry with `id`, dropping it once its lifetime ended.
    fn entry(&self, id: &str) -> Option<Arc<Mutex<Entry>>> {
        let mut store = lock(&self.store);
        let entry = store.get(id)?.clone();
        if lock(&entry).expires <= Instant::now() {
            store.remove(id);
            return None;
        }
        Some(entry)
    }
}

impl<S: fmt::Debug> fmt::Debug for ResumableUploads<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumableUploads")
            .field("inner", &self.inner)
            .field("prefix", &self.prefix)
            .field("limits", &self.limits)
            .field("max_uploads", &self.max_uploads)
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic elsewhere leaves consistent state: every change is made
    // under one lock, without awaiting.
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// An unguessable identifier: 128 bits from the operating system, in
/// hexadecimal.
fn new_id() -> Option<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn respond(head: ResponseHead) -> Response<Body> {
    Response::new(head, Body::empty())
}

fn reject(rejection: Rejection) -> Response<Body> {
    let (head, problem) = rejection.into_parts();
    let body = match problem {
        Some(problem) => Body::from(problem.to_json()),
        None => Body::empty(),
    };
    Response::new(head, body)
}

/// The answer to a request for an unknown, expired or cancelled upload
/// resource.
fn not_found() -> Response<Body> {
    let mut head = ResponseHead::new(StatusCode::NOT_FOUND);
    head.headers.insert(
        HeaderName::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    respond(head)
}

/// The answer to a creation request that does not complete the upload
/// when no upload resource can be created: its content is only part of
/// the representation, which the wrapped service must not take for whole.
fn not_created(status: StatusCode, limits: Option<&Limits>) -> Response<Body> {
    let mut head = ResponseHead::new(status);
    whitetext_core::resumable_upload::set_upload_complete(&mut head.headers, false);
    if status == StatusCode::SERVICE_UNAVAILABLE {
        head.headers.insert(
            HeaderName::RETRY_AFTER,
            HeaderValue::from_static(RETRY_AFTER),
        );
    }
    if let Some(value) = limits.and_then(Limits::to_header_value) {
        head.headers.insert(HeaderName::UPLOAD_LIMIT, value);
    }
    respond(head)
}

/// The response to a request whose transfer a later request superseded
/// (§10): the client already gave up on it.
fn superseded_response() -> Response<Body> {
    let mut head = ResponseHead::new(StatusCode::CONFLICT);
    whitetext_core::resumable_upload::set_upload_complete(&mut head.headers, false);
    respond(head)
}

/// The fields of the creation request that the wrapped service does not
/// get: framing, expectation and the upload fields.
const REMOVED: [HeaderName; 8] = [
    HeaderName::CONTENT_LENGTH,
    HeaderName::TRANSFER_ENCODING,
    HeaderName::EXPECT,
    HeaderName::UPLOAD_COMPLETE,
    HeaderName::UPLOAD_OFFSET,
    HeaderName::UPLOAD_LENGTH,
    HeaderName::UPLOAD_LIMIT,
    HeaderName::UPLOAD_DRAFT_INTEROP_VERSION,
];

/// How a transfer ended.
enum Outcome {
    Finished(Finished),
    /// The upload completed: the creation request and the
    /// representation, taken under the lock that completed it.
    Completed(RequestHead, Vec<u8>),
    Rejected(Rejection),
    Superseded,
    /// The upload resource's lifetime ended.
    Expired,
}

impl Entry {
    fn refresh(&mut self) {
        let remaining = self.expires.saturating_duration_since(Instant::now());
        self.upload.set_max_age(Some(remaining.as_secs()));
    }
}

impl<S: Service> ResumableUploads<S> {
    async fn create(&self, request: Request<Body>) -> Response<Body> {
        // Without a 104 response, the client learns the upload resource
        // only from a final response, which a complete upload makes
        // useless: such a request is a conventional upload.
        let interim = upload::sends_interim(&request.head)
            .then(|| Informational::for_request(&request))
            .flatten();
        let completes = upload_complete(&request.head.headers) == Some(true);
        if completes && interim.is_none() {
            return self.inner.call(request).await;
        }
        let created = new_id().and_then(|id| {
            let location = format!("{}/{id}", self.prefix);
            Some((id, HeaderValue::from_bytes(location.as_bytes()).ok()?))
        });
        let Some((id, location)) = created else {
            return self.unavailable(request, completes).await;
        };
        let length = request.body.length();
        let mut limits = self.limits;
        limits.max_age = Some(self.lifetime.as_secs());
        let (upload, append) = match Upload::create(&request.head, length, limits, location) {
            Ok(created) => created,
            Err(NotCreated::Rejected(rejection)) => return reject(rejection),
            Err(NotCreated::NotOffered) if !completes => {
                return not_created(StatusCode::BAD_REQUEST, Some(&limits));
            }
            Err(_) => return self.inner.call(request).await,
        };
        let mut target = request.head.clone();
        for name in REMOVED {
            target.headers.remove(name);
        }
        let (generation, mut superseded) = watch::channel(0);
        let entry = Arc::new(Mutex::new(Entry {
            upload,
            head: target,
            data: Vec::new(),
            expires: self.expiry(),
            generation,
        }));
        if !self.insert(id, &entry) {
            return self.unavailable(request, completes).await;
        }
        let Request { body, .. } = request;
        if let Some(interim) = &interim {
            let head = {
                let mut entry = lock(&entry);
                entry.refresh();
                entry.upload.creation_interim()
            };
            // Interim responses are advisory; a stuck peer does not hold
            // the upload against a newer request.
            let expires = tokio::time::Instant::from_std(lock(&entry).expires);
            tokio::select! {
                _ = interim.send(head) => {}
                _ = superseded.changed() => return superseded_response(),
                _ = tokio::time::sleep_until(expires) => return self.expire(&entry),
            }
        }
        self.conclude(&entry, append, body, interim, superseded)
            .await
    }

    /// Keeps the new upload resource `entry` as `id`, unless as many
    /// uploads as allowed are in progress, under one lock.
    fn insert(&self, id: String, entry: &Arc<Mutex<Entry>>) -> bool {
        let mut store = lock(&self.store);
        let now = Instant::now();
        store.retain(|_, kept| lock(kept).expires > now);
        let active = store
            .values()
            .filter(|kept| !lock(kept).upload.is_complete())
            .count();
        if active >= self.max_uploads {
            return false;
        }
        store.insert(id, entry.clone());
        true
    }

    /// Answers a creation request for which no upload resource can be
    /// created now.
    async fn unavailable(&self, request: Request<Body>, completes: bool) -> Response<Body> {
        if completes {
            return self.inner.call(request).await;
        }
        not_created(StatusCode::SERVICE_UNAVAILABLE, None)
    }

    async fn append(&self, entry: Arc<Mutex<Entry>>, request: Request<Body>) -> Response<Body> {
        let interim = upload::sends_interim(&request.head)
            .then(|| Informational::for_request(&request))
            .flatten();
        let Request { head, body } = request;
        let (append, superseded) = {
            let mut guard = lock(&entry);
            guard.refresh();
            let append = guard.upload.begin_append(&head, body.length());
            guard.generation.send_modify(|n| *n = n.wrapping_add(1));
            (append, guard.generation.subscribe())
        };
        let append = match append {
            Ok(append) => append,
            Err(rejection) => {
                // A length past `max-size` deactivates the upload: its
                // data and slot go at once.
                if lock(&entry).upload.is_deactivated() {
                    lock(&entry).data = Vec::new();
                    self.drop_deactivated(&entry);
                }
                return reject(rejection);
            }
        };
        self.conclude(&entry, append, body, interim, superseded)
            .await
    }

    /// Transfers `body` into the upload and answers.
    async fn conclude(
        &self,
        entry: &Arc<Mutex<Entry>>,
        append: upload::Append,
        mut body: Body,
        interim: Option<Informational>,
        superseded: watch::Receiver<u64>,
    ) -> Response<Body> {
        let informational = body.informational().cloned();
        let outcome = self
            .transfer(entry, append, &mut body, interim, superseded)
            .await;
        match outcome {
            Outcome::Superseded | Outcome::Finished(Finished::Interrupted) => superseded_response(),
            Outcome::Expired => self.expire(entry),
            Outcome::Rejected(rejection) => {
                self.drop_deactivated(entry);
                reject(rejection)
            }
            Outcome::Finished(Finished::Rejected(rejection)) => reject(rejection),
            Outcome::Finished(Finished::Appended(head)) => respond(head),
            // `transfer` answers completion with `Outcome::Completed`.
            Outcome::Finished(Finished::Completed) => superseded_response(),
            Outcome::Completed(head, data) => {
                self.keep_completed();
                let mut body = Body::full(data);
                if let Some(tx) = informational {
                    body.set_informational(tx);
                }
                let mut response = self.inner.call(Request::new(head, body)).await;
                upload::mark_complete(&mut response.head.headers);
                response
            }
        }
    }

    /// Ends the upload resource of `entry`, whose lifetime ended.
    fn expire(&self, entry: &Arc<Mutex<Entry>>) -> Response<Body> {
        {
            let mut guard = lock(entry);
            guard.upload.deactivate();
            guard.data = Vec::new();
        }
        self.drop_deactivated(entry);
        not_found()
    }

    /// Bounds the completed uploads kept: at most `max_uploads`, the
    /// oldest dropped first.
    fn keep_completed(&self) {
        let mut store = lock(&self.store);
        loop {
            let completed: Vec<(Instant, String)> = store
                .iter()
                .filter_map(|(id, kept)| {
                    let kept = lock(kept);
                    kept.upload
                        .is_complete()
                        .then(|| (kept.expires, id.clone()))
                })
                .collect();
            if completed.len() <= self.max_uploads {
                return;
            }
            if let Some((_, oldest)) = completed.into_iter().min() {
                store.remove(&oldest);
            }
        }
    }

    /// Removes the upload resource of `entry` once deactivated.
    fn drop_deactivated(&self, entry: &Arc<Mutex<Entry>>) {
        if lock(entry).upload.is_deactivated() {
            lock(&self.store).retain(|_, kept| !Arc::ptr_eq(kept, entry));
        }
    }

    async fn transfer(
        &self,
        entry: &Arc<Mutex<Entry>>,
        mut append: upload::Append,
        body: &mut Body,
        interim: Option<Informational>,
        mut superseded: watch::Receiver<u64>,
    ) -> Outcome {
        let mut since_progress = 0u64;
        let expires = tokio::time::Instant::from_std(lock(entry).expires);
        let end = loop {
            let chunk = tokio::select! {
                chunk = body.data() => chunk,
                _ = superseded.changed() => return Outcome::Superseded,
                _ = tokio::time::sleep_until(expires) => return Outcome::Expired,
            };
            let data = match chunk {
                None => break BodyEnd::Complete,
                Some(Err(_)) => break BodyEnd::Interrupted,
                Some(Ok(data)) => data,
            };
            let progress = {
                let mut guard = lock(entry);
                let Entry {
                    upload, data: kept, ..
                } = &mut *guard;
                if let Err(rejection) = upload.accept(&mut append, data.len() as u64) {
                    // A refusal that is not about this transfer (such as
                    // `max-append-size`) is sent; a newer request's takes
                    // over silently.
                    if rejection.kind() == RejectionKind::Deactivated && !upload.is_deactivated() {
                        return Outcome::Superseded;
                    }
                    return Outcome::Rejected(rejection);
                }
                kept.extend_from_slice(&data);
                since_progress = since_progress.saturating_add(data.len() as u64);
                let due = self.progress_interval > 0 && since_progress >= self.progress_interval;
                due.then(|| {
                    since_progress = 0;
                    upload.progress_interim()
                })
            };
            if let (Some(interim), Some(head)) = (&interim, progress) {
                tokio::select! {
                    _ = interim.send(head) => {}
                    _ = superseded.changed() => return Outcome::Superseded,
                    _ = tokio::time::sleep_until(expires) => return Outcome::Expired,
                }
            }
        };
        let mut guard = lock(entry);
        if guard.expires <= Instant::now() {
            return Outcome::Expired;
        }
        guard.refresh();
        match guard.upload.finish(append, end) {
            // The data leaves the upload under the lock that completed it,
            // so a concurrent `DELETE` cannot take it away.
            Finished::Completed => {
                let data = std::mem::take(&mut guard.data);
                // The completed upload keeps neither the header fields nor
                // the target (credentials and signed queries among them)
                // while it waits for its lifetime to end.
                let headers = std::mem::take(&mut guard.head.headers);
                let path = guard.head.path.take();
                let mut head = guard.head.clone();
                head.headers = headers;
                head.path = path;
                Outcome::Completed(head, data)
            }
            finished => Outcome::Finished(finished),
        }
    }
}

impl<S: Service> Service for ResumableUploads<S> {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        if let Some(id) = self.resource_id(&request.head) {
            let Some(entry) = self.entry(id) else {
                return not_found();
            };
            return match request.head.method {
                Method::HEAD | Method::GET => {
                    let mut guard = lock(&entry);
                    guard.refresh();
                    let head = guard.upload.offset_response();
                    guard.generation.send_modify(|n| *n = n.wrapping_add(1));
                    respond(head)
                }
                Method::PATCH => self.append(entry, request).await,
                Method::DELETE => {
                    let head = {
                        let mut guard = lock(&entry);
                        guard.generation.send_modify(|n| *n = n.wrapping_add(1));
                        guard.data = Vec::new();
                        guard.upload.cancel()
                    };
                    self.drop_deactivated(&entry);
                    respond(head)
                }
                _ => reject(Upload::method_not_allowed()),
            };
        }
        if !(self.offer)(&request.head) {
            return self.inner.call(request).await;
        }
        if request.head.method == Method::OPTIONS {
            let mut response = self.inner.call(request).await;
            let mut limits = self.limits;
            limits.max_age = Some(self.lifetime.as_secs());
            response
                .head
                .headers
                .insert(HeaderName::UPLOAD_LIMIT, limits.options_header_value());
            return response;
        }
        if upload_complete(&request.head.headers).is_some() {
            return self.create(request).await;
        }
        self.inner.call(request).await
    }
}
