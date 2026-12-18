//! Resumable uploads (draft-ietf-httpbis-resumable-upload-16) from the
//! client: `Client::upload`.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use whitetext_core::resumable_upload::client::{ClientUpload, Failure, Next};
use whitetext_core::uri::Reference;
use whitetext_core::{
    HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead, StatusCode, Uri,
};

use super::Client;
use crate::body::Body;
use crate::error::{Error, ErrorKind};

/// The longest wait for a `Retry-After` delay.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(60);

/// How [`Client::upload`] uploads.
#[derive(Clone, Debug)]
pub struct UploadOptions {
    max_retries: usize,
    retry_delay: Duration,
    careful: bool,
}

impl Default for UploadOptions {
    fn default() -> Self {
        Self {
            max_retries: 5,
            retry_delay: Duration::from_secs(1),
            careful: false,
        }
    }
}

impl UploadOptions {
    /// The defaults: an optimistic upload, five retries one second apart.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets how many times in a row the upload is resumed or retried
    /// without progress before it is given up and cancelled (§11).
    pub fn max_retries(mut self, max: usize) -> Self {
        self.max_retries = max;
        self
    }

    /// Sets the wait before a retry, multiplied by the number of retries
    /// in a row; a 429 (Too Many Requests) response's `Retry-After` in
    /// seconds wins, up to a minute.
    pub fn retry_delay(mut self, delay: Duration) -> Self {
        self.retry_delay = delay;
        self
    }

    /// Chooses a careful upload creation (§17.2): an empty creation
    /// request first, then the data in append requests. The default is
    /// optimistic (§17.1): the whole representation in the creation
    /// request, which an upload resource announced in a 104 response lets
    /// the client resume; when that request is refused with 413 (Content
    /// Too Large) and `Upload-Limit`, the upload is created carefully.
    /// Choose it only for servers known to support resumable uploads: a
    /// server without them takes the empty creation request for the whole
    /// representation, which the client then reports as
    /// [`Failure::NoResource`].
    pub fn careful(mut self, careful: bool) -> Self {
        self.careful = careful;
        self
    }
}

/// Why [`Client::upload`] failed, in [`ErrorKind::Upload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UploadError {
    /// The upload cannot go on (see [`Failure`]); a known upload resource
    /// was cancelled.
    Failed(Failure),
    /// The server completed the upload, but its final response was lost.
    ResponseLost,
    /// Too many retries in a row without progress; the upload resource
    /// was cancelled.
    Retries,
}

impl fmt::Display for UploadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed(failure) => write!(f, "resumable upload failed: {failure}"),
            Self::ResponseLost => f.write_str("upload completed but its response was lost"),
            Self::Retries => f.write_str("upload retries exhausted"),
        }
    }
}

impl std::error::Error for UploadError {}

fn upload_error(error: UploadError) -> Error {
    Error::new(ErrorKind::Upload(error))
}

/// Whether `error` means that no final response arrived (§11), so that
/// the upload can be resumed.
fn is_interruption(error: &Error) -> bool {
    match error.kind() {
        ErrorKind::Io(_)
        | ErrorKind::Http1(_)
        | ErrorKind::ConnectionClosed
        | ErrorKind::Timeout
        | ErrorKind::BodyIncomplete => true,
        #[cfg(feature = "h2")]
        ErrorKind::Http2(_) | ErrorKind::Http2Stream(_) | ErrorKind::Http2Send(_) => true,
        _ => false,
    }
}

fn lock(state: &Mutex<ClientUpload>) -> MutexGuard<'_, ClientUpload> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The seconds of a `Retry-After` field, if it has delay-seconds.
fn retry_after(head: &ResponseHead) -> Option<Duration> {
    let value = head.headers.get(HeaderName::RETRY_AFTER)?;
    let seconds = std::str::from_utf8(value.as_bytes()).ok()?.trim();
    let seconds: u64 = seconds.parse().ok()?;
    Some(Duration::from_secs(seconds).min(MAX_RETRY_DELAY))
}

/// One upload in progress.
struct Uploader<'a> {
    client: &'a Client,
    base: Reference,
    data: Arc<Vec<u8>>,
    state: Arc<Mutex<ClientUpload>>,
    /// A failure found in an interim response.
    interim_failure: Arc<Mutex<Option<Failure>>>,
    /// The largest content of an append request after a 413, if any.
    chunk: Option<u64>,
    /// The content size of the last creation or append request.
    last_size: u64,
    retries: usize,
    options: UploadOptions,
}

impl Uploader<'_> {
    fn resource(&self) -> Result<Uri, Error> {
        let state = lock(&self.state);
        let location = state
            .resource()
            .ok_or_else(|| upload_error(UploadError::Failed(Failure::NoResource)))?;
        Reference::parse_lenient(location.as_bytes())
            .and_then(|reference| reference.resolve(&self.base))
            .and_then(|target| target.to_uri())
            .map_err(|_| Error::new(ErrorKind::InvalidUri))
    }

    /// Sends `head` with `body` without following redirects (§4), passing
    /// interim responses to the upload state.
    async fn send(&self, head: RequestHead, body: Body) -> Result<Response<Body>, Error> {
        let state = Arc::clone(&self.state);
        let failure = Arc::clone(&self.interim_failure);
        let on_informational: super::OnInformational = Arc::new(move |head: ResponseHead| {
            if let Err(error) = lock(&state).on_interim(&head) {
                let mut failure = failure.lock().unwrap_or_else(|p| p.into_inner());
                failure.get_or_insert(error);
            }
        });
        self.client
            .authenticated(Request::new(head, body), Some(&on_informational))
            .await
    }

    fn interim_failure(&self) -> Option<Failure> {
        *self
            .interim_failure
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Takes the outcome of a creation or append request.
    fn after(&self, sent: Result<Response<Body>, Error>) -> Result<(Next, Response<Body>), Error> {
        let response = match sent {
            Ok(response) => response,
            Err(error) if is_interruption(&error) => {
                let next = lock(&self.state).on_interrupted();
                if next == Next::Failed(Failure::NoResource) {
                    return Err(error);
                }
                // No response: a placeholder that nothing reads.
                let none = Response::new(ResponseHead::new(StatusCode::OK), Body::empty());
                return Ok((next, none));
            }
            Err(error) => return Err(error),
        };
        let next = lock(&self.state).on_final(&response.head);
        // A failure found in an interim response (the resource moved, or
        // the limits exclude the representation) ends the upload, unless
        // the final response already completed it.
        match self.interim_failure() {
            Some(failure) if next != Next::Done => Ok((Next::Failed(failure), response)),
            _ => Ok((next, response)),
        }
    }

    async fn create(&mut self, mut head: RequestHead) -> Result<(Next, Response<Body>), Error> {
        let (size, completes, body) = if self.options.careful {
            (0, false, Body::empty())
        } else {
            let data = self.data.as_slice().to_vec();
            (data.len() as u64, true, Body::from(data))
        };
        lock(&self.state).creation_headers(&mut head.headers, Some(size), completes);
        self.last_size = size;
        let sent = self.send(head, body).await;
        self.after(sent)
    }

    async fn append(&mut self, offset: u64) -> Result<(Next, Response<Body>), Error> {
        let total = self.data.len() as u64;
        let remaining = total.saturating_sub(offset);
        let mut size = lock(&self.state)
            .next_append_size(Some(remaining))
            .unwrap_or(remaining);
        if let Some(chunk) = self.chunk {
            size = size.min(chunk);
        }
        let completes = offset + size == total;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.data.len());
        let end = usize::try_from(offset + size)
            .unwrap_or(usize::MAX)
            .min(self.data.len());
        let mut head = RequestHead::from_uri(Method::PATCH, self.resource()?);
        lock(&self.state).append_headers(&mut head.headers, Some(size), completes);
        let body = Body::from(self.data[start..end].to_vec());
        self.last_size = size;
        let sent = self.send(head, body).await;
        self.after(sent)
    }

    async fn retrieve_offset(&self) -> Result<Next, Error> {
        let mut head = RequestHead::from_uri(Method::HEAD, self.resource()?);
        lock(&self.state).offset_headers(&mut head.headers);
        // The offset changes with every append: never from a cache, even
        // when the server forgets `no-store` (§7.2).
        head.headers.insert(
            HeaderName::CACHE_CONTROL,
            HeaderValue::from_static("no-cache, no-store"),
        );
        match self.send(head, Body::empty()).await {
            Ok(response) => Ok(lock(&self.state).on_offset(&response.head)),
            Err(error) if is_interruption(&error) => Ok(Next::RetrieveOffset),
            Err(error) => Err(error),
        }
    }

    /// Cancels the upload resource, if known (§9.1).
    async fn cancel(&self) {
        if !lock(&self.state).should_cancel() {
            return;
        }
        if let Ok(uri) = self.resource() {
            let mut head = RequestHead::from_uri(Method::DELETE, uri);
            lock(&self.state).cancel_headers(&mut head.headers);
            let _ = self.send(head, Body::empty()).await;
        }
    }

    async fn fail(&self, error: UploadError) -> Error {
        if error != UploadError::ResponseLost {
            self.cancel().await;
        }
        upload_error(error)
    }

    async fn run(&mut self, head: RequestHead) -> Result<Response<Body>, Error> {
        let (mut next, mut response) = self.create(head.clone()).await?;
        let refused = next == Next::Failed(Failure::NoResource)
            && response.head.status == StatusCode::CONTENT_TOO_LARGE
            && lock(&self.state).limits().is_some();
        if refused && !self.options.careful {
            // The whole representation was too large for one request, and
            // the 413 response said the limits (§5.4): create the upload
            // resource without data, then append within them.
            self.options.careful = true;
            (next, response) = self.create(head).await?;
        }
        let mut delay = None;
        loop {
            let before = lock(&self.state).offset();
            match next {
                Next::Done => return Ok(response),
                Next::Failed(failure) => return Err(self.fail(UploadError::Failed(failure)).await),
                Next::CompletedElsewhere => return Err(self.fail(UploadError::ResponseLost).await),
                Next::Append(offset) => {
                    let (step, last) = self.append(offset).await?;
                    (next, response) = (step, last);
                    if lock(&self.state).offset() > before || next == Next::Done {
                        self.retries = 0;
                        continue;
                    }
                    if matches!(next, Next::Append(_)) {
                        // An answer that moved nothing, such as a 409 with
                        // the same offset, counts as a retry.
                        self.retries += 1;
                        if self.retries > self.options.max_retries {
                            return Err(self.fail(UploadError::Retries).await);
                        }
                    }
                    continue;
                }
                Next::Shrink => self.chunk = Some((self.last_size / 2).max(1)),
                Next::RetryLater => delay = retry_after(&response.head),
                Next::RetrieveOffset => {}
            }
            // Resumption after an error or an interruption.
            self.retries += 1;
            if self.retries > self.options.max_retries {
                return Err(self.fail(UploadError::Retries).await);
            }
            let retries = u32::try_from(self.retries).unwrap_or(u32::MAX);
            let wait = delay
                .take()
                .unwrap_or_else(|| self.options.retry_delay.saturating_mul(retries));
            tokio::time::sleep(wait).await;
            next = self.retrieve_offset().await?;
            if lock(&self.state).offset() > before {
                self.retries = 0;
            }
        }
    }
}

impl Client {
    /// Uploads `data`, the representation of the request `head` (a
    /// `POST`, `PUT` or `PATCH` with a URI), as a resumable upload
    /// (draft-ietf-httpbis-resumable-upload-16), and returns the target
    /// resource's response for the whole upload.
    ///
    /// The creation request carries `Upload-Complete` and the draft's
    /// interop version, so that a server without resumable uploads treats
    /// it as a conventional upload (§17.1.1). When the server announces an
    /// upload resource, interruptions (no final response), 409, 413, 429
    /// and 5xx responses are resumed: the client retrieves the offset
    /// (`HEAD`) and appends the rest (`PATCH`), within the announced limits
    /// (§11). Requests to the upload resource do not follow redirects
    /// (§4), and a final response that completes the upload with a
    /// redirect (§20.7) is returned as it is. After
    /// [`max_retries`](UploadOptions::max_retries) attempts in a row
    /// without progress, or when the server breaks the protocol, the
    /// upload resource is cancelled (`DELETE`, §9.1) and the error is
    /// [`ErrorKind::Upload`]. A creation request refused before any upload
    /// resource exists (such as a 503 for want of room) fails with
    /// [`Failure::NoResource`] and is not retried, apart from the careful
    /// creation that follows a 413 with `Upload-Limit`. Without an upload
    /// resource, a transport
    /// error is returned as it is; so is any other error that is no
    /// interruption (an invalid URI, for one), without cancelling the
    /// upload resource, which the server drops when its lifetime ends, as
    /// it does when the returned future is dropped.
    ///
    /// Each request is sent with the client's authenticator, if any; the
    /// upload resource may have another origin (§20.7), which the
    /// authenticator's protection spaces keep apart.
    pub async fn upload(
        &self,
        head: RequestHead,
        data: impl Into<Vec<u8>>,
        options: &UploadOptions,
    ) -> Result<Response<Body>, Error> {
        let base = match (&head.scheme, &head.authority, &head.path) {
            (Some(scheme), Some(authority), Some(path)) => Reference::from(&Uri::from_parts(
                Some(scheme.clone()),
                Some(authority.clone()),
                path.clone(),
            )),
            _ => return Err(Error::new(ErrorKind::InvalidUri)),
        };
        let data = Arc::new(data.into());
        let mut uploader = Uploader {
            client: self,
            base,
            state: Arc::new(Mutex::new(ClientUpload::new(Some(data.len() as u64)))),
            data,
            interim_failure: Arc::default(),
            chunk: None,
            last_size: 0,
            retries: 0,
            options: options.clone(),
        };
        uploader.run(head).await
    }
}
