//! Serving live content (RFC 8673): a representation that grows while it
//! is served.

use std::collections::VecDeque;
use std::ops::Range;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::watch;
use whitetext_core::range::live::{LiveResolution, resolve};
use whitetext_core::range::{ByteRanges, ContentRange};
use whitetext_core::{
    HeaderName, HeaderValue, Method, RequestHead, Response, ResponseHead, StatusCode,
};

use crate::body::Body;

/// The most data one frame of a live response carries.
const MAX_FRAME: usize = 16 * 1024;

/// Content that grows while it is served, such as a live stream or a log
/// (RFC 8673), held in memory as a shift buffer: once it holds more than
/// its limit, its first bytes are dropped (§3.2).
///
/// [`respond`](Self::respond) answers a `GET` or `HEAD`:
///
/// - A `Range` whose last position lies beyond what is held (such as
///   `bytes=1230000-9007199254740991`, from
///   [`ByteRanges::live`](whitetext_core::range::ByteRanges::live)) gets a
///   `206` with `Content-Range: bytes 1230000-9007199254740991/*` and the
///   content from its first position as it is appended, until that last
///   position or [`finish`](Self::finish) (§2.2). A first position that
///   the buffer dropped starts at the first one held (§3.2).
/// - Another single range gets the bytes held now, with an unknown
///   complete length while the content grows (`bytes 0-1234567/*`,
///   §2.1), and `416` when none of its positions is held.
/// - Without `Range`, or with several ranges, the response is `200` with
///   the bytes held now; once the buffer has dropped bytes, it gets
///   `Cache-Control: no-store` unless `ok` has a `Cache-Control`, since
///   its first byte changes from request to request (§3.2).
///
/// A live response whose reader falls so far behind that the buffer
/// dropped the bytes it was to send next ends with an error, as an
/// incomplete body, and so does one whose content is dropped (every
/// handle) before [`finish`](Self::finish). Cloning shares the content.
/// [`respond`](Self::respond) spawns a task for a live response, so it
/// must run within a Tokio runtime, as server handlers do; `If-Range` is
/// not evaluated (check preconditions first when `ok` has validators).
#[derive(Clone, Debug)]
pub struct LiveContent {
    state: Arc<Mutex<State>>,
    /// The end of the content and whether it is finished, for the live
    /// responses waiting for more.
    changed: watch::Sender<(u64, bool)>,
}

#[derive(Debug)]
struct State {
    data: VecDeque<u8>,
    /// The position of `data[0]`.
    start: u64,
    max_held: usize,
    finished: bool,
}

impl State {
    fn held(&self) -> Range<u64> {
        self.start..self.start + self.data.len() as u64
    }

    /// The bytes held from `from` (at least `start`), at most `max`.
    fn copy(&self, from: u64, max: usize) -> Vec<u8> {
        let skip = usize::try_from(from - self.start).unwrap_or(usize::MAX);
        self.data.iter().skip(skip).take(max).copied().collect()
    }
}

impl LiveContent {
    /// Empty content that holds at most its last `max_held` bytes.
    pub fn new(max_held: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                data: VecDeque::new(),
                start: 0,
                max_held,
                finished: false,
            })),
            changed: watch::channel((0, false)).0,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // The state stays consistent if a holder panicked.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Appends `bytes`, dropping the first bytes held beyond the limit.
    /// Bytes appended after [`finish`](Self::finish) are ignored.
    pub fn append(&self, bytes: &[u8]) {
        let mut state = self.lock();
        if state.finished {
            return;
        }
        state.data.extend(bytes);
        let excess = state.data.len().saturating_sub(state.max_held);
        state.data.drain(..excess);
        state.start += excess as u64;
        let end = state.held().end;
        drop(state);
        self.changed.send_replace((end, false));
    }

    /// Ends the content: live responses end once they sent what is held.
    pub fn finish(&self) {
        let mut state = self.lock();
        state.finished = true;
        let end = state.held().end;
        drop(state);
        self.changed.send_replace((end, true));
    }

    /// The positions held now.
    pub fn held(&self) -> Range<u64> {
        self.lock().held()
    }

    /// Whether [`finish`](Self::finish) was called.
    pub fn is_finished(&self) -> bool {
        self.lock().finished
    }

    /// The response to `request` with the content, whose `200` head is
    /// `ok` (without `Content-Length` or `Content-Range`).
    pub fn respond(&self, request: &RequestHead, mut ok: ResponseHead) -> Response<Body> {
        let head_only = request.method == Method::HEAD;
        ok.headers.remove(HeaderName::CONTENT_LENGTH);
        ok.headers.remove(HeaderName::CONTENT_RANGE);
        if !ok.headers.contains(HeaderName::ACCEPT_RANGES) {
            ok.headers
                .append(HeaderName::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        }
        let state = self.lock();
        let held = state.held();
        let growing = !state.finished;
        let mut lines = request.headers.get_all(HeaderName::RANGE);
        let ranges = match (lines.next(), lines.next()) {
            (Some(range), None) if matches!(request.method, Method::GET | Method::HEAD) => {
                ByteRanges::parse(range.as_bytes()).ok()
            }
            _ => None,
        };
        let resolution = ranges.map_or(LiveResolution::Ignore, |ranges| {
            resolve(&ranges, held.clone(), growing)
        });
        let content_range = resolution.content_range();
        match resolution {
            LiveResolution::Live { start, last } => {
                drop(state);
                let mut head = ok;
                head.status = StatusCode::PARTIAL_CONTENT;
                if let Some(content_range) = content_range {
                    head.headers
                        .insert(HeaderName::CONTENT_RANGE, content_range.to_header_value());
                }
                if head_only {
                    return Response::new(head, Body::empty());
                }
                Response::new(head, self.stream(start, last))
            }
            LiveResolution::Available { range, .. } => {
                let data = state.copy(
                    range.start,
                    usize::try_from(range.end - range.start).unwrap_or(usize::MAX),
                );
                drop(state);
                let mut head = ok;
                head.status = StatusCode::PARTIAL_CONTENT;
                if let Some(content_range) = content_range {
                    head.headers
                        .insert(HeaderName::CONTENT_RANGE, content_range.to_header_value());
                }
                Response::new(head, body(data, head_only))
            }
            LiveResolution::Unsatisfiable => {
                drop(state);
                let mut head = ResponseHead::new(StatusCode::RANGE_NOT_SATISFIABLE);
                head.headers
                    .append(HeaderName::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                // `bytes */length` needs the complete length.
                if !growing && held.start == 0 {
                    let unsatisfied = ContentRange::Unsatisfied { complete: held.end };
                    head.headers
                        .append(HeaderName::CONTENT_RANGE, unsatisfied.to_header_value());
                }
                Response::new(head, Body::empty())
            }
            _ => {
                let data = state.copy(held.start, usize::MAX);
                drop(state);
                let mut head = ok;
                if held.start > 0 && !head.headers.contains(HeaderName::CACHE_CONTROL) {
                    head.headers.append(
                        HeaderName::CACHE_CONTROL,
                        HeaderValue::from_static("no-store"),
                    );
                }
                Response::new(head, body(data, head_only))
            }
        }
    }

    /// A body with the content from `start` to `last` included, sent as it
    /// is appended. It ends incomplete if every handle of the content is
    /// dropped before it is finished, since nothing can append more.
    fn stream(&self, start: u64, last: u64) -> Body {
        let (mut tx, body) = Body::channel(4);
        // Only the state and a receiver: the task must not keep the
        // sender alive, or it would wait for content nobody appends.
        let state = Arc::clone(&self.state);
        let mut changed = self.changed.subscribe();
        tokio::spawn(async move {
            let mut next = start;
            // `last` + 1 is a position: `resolve` checked it.
            let end = last.saturating_add(1);
            while next < end {
                let (data, finished) = {
                    let state = state.lock().unwrap_or_else(PoisonError::into_inner);
                    if next < state.start {
                        // The buffer dropped what was to be sent next: the
                        // body ends incomplete.
                        return;
                    }
                    let max = usize::try_from(end - next)
                        .unwrap_or(usize::MAX)
                        .min(MAX_FRAME);
                    (state.copy(next, max), state.finished)
                };
                if data.is_empty() {
                    if finished {
                        break;
                    }
                    // Wait for more, or for the reader to go.
                    tokio::select! {
                        // Every handle is gone without `finish`.
                        result = changed.changed() => if result.is_err() { return },
                        () = closed(&tx) => return,
                    }
                    continue;
                }
                next += data.len() as u64;
                if tx.send_data(data).await.is_err() {
                    return;
                }
            }
            tx.finish();
        });
        body
    }
}

/// Resolves once the reader of the body of `tx` dropped it.
async fn closed(tx: &crate::body::BodySender) {
    tx.channel_sender().closed().await;
}

fn body(data: Vec<u8>, head_only: bool) -> Body {
    if head_only {
        Body::empty()
    } else {
        Body::from(data)
    }
}
