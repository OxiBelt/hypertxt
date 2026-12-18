//! A service that declines requests by their declared purpose with 419
//! (Purpose Declined, draft-ietf-httpbis-pre-denied-01).

use std::future::Future;
use std::sync::Arc;

use whitetext_core::pre_denied::{self, Purpose};
use whitetext_core::{Request, RequestHead, Response};

use super::Service;
use crate::body::Body;

/// Decides whether to decline a request that declares `Purpose`.
type Decide = dyn Fn(&Purpose, &RequestHead) -> bool + Send + Sync;

/// Wraps a [`Service`] so that requests whose `Sec-Purpose` field
/// (WHATWG Fetch) declares a purpose that `decide` refuses get 419 (Purpose
/// Declined) without reaching it: an empty body and
/// `Cache-Control: no-store`, so that no cache reuses the answer
/// (draft-ietf-httpbis-pre-denied-01 §2). Requests without a valid
/// `Sec-Purpose` always reach the service.
///
/// The status code is for origin servers and gateways acting for them,
/// such as reverse proxies; a forward proxy should not send it (§2). It
/// answers that one request: the client may send the same purpose again
/// later. `decide` should not depend on state the server would rather not
/// reveal, such as its load, unless revealing it is acceptable (§4).
///
/// ```no_run
/// # async fn run() -> std::io::Result<()> {
/// use whitetext::server::{DeclinePurpose, Server};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// // Decline every prefetch.
/// let service = DeclinePurpose::new(
///     |_request: Request<Body>| async {
///         Response::new(ResponseHead::new(StatusCode::OK), Body::from("page"))
///     },
///     |purpose, _head| purpose.is_prefetch(),
/// );
/// Server::bind("127.0.0.1:8080").await?.serve(service).await
/// # }
/// ```
#[derive(Clone)]
pub struct DeclinePurpose<S> {
    inner: S,
    decide: Arc<Decide>,
}

impl<S> DeclinePurpose<S> {
    /// Wraps `inner`, declining requests for which `decide` returns `true`
    /// given their declared purpose and head.
    pub fn new<F>(inner: S, decide: F) -> Self
    where
        F: Fn(&Purpose, &RequestHead) -> bool + Send + Sync + 'static,
    {
        Self {
            inner,
            decide: Arc::new(decide),
        }
    }

    /// Wraps `inner`, declining every prefetch (`Sec-Purpose: prefetch`,
    /// with any parameters).
    pub fn prefetch(inner: S) -> Self {
        Self::new(inner, |purpose, _| purpose.is_prefetch())
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: std::fmt::Debug> std::fmt::Debug for DeclinePurpose<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeclinePurpose")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<S: Service> Service for DeclinePurpose<S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let decline = Purpose::from_headers(request.headers())
            .is_some_and(|purpose| (self.decide)(&purpose, &request.head));
        let answer = (!decline).then(|| self.inner.call(request));
        async move {
            match answer {
                Some(answer) => answer.await,
                None => Response::new(pre_denied::declined(), Body::empty()),
            }
        }
    }
}
