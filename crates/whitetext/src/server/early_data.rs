//! A service that answers 425 (Too Early) to requests that a replay could
//! harm (RFC 8470).

use std::future::Future;

use whitetext_core::early_data;
use whitetext_core::{Request, Response};

use super::Service;
use crate::body::Body;

/// Wraps a [`Service`] so that requests marked as sent in early data
/// (`Early-Data`) with a method that is not safe get 425 (Too Early)
/// without reaching it, as
/// [`early_data::must_reject`](whitetext_core::early_data::must_reject)
/// decides; the client repeats them after its TLS handshake (RFC 8470
/// §5.2). `Early-Data` is removed from the service's responses, where it
/// must not appear (§5.1).
///
/// A service that can tell which requests are safe to replay, such as a
/// `POST` it deduplicates, checks the field itself instead.
///
/// ```no_run
/// # async fn run() -> std::io::Result<()> {
/// use whitetext::server::{RejectEarlyData, Server};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let service = RejectEarlyData::new(|_request: Request<Body>| async {
///     Response::new(ResponseHead::new(StatusCode::NO_CONTENT), Body::empty())
/// });
/// Server::bind("127.0.0.1:8080").await?.serve(service).await
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct RejectEarlyData<S> {
    inner: S,
}

impl<S> RejectEarlyData<S> {
    /// Wraps `inner`.
    pub fn new(inner: S) -> Self {
        Self { inner }
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Service> Service for RejectEarlyData<S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let reject = early_data::must_reject(request.method(), request.headers());
        let answer = (!reject).then(|| self.inner.call(request));
        async move {
            match answer {
                Some(answer) => {
                    let mut response = answer.await;
                    early_data::remove(response.headers_mut());
                    response
                }
                None => Response::new(early_data::too_early(), Body::empty()),
            }
        }
    }
}
