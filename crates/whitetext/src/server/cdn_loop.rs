//! A service that refuses requests that looped through a CDN (RFC 8586).

use std::future::Future;

use whitetext_core::cdn_loop::{self, CdnInfo};
use whitetext_core::proxy_status::{self, ErrorType, Member};
use whitetext_core::{Request, Response, ResponseHead, StatusCode};

use super::Service;
use crate::body::Body;

/// Wraps the [`Service`] of a CDN node, or any intermediary, so that
/// requests that already passed through it too often are refused, and the
/// others carry its entry in `CDN-Loop` when they reach the service
/// (RFC 8586 §2), which forwards them.
///
/// A request whose `CDN-Loop` field holds the CDN's identifier
/// [`max_hops`](Self::max_hops) times or more (once, by default) gets 502
/// (Bad Gateway) with `Proxy-Status: <id>; error=proxy_loop_detected`
/// (RFC 9209 §2.3.32) without reaching the service. The field is counted
/// leniently ([`cdn_loop::count`]), so that a malformed field cannot hide
/// the identifier.
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::cdn_loop::CdnInfo;
/// use whitetext::server::{DetectCdnLoop, Server};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let service = DetectCdnLoop::new(CdnInfo::new("cdn.example")?, |request: Request<Body>| async move {
///     // Forward `request`, which now carries `CDN-Loop: cdn.example`.
///     Response::new(ResponseHead::new(StatusCode::OK), Body::empty())
/// });
/// Server::bind("127.0.0.1:8080").await?.serve(service).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct DetectCdnLoop<S> {
    info: CdnInfo,
    max_hops: usize,
    inner: S,
}

impl<S> DetectCdnLoop<S> {
    /// Wraps `inner` for the CDN whose entry is `info`.
    pub fn new(info: CdnInfo, inner: S) -> Self {
        Self {
            info,
            max_hops: 1,
            inner,
        }
    }

    /// How many entries with the CDN's identifier a request may carry
    /// before it is refused (1 by default: any). A CDN whose nodes forward
    /// requests to each other, each adding the entry, allows as many as a
    /// request may legitimately make. 0 is taken as 1.
    pub fn max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = max_hops.max(1);
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Service> Service for DetectCdnLoop<S> {
    fn call(&self, mut request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let hops = cdn_loop::count(request.headers(), self.info.id());
        let answer = if hops >= self.max_hops {
            None
        } else {
            // The entry was checked when it was built.
            let _ = cdn_loop::append(request.headers_mut(), &self.info);
            Some(self.inner.call(request))
        };
        let id = self.info.id().to_owned();
        async move {
            match answer {
                Some(answer) => answer.await,
                None => loop_detected(&id),
            }
        }
    }
}

/// 502 with the `proxy_loop_detected` member of `id`.
fn loop_detected(id: &str) -> Response<Body> {
    let error = ErrorType::ProxyLoopDetected;
    let mut head = ResponseHead::new(
        error
            .recommended_status()
            .unwrap_or(StatusCode::BAD_GATEWAY),
    );
    if let Ok(member) = Member::new(id) {
        let _ = proxy_status::append(&mut head.headers, &member.with_error(error));
    }
    Response::new(head, Body::empty())
}
