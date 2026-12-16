//! Serving well-known URIs (RFC 8615).

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use whitetext_core::well_known::{self, InvalidWellKnown, WellKnown};
use whitetext_core::{
    HeaderName, HeaderValue, Method, Request, Response, ResponseHead, StatusCode,
};

use super::Service;
use crate::body::Body;

type Handler = Arc<
    dyn Fn(Request<Body>) -> Pin<Box<dyn Future<Output = Response<Body>> + Send>> + Send + Sync,
>;

enum Route {
    /// A fixed document: its media type and content.
    Document(HeaderValue, Arc<Vec<u8>>),
    Handler(Handler),
}

/// Wraps a [`Service`] so that requests for registered well-known URIs
/// (RFC 8615) go to their own handlers, and every other request to the
/// wrapped service.
///
/// A request is routed by the name after `/.well-known/` at the top of its
/// path (§3). A name can serve a fixed [`document`](Self::document), at
/// exactly its well-known URI (a query aside) and answered to `GET` and
/// `HEAD` (405 with `Allow` otherwise; 404 for paths below the name), or a
/// [`handler`](Self::handler) of its own, which also takes every path
/// below the name, since registrations may define more path, a query or
/// a fragment. Paths are matched as received, without normalization: a
/// percent-encoded prefix or name (`/.well-known/%73ecurity.txt`) is not
/// routed, and handlers get the path as the client wrote it, dot-segments
/// and percent-encodings included, so they must check it themselves. The
/// well-known locations represent the whole origin (§4.1): what they
/// serve is configured here, by the application, and nothing else writes
/// to them.
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::server::{Server, WellKnownRoutes};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let site = |_request: Request<Body>| async {
///     Response::new(ResponseHead::new(StatusCode::OK), Body::from("home"))
/// };
/// let service = WellKnownRoutes::new(site)
///     .document("security.txt", "text/plain", "Contact: mailto:security@example.com\n")?
///     .handler("time", |_request: Request<Body>| async {
///         Response::new(ResponseHead::new(StatusCode::OK), Body::from("now"))
///     })?;
/// Server::bind("127.0.0.1:8080").await?.serve(service).await?;
/// # Ok(())
/// # }
/// ```
pub struct WellKnownRoutes<S> {
    routes: Vec<(WellKnown, Route)>,
    inner: S,
}

impl<S: fmt::Debug> fmt::Debug for WellKnownRoutes<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.routes.iter().map(|(n, _)| n.name()).collect();
        f.debug_struct("WellKnownRoutes")
            .field("names", &names)
            .field("inner", &self.inner)
            .finish()
    }
}

impl<S> WellKnownRoutes<S> {
    /// Wraps `inner`, which serves every request that no route takes.
    pub fn new(inner: S) -> Self {
        Self {
            routes: Vec::new(),
            inner,
        }
    }

    /// Serves `content`, of media type `content_type`, at the well-known
    /// URI `name` (and 404 below it), replacing an earlier route of the
    /// name. Fails for a name that is not a `segment-nz` or an invalid
    /// media type value.
    pub fn document(
        self,
        name: &str,
        content_type: &str,
        content: impl Into<Vec<u8>>,
    ) -> Result<Self, InvalidWellKnown> {
        let content_type =
            HeaderValue::from_bytes(content_type.as_bytes()).map_err(|_| InvalidWellKnown)?;
        let route = Route::Document(content_type, Arc::new(content.into()));
        self.route(name, route)
    }

    /// Answers requests for the well-known URI `name`, and below it, with
    /// `handler`, replacing an earlier route of the name.
    pub fn handler<F, Fut>(self, name: &str, handler: F) -> Result<Self, InvalidWellKnown>
    where
        F: Fn(Request<Body>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response<Body>> + Send + 'static,
    {
        let handler: Handler = Arc::new(move |request| Box::pin(handler(request)));
        self.route(name, Route::Handler(handler))
    }

    fn route(mut self, name: &str, route: Route) -> Result<Self, InvalidWellKnown> {
        let name = WellKnown::new(name)?;
        self.routes.retain(|(n, _)| *n != name);
        self.routes.push((name, route));
        Ok(self)
    }

    /// The route of `request`, if a registered name takes it, with
    /// whether the path goes on below the name.
    fn find(&self, request: &Request<Body>) -> Option<(&Route, bool)> {
        let path = request.head.path.as_ref()?.path();
        let (name, rest) = well_known::split(path)?;
        self.routes
            .iter()
            .find(|(n, _)| n.name() == name)
            .map(|(_, route)| (route, !rest.is_empty()))
    }
}

impl<S: Service> Service for WellKnownRoutes<S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        enum Answer<F> {
            Now(Response<Body>),
            Routed(Pin<Box<dyn Future<Output = Response<Body>> + Send>>),
            Inner(F),
        }
        let answer = match self.find(&request) {
            Some((Route::Document(..), true)) => Answer::Now(Response::new(
                ResponseHead::new(StatusCode::NOT_FOUND),
                Body::empty(),
            )),
            Some((Route::Document(content_type, content), false)) => {
                Answer::Now(document(&request, content_type, content))
            }
            Some((Route::Handler(handler), _)) => Answer::Routed(handler(request)),
            None => Answer::Inner(self.inner.call(request)),
        };
        async move {
            match answer {
                Answer::Now(response) => response,
                Answer::Routed(future) => future.await,
                Answer::Inner(future) => future.await,
            }
        }
    }
}

/// The answer of a fixed document to `request`.
fn document(
    request: &Request<Body>,
    content_type: &HeaderValue,
    content: &Arc<Vec<u8>>,
) -> Response<Body> {
    let method = &request.head.method;
    if *method != Method::GET && *method != Method::HEAD {
        let mut head = ResponseHead::new(StatusCode::METHOD_NOT_ALLOWED);
        head.headers
            .insert(HeaderName::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return Response::new(head, Body::empty());
    }
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers
        .insert(HeaderName::CONTENT_TYPE, content_type.clone());
    let body = if *method == Method::HEAD {
        head.headers.insert(
            HeaderName::CONTENT_LENGTH,
            HeaderValue::from_u64(content.len() as u64),
        );
        Body::empty()
    } else {
        Body::full(content.as_slice())
    };
    Response::new(head, body)
}
