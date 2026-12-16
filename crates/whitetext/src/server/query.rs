//! Answering QUERY requests (RFC 10008) in a [`Service`](super::Service).
//!
//! [`check`] runs the request checks of
//! [`whitetext::query`](crate::query) and turns a failure into the response
//! that RFC 10008 §2.1 calls for, with the resource's `Accept-Query`:
//!
//! ```no_run
//! use whitetext::query::AcceptQuery;
//! use whitetext::server::{Server, query};
//! use whitetext::{Body, Method, Request, Response, ResponseHead, StatusCode};
//!
//! # async fn run() -> std::io::Result<()> {
//! let server = Server::bind("127.0.0.1:8080").await?;
//! server
//!     .serve(|request: Request<Body>| async move {
//!         if request.head.method != Method::QUERY {
//!             return Response::new(ResponseHead::new(StatusCode::METHOD_NOT_ALLOWED), Body::empty());
//!         }
//!         let accepted = AcceptQuery::parse(b"application/sql").ok();
//!         if let Err(refusal) = query::check(&request, accepted.as_ref()) {
//!             return refusal;
//!         }
//!         let content = request.body.collect_limited(64 * 1024).await.unwrap_or_default();
//!         // Run the query described by `content`.
//!         Response::new(ResponseHead::new(StatusCode::OK), Body::from(content))
//!     })
//!     .await
//! # }
//! ```

use whitetext_core::media_type::MediaType;
use whitetext_core::query::{AcceptQuery, QueryError, check_request};
use whitetext_core::{HeaderName, Request, Response, ResponseHead};

use crate::body::Body;

/// Checks a QUERY request with
/// [`check_request`] and returns the media
/// type of its content, or the response that refuses it.
pub fn check<B>(
    request: &Request<B>,
    accepted: Option<&AcceptQuery>,
) -> Result<MediaType, Response<Body>> {
    check_request(&request.head, accepted).map_err(|error| refusal(error, accepted))
}

/// The response that refuses a QUERY request for `error`: 400 (Bad
/// Request) or 415 (Unsupported Media Type), without content, with
/// `Accept-Query` listing `accepted` when it has ranges (RFC 10008 §2.1).
pub fn refusal(error: QueryError, accepted: Option<&AcceptQuery>) -> Response<Body> {
    let mut head = ResponseHead::new(error.status());
    if let Some(value) = accepted.and_then(|accepted| accepted.to_header_value().ok()) {
        head.headers.insert(HeaderName::ACCEPT_QUERY, value);
    }
    Response::new(head, Body::empty())
}
