//! Binary HTTP messages (RFC 9292), and the conversions between them and
//! the requests and responses of the client and server.
//!
//! This module holds everything of `whitetext_core::bhttp`, the encoding
//! and decoding without I/O, and adds:
//!
//! - [`read_request`] and [`read_response`], which read a request or
//!   response with its body and trailers into a binary message, for
//!   encoding;
//! - [`into_request`] and [`into_response`], which turn a decoded binary
//!   message into one to send, after
//!   [`BinaryRequest::prepare_forwarding`] or
//!   [`BinaryResponse::prepare_forwarding`];
//! - with `h1`, `client::Client::send_binary`, which sends a binary
//!   request and returns the binary response with its interim responses.
//!
//! ```
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use whitetext::bhttp::{self, BinaryMessage, Framing};
//! use whitetext::{Body, Method, Request, RequestHead, Uri};
//!
//! let uri = Uri::from_bytes(b"http://example.com/upload")?;
//! let request = Request::new(RequestHead::from_uri(Method::POST, uri), Body::from("hello"));
//! let mut bytes = Vec::new();
//! bhttp::read_request(request, 1 << 20)
//!     .await?
//!     .encode(Framing::KnownLength, &mut bytes)?;
//!
//! let BinaryMessage::Request(binary) = bhttp::decode(&bytes)? else {
//!     unreachable!()
//! };
//! let request = bhttp::into_request(binary)?;
//! assert_eq!(request.body.collect().await?, b"hello");
//! # Ok(())
//! # }
//! # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(run()).unwrap();
//! ```

#[doc(inline)]
pub use whitetext_core::bhttp::*;

use whitetext_core::{HeaderMap, Method, Request, Response, ResponseHead, Scheme};

use crate::body::Body;
use crate::error::{Error, ErrorKind};

/// Reads `request` with its whole body and trailer fields into a binary
/// request, failing with [`ErrorKind::BodyTooLarge`] beyond `limit` bytes
/// of content. The fields are taken as they are; encoding leaves out the
/// connection-specific ones. A request without a scheme, such as one the
/// server received over cleartext HTTP/1.1, gets `http`, which binary
/// requests need (§3.4); a `CONNECT` request without a protocol has none.
pub async fn read_request(request: Request<Body>, limit: usize) -> Result<BinaryRequest, Error> {
    let (mut head, body) = request.into_parts();
    let tunnel = head.method == Method::CONNECT && head.protocol.is_none();
    if head.scheme.is_none() && !tunnel {
        head.scheme = Some(Scheme::HTTP);
    }
    let (content, trailers) = read_body(body, limit).await?;
    let mut binary = BinaryRequest::new(head);
    binary.content = content;
    binary.trailers = trailers;
    Ok(binary)
}

/// Reads `response` with its whole body and trailer fields into a binary
/// response without interim responses (push those received onto
/// [`BinaryResponse::informational`]), failing with
/// [`ErrorKind::BodyTooLarge`] beyond `limit` bytes of content.
pub async fn read_response(
    response: Response<Body>,
    limit: usize,
) -> Result<BinaryResponse, Error> {
    let (head, body) = response.into_parts();
    let (content, trailers) = read_body(body, limit).await?;
    let mut binary = BinaryResponse::new(head);
    binary.content = content;
    binary.trailers = trailers;
    Ok(binary)
}

async fn read_body(mut body: Body, limit: usize) -> Result<(Vec<u8>, HeaderMap), Error> {
    let mut content = Vec::new();
    while let Some(data) = body.data().await {
        let data = data?;
        if data.len() > limit - content.len() {
            return Err(Error::new(ErrorKind::BodyTooLarge));
        }
        content.extend_from_slice(&data);
    }
    let trailers = body.trailers().cloned().unwrap_or_default();
    Ok((content, trailers))
}

/// A request to send from a decoded binary request: readied with
/// [`BinaryRequest::prepare_forwarding`] (no connection-specific fields,
/// the authority from `Host` if needed, a matching `Content-Length`), with
/// the content and trailer fields as its body. Fails with
/// [`ErrorKind::BinaryMessage`] where that fails.
pub fn into_request(mut binary: BinaryRequest) -> Result<Request<Body>, Error> {
    binary.prepare_forwarding()?;
    let body = Body::with_trailers(binary.content, binary.trailers);
    Ok(Request::new(binary.head, body))
}

/// The interim responses and the final response to send from a decoded
/// binary response to a `method` request: readied with
/// [`BinaryResponse::prepare_forwarding`], with the content and trailer
/// fields as the body. A server service sends the interim responses
/// through `server::Informational` first. Fails with
/// [`ErrorKind::BinaryMessage`] where readying fails.
pub fn into_response(
    mut binary: BinaryResponse,
    method: &Method,
) -> Result<(Vec<ResponseHead>, Response<Body>), Error> {
    binary.prepare_forwarding(method)?;
    let body = Body::with_trailers(binary.content, binary.trailers);
    Ok((binary.informational, Response::new(binary.head, body)))
}
