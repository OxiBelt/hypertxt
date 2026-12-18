//! Interim responses sent by a service (RFC 9110 §15.2), such as 103
//! (Early Hints, RFC 8297).

use tokio::sync::mpsc;
use whitetext_core::{Request, ResponseHead, StatusCode};

use crate::body::Body;
use crate::error::{Error, ErrorKind};

/// Interim responses queued between a service and its connection. A few
/// suffice: each is written as soon as the connection runs.
const CHANNEL: usize = 4;

/// Sends interim (1xx) responses to a request before its final response,
/// such as 103 (Early Hints, RFC 8297) with the `Link` fields of resources
/// the client may start loading.
///
/// A service obtains one from its request with [`for_request`]; it can be
/// cloned and moved into other tasks. Each interim response is sent as
/// soon as the connection runs, before the final response, in HTTP/1.1
/// and HTTP/2 alike. A peer that speaks HTTP/1.0 does not expect interim
/// responses and gets none (RFC 9110 §15.2). Once the final response is
/// sent, [`send`](Self::send) fails.
///
/// 100 (Continue) is not for the service to send: the server sends it
/// when the service starts reading a body the client expects to send.
/// 101 (Switching Protocols) is a final response for HTTP/1.1.
///
/// [`for_request`]: Self::for_request
///
/// ```no_run
/// use whitetext::server::{Informational, Server};
/// use whitetext::{Body, HeaderName, HeaderValue, Request, Response};
/// use whitetext::{ResponseHead, StatusCode};
///
/// # async fn run() -> std::io::Result<()> {
/// let server = Server::bind("127.0.0.1:8080").await?;
/// server
///     .serve(|request: Request<Body>| async move {
///         if let Some(informational) = Informational::for_request(&request) {
///             let mut hints = ResponseHead::new(StatusCode::EARLY_HINTS);
///             hints.headers.append(
///                 HeaderName::from_static("link"),
///                 HeaderValue::from_static("</style.css>; rel=preload; as=style"),
///             );
///             // An interim response is advisory: a failure is ignored.
///             let _ = informational.send(hints).await;
///         }
///         Response::new(ResponseHead::new(StatusCode::OK), Body::from("page"))
///     })
///     .await
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct Informational {
    tx: mpsc::Sender<ResponseHead>,
}

impl Informational {
    /// The sender of interim responses to `request`, if the server made
    /// the request (a request built by the application has none).
    pub fn for_request(request: &Request<Body>) -> Option<Self> {
        request
            .body
            .informational()
            .map(|tx| Self { tx: tx.clone() })
    }

    /// Queues `head` to be sent before the final response.
    ///
    /// Fails with [`ErrorKind::Informational`] when the status is not 1xx,
    /// or is 100 or 101, or when the final response was already sent. An
    /// interim response the protocol cannot carry, such as one with a
    /// connection-specific field in HTTP/2, is dropped by the connection.
    pub async fn send(&self, head: ResponseHead) -> Result<(), Error> {
        if !is_sendable(head.status) {
            return Err(Error::new(ErrorKind::Informational));
        }
        self.tx
            .send(head)
            .await
            .map_err(|_| Error::new(ErrorKind::Informational))
    }

    /// Queues 100 (Continue), which a service may not send itself, for a
    /// request that has no content: a CONNECT-TCP proxy sends it once it
    /// accepted the request, before it connects
    /// (draft-ietf-httpbis-connect-tcp-18 §4.3).
    #[cfg(feature = "connect-tcp")]
    pub(crate) async fn send_continue(&self) -> Result<(), Error> {
        self.tx
            .send(ResponseHead::new(StatusCode::CONTINUE))
            .await
            .map_err(|_| Error::new(ErrorKind::Informational))
    }

    /// Whether the final response was sent, so that interim responses can
    /// no longer be.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

/// Whether a service may send an interim response with `status`.
fn is_sendable(status: StatusCode) -> bool {
    status.is_informational()
        && status != StatusCode::CONTINUE
        && status != StatusCode::SWITCHING_PROTOCOLS
}

/// A channel for the interim responses to a request: the sender goes into
/// the request body, the connection keeps the receiver.
pub(super) fn channel(body: &mut Body) -> mpsc::Receiver<ResponseHead> {
    let (tx, rx) = mpsc::channel(CHANNEL);
    body.set_informational(tx);
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sendable_statuses() {
        assert!(is_sendable(StatusCode::EARLY_HINTS));
        assert!(is_sendable(StatusCode::from_u16(102).unwrap()));
        assert!(is_sendable(StatusCode::from_u16(199).unwrap()));
        assert!(!is_sendable(StatusCode::CONTINUE));
        assert!(!is_sendable(StatusCode::SWITCHING_PROTOCOLS));
        assert!(!is_sendable(StatusCode::OK));
    }
}
