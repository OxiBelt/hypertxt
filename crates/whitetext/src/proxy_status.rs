//! The `Proxy-Status` field (RFC 9209, RFC 9532), and how an intermediary
//! built on the client reports why it could not forward a request.
//!
//! This module holds everything of `whitetext_core::proxy_status` and,
//! with `h1`, maps the client's errors to proxy error types: a service
//! that forwards requests with [`Client`](crate::client::Client) answers a
//! failed exchange with [`error_response`] instead of a bare 502.
//!
//! ```no_run
//! # #[cfg(feature = "h1")]
//! # async fn run() -> std::io::Result<()> {
//! use whitetext::client::Client;
//! use whitetext::proxy_status;
//! use whitetext::server::Server;
//! use whitetext::{Body, Request, Response};
//!
//! let client = Client::new();
//! let server = Server::bind("127.0.0.1:8080").await?;
//! server
//!     .serve(move |request: Request<Body>| {
//!         let client = client.clone();
//!         async move {
//!             // Forward the request to the backend (target rewriting
//!             // left out).
//!             match client.request(request).await {
//!                 Ok(response) => response,
//!                 Err(error) => proxy_status::error_response("gateway.example", &error),
//!             }
//!         }
//!     })
//!     .await
//! # }
//! ```

#[doc(inline)]
pub use whitetext_core::proxy_status::*;

#[cfg(feature = "h1")]
pub use self::client_errors::{error_response, error_type};

#[cfg(feature = "h1")]
mod client_errors {
    use std::io;

    use whitetext_core::proxy_status::{ErrorType, Member, append};
    use whitetext_core::{Response, ResponseHead, StatusCode};

    use crate::body::Body;
    use crate::error::{Error, ErrorKind};

    /// The proxy error type (RFC 9209 §2.3) that best describes `error`, a
    /// failure of the client while forwarding a request: refused, reset and
    /// timed-out connections, unreachable addresses, failed name lookups,
    /// responses that break HTTP/1.1 or HTTP/2, too large heads or bodies,
    /// and incomplete responses. Anything else is `proxy_internal_error`.
    pub fn error_type(error: &Error) -> ErrorType {
        match error.kind() {
            ErrorKind::Io(io) => io_error_type(io),
            ErrorKind::Http1(h1) => {
                use whitetext_h1::ErrorKind as H1;
                match h1.kind() {
                    H1::HeadTooLarge | H1::TooManyFields => {
                        ErrorType::HttpResponseHeaderSectionSize
                    }
                    H1::TransferEncoding | H1::UnsupportedTransferCoding | H1::Chunk => {
                        ErrorType::HttpResponseTransferCoding
                    }
                    H1::UnexpectedEof => ErrorType::HttpResponseIncomplete,
                    H1::User(_) => ErrorType::ProxyInternalError,
                    _ => ErrorType::HttpProtocolError,
                }
            }
            #[cfg(feature = "h2")]
            ErrorKind::Http2(_) | ErrorKind::Http2Stream(_) => ErrorType::HttpProtocolError,
            ErrorKind::Timeout => ErrorType::ConnectionTimeout,
            ErrorKind::ConnectionClosed => ErrorType::ConnectionTerminated,
            ErrorKind::BodyIncomplete => ErrorType::HttpResponseIncomplete,
            ErrorKind::BodyTooLarge => ErrorType::HttpResponseBodySize,
            ErrorKind::InvalidUri | ErrorKind::UnsupportedScheme => {
                ErrorType::ProxyConfigurationError
            }
            _ => ErrorType::ProxyInternalError,
        }
    }

    fn io_error_type(error: &io::Error) -> ErrorType {
        match error.kind() {
            io::ErrorKind::ConnectionRefused => ErrorType::ConnectionRefused,
            io::ErrorKind::TimedOut => ErrorType::ConnectionTimeout,
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof => ErrorType::ConnectionTerminated,
            io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => {
                ErrorType::DestinationIpUnroutable
            }
            // A local address that cannot be used is this proxy's problem,
            // not the destination's.
            io::ErrorKind::AddrNotAvailable => ErrorType::ProxyInternalError,
            // The standard library reports a failed name resolution as an
            // uncategorized error, and Tokio a resolution to no address as
            // `InvalidInput`; only their messages say so. This is a best
            // effort: other wording falls through to
            // `proxy_internal_error`.
            _ if is_dns_failure(error) => ErrorType::DnsError,
            _ => ErrorType::ProxyInternalError,
        }
    }

    fn is_dns_failure(error: &io::Error) -> bool {
        let text = error.to_string();
        text.contains("failed to lookup address")
            || text.contains("Name or service not known")
            || text.contains("could not resolve to any address")
    }

    /// The response with which the intermediary `proxy` answers a request
    /// it could not forward because of `error`: the recommended status of
    /// the [`error_type`] (502 where none is recommended) and a
    /// `Proxy-Status` member naming `proxy` with the `error` parameter.
    /// The error's message is not sent, so that no internal detail leaks
    /// (RFC 9209 §4). An invalid `proxy` name (empty or not printable
    /// ASCII) gives the response without the field.
    pub fn error_response(proxy: &str, error: &Error) -> Response<Body> {
        let error = error_type(error);
        let status = error
            .recommended_status()
            .unwrap_or(StatusCode::BAD_GATEWAY);
        let mut head = ResponseHead::new(status);
        if let Ok(member) = Member::new(proxy) {
            let _ = append(&mut head.headers, &member.with_error(error));
        }
        Response::new(head, Body::empty())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn io_errors() {
            for (kind, expected) in [
                (
                    io::ErrorKind::ConnectionRefused,
                    ErrorType::ConnectionRefused,
                ),
                (io::ErrorKind::TimedOut, ErrorType::ConnectionTimeout),
                (
                    io::ErrorKind::ConnectionReset,
                    ErrorType::ConnectionTerminated,
                ),
                (
                    io::ErrorKind::HostUnreachable,
                    ErrorType::DestinationIpUnroutable,
                ),
                (
                    io::ErrorKind::PermissionDenied,
                    ErrorType::ProxyInternalError,
                ),
                (
                    io::ErrorKind::AddrNotAvailable,
                    ErrorType::ProxyInternalError,
                ),
            ] {
                let error = Error::from(io::Error::from(kind));
                assert_eq!(error_type(&error), expected, "{kind:?}");
            }
            let dns = io::Error::other("failed to lookup address information: x");
            assert_eq!(error_type(&Error::from(dns)), ErrorType::DnsError);
            let none = io::Error::new(
                io::ErrorKind::InvalidInput,
                "could not resolve to any address",
            );
            assert_eq!(error_type(&Error::from(none)), ErrorType::DnsError);
        }

        #[test]
        fn other_errors() {
            for (kind, expected) in [
                (ErrorKind::Timeout, ErrorType::ConnectionTimeout),
                (ErrorKind::ConnectionClosed, ErrorType::ConnectionTerminated),
                (ErrorKind::BodyIncomplete, ErrorType::HttpResponseIncomplete),
                (ErrorKind::BodyTooLarge, ErrorType::HttpResponseBodySize),
                (ErrorKind::InvalidUri, ErrorType::ProxyConfigurationError),
            ] {
                assert_eq!(error_type(&Error::new(kind)), expected);
            }
        }

        #[test]
        fn responses() {
            let error = Error::from(io::Error::from(io::ErrorKind::ConnectionRefused));
            let response = error_response("gateway", &error);
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(
                response.headers().get("proxy-status").unwrap(),
                "gateway;error=connection_refused"
            );
            let response = error_response("", &Error::new(ErrorKind::Timeout));
            assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
            assert!(!response.headers().contains("proxy-status"));
        }
    }
}
