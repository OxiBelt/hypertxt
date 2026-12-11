//! Following redirects (RFC 9110 §15.4).

use hypertxt_core::redirect::{Redirect, request_target};
use hypertxt_core::{Request, Response};

use super::Client;
use crate::body::Body;

impl Client {
    /// Sends `request`, following up to `max` redirects.
    pub(super) async fn follow(
        &self,
        request: Request<Body>,
        max: usize,
    ) -> Result<Response<Body>, crate::Error> {
        let (mut head, mut body) = request.into_parts();
        let Some(mut base) = request_target(&head) else {
            // `send` reports the missing scheme or authority.
            return self.authenticated(Request::new(head, body)).await;
        };
        let mut hops = 0;
        loop {
            let replay = body.try_clone();
            let sent = head.clone();
            let response = self.authenticated(Request::new(head, body)).await?;
            if hops == max {
                return Ok(response);
            }
            let Some(Ok(redirect)) = Redirect::from_response(&base, &sent.method, &response.head)
            else {
                return Ok(response);
            };
            // Only `http` is supported until TLS arrives.
            if redirect.target.scheme() != Some("http") {
                return Ok(response);
            }
            body = if redirect.keep_content {
                match replay {
                    Some(body) => body,
                    None => return Ok(response),
                }
            } else {
                Body::empty()
            };
            head = sent;
            if redirect.apply(&mut head).is_err() {
                return Ok(response);
            }
            drop(response);
            base = redirect.target;
            hops += 1;
        }
    }
}
