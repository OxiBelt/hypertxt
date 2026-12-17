//! Sending binary HTTP requests (RFC 9292).

use std::sync::{Arc, Mutex};

use whitetext_core::bhttp::{BinaryRequest, BinaryResponse};

use super::Client;
use crate::bhttp::{into_request, read_response};
use crate::error::Error;

/// How many interim responses [`Client::send_binary`] keeps.
const MAX_INFORMATIONAL: usize = 32;

impl Client {
    /// Sends a binary request, such as a decoded `message/bhttp` one, and
    /// returns the response in binary form, for encoding.
    ///
    /// The request is readied with [`crate::bhttp::into_request`]: it
    /// needs an `http` scheme and an authority (from the control data or
    /// a single `Host` field), and a `Content-Length` that matches its
    /// content. It is then sent as [`request`](Self::request) sends
    /// requests, with this client's redirect, authentication, cache and
    /// cookie settings, so a gateway that relays the requests of several
    /// parties should use a client with no authenticator or cookie jar
    /// (the parties' credentials and cookies would mix). The response's
    /// content is read whole, failing with `ErrorKind::BodyTooLarge`
    /// beyond `limit` bytes, and its interim
    /// (1xx) responses are kept up to the first 32, in order (§3.5.1).
    pub async fn send_binary(
        &self,
        request: BinaryRequest,
        limit: usize,
    ) -> Result<BinaryResponse, Error> {
        let request = into_request(request)?;
        let interim = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&interim);
        let response = self
            .request_with_informational(request, move |head| {
                if let Ok(mut heads) = sink.lock()
                    && heads.len() < MAX_INFORMATIONAL
                {
                    heads.push(head);
                }
            })
            .await?;
        let mut binary = read_response(response, limit).await?;
        if let Ok(mut heads) = interim.lock() {
            binary.informational = std::mem::take(&mut *heads);
        }
        Ok(binary)
    }
}
