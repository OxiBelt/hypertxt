//! Asking for live content (RFC 8673).

use whitetext_core::range::live::{LIVE_LAST_BYTE_POS, is_live_response};
use whitetext_core::range::{ByteRanges, ContentRange};
use whitetext_core::{
    HeaderName, HeaderValue, Method, Request, RequestHead, Response, StatusCode, Uri,
};

use super::Client;
use crate::body::Body;
use crate::error::{Error, ErrorKind};

/// The answer to [`Client::get_live`].
#[derive(Debug)]
pub struct LiveResponse {
    /// The response; its body is the content from the requested
    /// position.
    pub response: Response<Body>,
    /// Whether the server sends the content as it is appended (it
    /// repeated the requested last position, RFC 8673 §2.2). Otherwise
    /// the body holds what the server had, or all of it for a `200`, and
    /// the client has to ask again for more.
    pub live: bool,
    /// The positions the body starts and is to end with, from
    /// `Content-Range`, for a `206`.
    pub content_range: Option<ContentRange>,
}

impl Client {
    /// Sends a `GET` for `uri` from the position `first` on, with
    /// `Range: bytes=first-9007199254740991` (RFC 8673 §2.2, §4), so that
    /// a server that serves live content sends what is appended later
    /// too. A shift buffer may start the content after `first` (§3.2):
    /// [`LiveResponse::content_range`] tells where it starts.
    pub async fn get_live(&self, uri: &str, first: u64) -> Result<LiveResponse, Error> {
        let uri = Uri::from_bytes(uri.as_bytes()).map_err(|_| ErrorKind::InvalidUri)?;
        let mut head = RequestHead::from_uri(Method::GET, uri);
        let ranges = ByteRanges::live_to(first, LIVE_LAST_BYTE_POS);
        let value = HeaderValue::from_bytes(ranges.to_string().as_bytes())
            .map_err(|_| ErrorKind::InvalidUri)?;
        head.headers.insert(HeaderName::RANGE, value);
        let response = self.request(Request::new(head, Body::empty())).await?;
        let content_range = (response.status() == StatusCode::PARTIAL_CONTENT)
            .then(|| response.headers().get(HeaderName::CONTENT_RANGE))
            .flatten()
            .and_then(|value| ContentRange::parse(value.as_bytes()).ok());
        let live = content_range
            .as_ref()
            .is_some_and(|content_range| is_live_response(&ranges, content_range));
        Ok(LiveResponse {
            response,
            live,
            content_range,
        })
    }
}
