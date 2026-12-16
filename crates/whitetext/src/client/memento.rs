//! Time-based access with Memento (RFC 7089).

use whitetext_core::date::HttpDate;
use whitetext_core::memento::{Links, ask};
use whitetext_core::uri::Reference;
use whitetext_core::{HeaderName, Method, Request, RequestHead, Response, Scheme, StatusCode, Uri};

use super::Client;
use crate::body::Body;
use crate::error::{Error, ErrorKind};

/// The most requests [`Client::get_memento`] sends: the Original
/// Resource, its TimeGate and the Memento, with room for a redirect
/// between them.
pub const MAX_MEMENTO_REQUESTS: usize = 5;

/// The answer to [`Client::get_memento`].
#[derive(Debug)]
pub struct MementoResponse {
    /// The last response.
    pub response: Response<Body>,
    /// The URI the last request was sent to: the Memento's, when
    /// [`links`](Self::links) has a datetime.
    pub uri: Uri,
    /// The Memento information of the last response: its
    /// `Memento-Datetime`, which only a Memento has, and its links to the
    /// Original Resource, TimeGates, TimeMaps and other Mementos, as sent
    /// (relative to [`uri`](Self::uri)).
    pub links: Links,
}

impl MementoResponse {
    /// Whether the response is a Memento: it has a valid
    /// `Memento-Datetime`.
    pub fn is_memento(&self) -> bool {
        self.links.datetime.is_some()
    }
}

/// The URI of `reference` resolved against `base`, if the client can send
/// a request to it: an `http` URI (`https` waits for TLS).
fn next_target(reference: &[u8], base: &Uri) -> Option<Uri> {
    let reference = Reference::parse_lenient(reference).ok()?;
    let resolved = reference.resolve(&Reference::from(base)).ok()?;
    let uri = resolved.to_uri().ok()?;
    (uri.scheme() == Some(&Scheme::HTTP)).then_some(uri)
}

impl Client {
    /// Gets the state of the resource at `uri` at `datetime` (RFC 7089
    /// §4): sends a `GET` with `Accept-Datetime` and follows the way to
    /// the Memento, up to [`MAX_MEMENTO_REQUESTS`] requests:
    ///
    /// - a response with `Memento-Datetime` is the Memento, the answer;
    /// - a redirect (`301`, `302`, `303`, `307` or `308`, such as a
    ///   TimeGate's `302`) is followed to its `Location`, with
    ///   `Accept-Datetime` again;
    /// - another response that links to a TimeGate, such as an Original
    ///   Resource's (§4.1), is followed to the first TimeGate once.
    ///
    /// Other responses, a target the client cannot reach (one that is not
    /// an `http` URI), and the last allowed request end the way, with
    /// that response: [`MementoResponse::is_memento`] tells whether it
    /// reached a Memento. With
    /// [`Builder::follow_redirects`](super::Builder::follow_redirects),
    /// each of these requests may also follow redirects on its own, so
    /// the bound counts the requests made here, not those redirects.
    /// Every request has an empty body and is a `GET`, also after a `301`
    /// or `302`. The way can lead to other origins (archives usually
    /// are); the client sends them only `Accept-Datetime` and what it adds
    /// to every request.
    pub async fn get_memento(
        &self,
        uri: &str,
        datetime: HttpDate,
    ) -> Result<MementoResponse, Error> {
        let mut target = Uri::from_bytes(uri.as_bytes()).map_err(|_| ErrorKind::InvalidUri)?;
        let mut followed_timegate = false;
        let mut sent = 0;
        loop {
            let mut head = RequestHead::from_uri(Method::GET, target.clone());
            ask(&mut head.headers, datetime);
            let response = self.request(Request::new(head, Body::empty())).await?;
            sent += 1;
            let links = Links::from_headers(response.headers());
            let next = if links.datetime.is_some() || sent >= MAX_MEMENTO_REQUESTS {
                None
            } else if is_followed_redirect(response.status()) {
                response
                    .headers()
                    .get(HeaderName::LOCATION)
                    .and_then(|location| next_target(location.as_bytes(), &target))
            } else if !followed_timegate && let Some(timegate) = links.timegates.first() {
                followed_timegate = true;
                next_target(timegate.as_bytes(), &target)
            } else {
                None
            };
            match next {
                Some(next) => target = next,
                None => {
                    return Ok(MementoResponse {
                        response,
                        uri: target,
                        links,
                    });
                }
            }
        }
    }
}

fn is_followed_redirect(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}
