//! 103 (Early Hints, RFC 8297) in both directions.
//!
//! The server answers [`PATH`] with a 103 carrying [`LINK`] before its
//! final response; the `hints <protocol> <url>` command prints each
//! interim response it gets as `<status> <Link fields, comma-separated>`,
//! one per line, before the output of `client`.

use std::sync::{Arc, Mutex};

use whitetext::client::Client;
use whitetext::server::Informational;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, RequestHead, Response, ResponseHead,
    StatusCode, Uri,
};

/// The path the server sends Early Hints for.
pub(crate) const PATH: &str = "/hints";

/// The `Link` field of the hints (RFC 8288).
pub(crate) const LINK: &str = "</style.css>; rel=preload; as=style";

const LINK_FIELD: HeaderName = HeaderName::from_static("link");

/// Sends the hints for `request` if it is for [`PATH`]. A client that
/// speaks HTTP/1.0 gets none (RFC 9110 §15.2): the server leaves them out.
pub(crate) async fn send(request: &Request<Body>) {
    let path = request.head.path.as_ref().map(|path| path.as_str());
    if path != Some(PATH) {
        return;
    }
    let Some(informational) = Informational::for_request(request) else {
        return;
    };
    let mut hints = ResponseHead::new(StatusCode::EARLY_HINTS);
    hints
        .headers
        .append(LINK_FIELD, HeaderValue::from_static(LINK));
    if let Err(error) = informational.send(hints).await {
        eprintln!("cannot send Early Hints: {error}");
    }
}

/// The interim responses a request got, in the format of the `hints`
/// command.
#[derive(Clone, Debug, Default)]
pub(crate) struct Received(Arc<Mutex<Vec<String>>>);

impl Received {
    fn push(&self, head: &ResponseHead) {
        let links: Vec<_> = head
            .headers
            .get_all(LINK_FIELD)
            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
            .collect();
        let line = format!("{} {}", head.status.as_u16(), links.join(", "));
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line);
    }

    /// The lines, each with its newline.
    pub(crate) fn lines(&self) -> String {
        let lines = self.0.lock().unwrap_or_else(|e| e.into_inner());
        lines.iter().map(|line| format!("{line}\n")).collect()
    }
}

/// `GET url`, recording the interim responses in `received`.
pub(crate) async fn get(
    client: &Client,
    url: &str,
    received: &Received,
) -> Result<Response<Body>, String> {
    let uri = Uri::from_bytes(url.as_bytes()).map_err(|_| format!("invalid URL `{url}`"))?;
    let head = RequestHead::from_uri(Method::GET, uri);
    let sink = received.clone();
    client
        .request_with_informational(Request::new(head, Body::empty()), move |head| {
            sink.push(&head);
        })
        .await
        .map_err(|error| format!("request failed: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_name_the_status_and_links() {
        let received = Received::default();
        let mut head = ResponseHead::new(StatusCode::EARLY_HINTS);
        head.headers
            .append(LINK_FIELD, HeaderValue::from_static(LINK));
        head.headers
            .append(LINK_FIELD, HeaderValue::from_static("</a.js>; rel=preload"));
        received.push(&head);
        assert_eq!(
            received.lines(),
            format!("103 {LINK}, </a.js>; rel=preload\n")
        );
    }
}
