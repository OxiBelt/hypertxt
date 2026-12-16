//! Fetching well-known URIs (RFC 8615).

use whitetext_core::well_known::WellKnown;
use whitetext_core::{Method, Request, RequestHead, Response, Uri};

use super::Client;
use crate::body::Body;
use crate::error::{Error, ErrorKind};

impl Client {
    /// Sends a `GET` for the well-known URI `name` (RFC 8615) of `origin`,
    /// such as `http://example.com` (a path, if any, is ignored: well-known
    /// URIs are at the top of the path, §3). Fails with
    /// [`ErrorKind::InvalidUri`] for an invalid origin or a name that is
    /// not a `segment-nz`.
    pub async fn well_known(&self, origin: &str, name: &str) -> Result<Response<Body>, Error> {
        let name = WellKnown::new(name).map_err(|_| ErrorKind::InvalidUri)?;
        let origin = Uri::from_bytes(origin.as_bytes()).map_err(|_| ErrorKind::InvalidUri)?;
        let (Some(scheme), Some(authority), _) = origin.into_parts() else {
            return Err(ErrorKind::InvalidUri.into());
        };
        let uri = name
            .uri(scheme, authority)
            .map_err(|_| ErrorKind::InvalidUri)?;
        let head = RequestHead::from_uri(Method::GET, uri);
        self.request(Request::new(head, Body::empty())).await
    }
}
