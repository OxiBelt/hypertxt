//! The `Prefer` field in WebDAV (RFC 8144) on [`DavClient`]: minimal
//! `PROPFIND`, `REPORT` and `PROPPATCH` answers and `depth-noroot`.

use whitetext_core::webdav::xml::Element;
use whitetext_core::webdav::{Depth, IfHeader, MultiStatus, PropFind, PropPatch};
use whitetext_core::webdav_prefer::minimize;

use super::report::depth_headers;
use super::{DavClient, DavError, if_headers, proppatch_answer};
use crate::{HeaderMap, HeaderName, HeaderValue, Method};

/// `Prefer: return=minimal` (RFC 7240 §4.2).
const MINIMAL: HeaderValue = HeaderValue::from_static("return=minimal");
/// `return=minimal` and `depth-noroot` (RFC 8144 §4).
const MINIMAL_NOROOT: HeaderValue = HeaderValue::from_static("return=minimal, depth-noroot");

impl DavClient {
    /// `PROPFIND` that prefers a minimal answer (RFC 8144 §2.1): without
    /// the properties the server did not find. The answer is minimized
    /// here as well ([`minimize`]), so it is the same whether the server
    /// applied the preference or not.
    ///
    /// With `noroot` and a `depth` of 1 or infinity, the request also
    /// prefers `depth-noroot` (§4): the answer without the collection at
    /// `uri` itself. A server may ignore that preference, and the client
    /// cannot tell the collection's response apart in general, since
    /// servers write `href`s in different forms; callers that need to
    /// skip it compare the `href`s themselves.
    pub async fn propfind_minimal(
        &self,
        uri: &str,
        depth: Depth,
        request: &PropFind,
        noroot: bool,
    ) -> Result<MultiStatus, DavError> {
        let mut headers = prefer_headers(noroot && depth != Depth::Zero);
        headers.insert(HeaderName::DEPTH, HeaderValue::from_static(depth.as_str()));
        let response = self
            .send(Method::PROPFIND, uri, headers, Some(request.to_element()))
            .await?;
        let mut answer = self.multistatus(response).await?;
        minimize(&mut answer);
        Ok(answer)
    }

    /// `REPORT` that prefers a minimal 207 (Multi-Status) answer (RFC
    /// 8144 §2.1), minimized here as well: see
    /// [`DavClient::propfind_minimal`] and [`DavClient::report`].
    pub async fn report_minimal(
        &self,
        uri: &str,
        depth: Option<Depth>,
        report: &Element,
    ) -> Result<MultiStatus, DavError> {
        let mut headers = depth_headers(depth);
        headers.insert(HeaderName::PREFER, MINIMAL);
        let response = self
            .send(Method::REPORT, uri, headers, Some(report.clone()))
            .await?;
        let mut answer = self.multistatus(response).await?;
        minimize(&mut answer);
        Ok(answer)
    }

    /// `PROPPATCH` that prefers a minimal answer (RFC 8144 §2.2): when
    /// every instruction succeeds the server may answer 204 (No Content)
    /// or 200 (OK), whatever the body, instead of 207 (Multi-Status).
    /// Each success is `Ok`; a property
    /// that fails makes them all fail, and the 207 answer becomes
    /// [`DavError::Partial`], as with [`DavClient::proppatch`].
    pub async fn proppatch_minimal(
        &self,
        uri: &str,
        instructions: &[PropPatch],
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        let mut headers = if_headers(condition)?;
        headers.insert(HeaderName::PREFER, MINIMAL);
        let body = PropPatch::to_element(instructions);
        let response = self
            .send(Method::PROPPATCH, uri, headers, Some(body))
            .await?;
        if matches!(response.status().as_u16(), 200 | 204) {
            return Ok(());
        }
        let answer = self.multistatus(response).await?;
        proppatch_answer(answer).map(drop)
    }
}

/// The `Prefer` field for a minimal answer, with `depth-noroot` if
/// `noroot`.
fn prefer_headers(noroot: bool) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::PREFER,
        if noroot { MINIMAL_NOROOT } else { MINIMAL },
    );
    headers
}
