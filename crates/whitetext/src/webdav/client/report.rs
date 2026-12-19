//! `REPORT` (RFC 3253 §3.6) on [`DavClient`]: any report, the
//! `DAV:expand-property` report and `DAV:supported-report-set`.

use whitetext_core::webdav::report::{ExpandProperty, SUPPORTED_REPORT_SET, SupportedReportSet};
use whitetext_core::webdav::xml::Element;
use whitetext_core::webdav::{Depth, MultiStatus};

use super::{DavClient, DavError};
use crate::{HeaderMap, HeaderName, HeaderValue, Method};

impl DavClient {
    /// `REPORT` (RFC 3253 §3.6) with the request body `report`, whose root
    /// element names the report, answered with 207 (Multi-Status), as
    /// most reports are. `depth` is the `Depth` field: `None` sends none,
    /// which the server takes as `Depth: 0`. A resource that does not
    /// support the report answers 403 (Forbidden) or 409 (Conflict) with
    /// the `DAV:supported-report` precondition
    /// ([`SUPPORTED_REPORT`](whitetext_core::webdav::report::SUPPORTED_REPORT)),
    /// which becomes [`DavError::Status`].
    pub async fn report(
        &self,
        uri: &str,
        depth: Option<Depth>,
        report: &Element,
    ) -> Result<MultiStatus, DavError> {
        let response = self
            .send(
                Method::REPORT,
                uri,
                depth_headers(depth),
                Some(report.clone()),
            )
            .await?;
        self.multistatus(response).await
    }

    /// `REPORT` for a report answered with 200 (OK) and a body of its
    /// own instead of a 207 (Multi-Status) one, such as a report of
    /// another extension that returns a document: the body, read up to
    /// the client's limit.
    pub async fn report_document(
        &self,
        uri: &str,
        depth: Option<Depth>,
        report: &Element,
    ) -> Result<Vec<u8>, DavError> {
        let response = self
            .send(
                Method::REPORT,
                uri,
                depth_headers(depth),
                Some(report.clone()),
            )
            .await?;
        let response = self.expect(response, &[200]).await?;
        self.read(response).await
    }

    /// The `DAV:expand-property` report (RFC 3253 §3.8): the properties
    /// `request` names, with the resources their `DAV:href` values name
    /// replaced by the responses for them.
    pub async fn expand_property(
        &self,
        uri: &str,
        depth: Option<Depth>,
        request: &ExpandProperty,
    ) -> Result<MultiStatus, DavError> {
        self.report(uri, depth, &request.to_element()).await
    }

    /// The reports the resource at `uri` supports, from its
    /// `DAV:supported-report-set` property (RFC 3253 §3.1.5); empty if
    /// the server does not report the property.
    pub async fn supported_reports(&self, uri: &str) -> Result<SupportedReportSet, DavError> {
        let properties = self.properties(uri, &[SUPPORTED_REPORT_SET]).await?;
        match properties.iter().find(|p| p.name == SUPPORTED_REPORT_SET) {
            Some(element) => Ok(SupportedReportSet::from_element(element)?),
            None => Ok(SupportedReportSet::default()),
        }
    }
}

/// The `Depth` field of a request, if any.
pub(super) fn depth_headers(depth: Option<Depth>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(depth) = depth {
        headers.insert(HeaderName::DEPTH, HeaderValue::from_static(depth.as_str()));
    }
    headers
}
