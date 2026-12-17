//! Extended `MKCOL` (RFC 5689) on [`DavClient`].

use whitetext_core::webdav::xml::Name;
use whitetext_core::webdav::{Condition, IfHeader};
use whitetext_core::webdav_mkcol::{ExtendedMkcol, MKCOL, MKCOL_RESPONSE, MkcolResponse};

use super::{DavClient, DavError, if_headers};
use crate::Method;

impl DavClient {
    /// Extended `MKCOL` (RFC 5689 §3): creates a collection and sets the
    /// properties of `request` on it, its `DAV:resourcetype` among them,
    /// all or none. Servers that support it list `extended-mkcol` among
    /// the `DAV` compliance classes of `OPTIONS`
    /// ([`EXTENDED_MKCOL`](whitetext_core::webdav_mkcol::EXTENDED_MKCOL)).
    ///
    /// A refusal that says which properties failed, in a
    /// `DAV:mkcol-response` body, becomes [`DavError::Properties`]; any
    /// other one [`DavError::Status`], with the conditions of a
    /// `DAV:error` body such as `DAV:valid-resourcetype`.
    pub async fn mkcol_extended(
        &self,
        uri: &str,
        request: &ExtendedMkcol,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        self.create_with_properties(
            Method::MKCOL,
            uri,
            request,
            MKCOL,
            &MKCOL_RESPONSE,
            condition,
        )
        .await
    }

    /// Sends `method`, which creates a resource with the properties of
    /// `request` under the root `root`, such as `MKCOL` with `DAV:mkcol`
    /// or CalDAV's `MKCALENDAR`, whose refusals carry the propstats in a
    /// body under `response_root`. Success is 201 (Created).
    pub(crate) async fn create_with_properties(
        &self,
        method: Method,
        uri: &str,
        request: &ExtendedMkcol,
        root: Name,
        response_root: &Name,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        let body = request.to_element_as(root);
        let response = self
            .send(method, uri, if_headers(condition)?, Some(body))
            .await?;
        let status = response.status();
        match status.as_u16() {
            201 => return Ok(()),
            // Not an answer for these methods, but `expect` reads it.
            207 => return self.expect(response, &[]).await.map(drop),
            _ => {}
        }
        let Ok(body) = self.read(response).await else {
            return Err(DavError::Status {
                status,
                conditions: Vec::new(),
            });
        };
        if let Ok(answer) = MkcolResponse::parse_as(&body, &self.limits, response_root) {
            return Err(DavError::Properties {
                status,
                propstats: answer.propstats,
            });
        }
        let conditions = Condition::parse_error(&body, &self.limits).unwrap_or_default();
        Err(DavError::Status { status, conditions })
    }
}
