//! Versioning (RFC 3253) on [`DavClient`]: version control, checkout and
//! checkin, labels, updates and the version reports.

use whitetext_core::webdav::xml::{self, Name};
use whitetext_core::webdav::{Depth, IfHeader, MultiStatus};
use whitetext_core::webdav_versioning::{
    Checkin, Checkout, LabelRequest, LocateByHistory, OptionsRequest, OptionsResponse, Update,
    VersionControl, VersionTree, label_value, parse_label,
};

use super::{DavClient, DavError, header_value, if_headers, location};
use crate::{HeaderMap, HeaderName, HeaderValue, Method};

impl DavClient {
    /// A client whose requests select the version with `label` (RFC
    /// 3253 §8.3): its `PROPFIND`, `COPY`, `CHECKOUT` and `LABEL` requests
    /// carry the `Label` field and apply to the version of the
    /// version-controlled resource that has the label (§8.2, §8.6–§8.8),
    /// instead of the resource itself. RFC 3253 defines the field for no
    /// other method, and a server would apply them to the resource
    /// itself, so the client refuses them with [`DavError::Invalid`]
    /// rather than send them; `UPDATE` names a label in its body instead
    /// (§8.9). Fails if the label is empty or has control characters.
    pub fn labeled(mut self, label: &str) -> Result<Self, DavError> {
        let value = label_value(label);
        if parse_label(value.as_bytes()).is_err() {
            return Err(DavError::Invalid("label"));
        }
        self.label = Some(header_value(value)?);
        Ok(self)
    }

    /// `VERSION-CONTROL` (RFC 3253 §3.5): puts the resource at `uri`
    /// under version control. `request` names an existing version to
    /// create a version-controlled resource from in a workspace (§6.7),
    /// which answers 201 (Created).
    pub async fn version_control(
        &self,
        uri: &str,
        request: Option<&VersionControl>,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        let body = request.map(VersionControl::to_element);
        let response = self
            .send(Method::VERSION_CONTROL, uri, if_headers(condition)?, body)
            .await?;
        self.expect(response, &[200, 201]).await.map(drop)
    }

    /// `CHECKOUT` (RFC 3253 §4.3): checks out the version-controlled
    /// resource at `uri`, or a version into a new working resource
    /// (§9.3), whose URI the server returns with 201 (Created) in
    /// `Location`: `Some` with it, resolved against `uri`, or `None` for
    /// a checkout in place (200).
    pub async fn checkout(
        &self,
        uri: &str,
        request: Option<&Checkout>,
        condition: Option<&IfHeader>,
    ) -> Result<Option<String>, DavError> {
        // RFC 3253 §8.8: `DAV:must-not-have-label-and-apply-to-version`.
        if self.label.is_some() && request.is_some_and(|r| r.apply_to_version) {
            return Err(DavError::Invalid("Label with DAV:apply-to-version"));
        }
        let body = request.map(Checkout::to_element);
        let response = self
            .send(Method::CHECKOUT, uri, if_headers(condition)?, body)
            .await?;
        let response = self.expect(response, &[200, 201]).await?;
        if response.status().as_u16() == 201 {
            return location(&response, uri).map(Some);
        }
        Ok(None)
    }

    /// `CHECKIN` (RFC 3253 §4.4): checks in the resource at `uri` and
    /// returns the URI of the new version, from the `Location` field of
    /// the 201 (Created) answer, resolved against `uri`.
    pub async fn checkin(
        &self,
        uri: &str,
        request: Option<&Checkin>,
        condition: Option<&IfHeader>,
    ) -> Result<String, DavError> {
        let body = request.map(Checkin::to_element);
        let response = self
            .send(Method::CHECKIN, uri, if_headers(condition)?, body)
            .await?;
        let response = self.expect(response, &[201]).await?;
        location(&response, uri)
    }

    /// `UNCHECKOUT` (RFC 3253 §4.5): cancels the checkout of the resource
    /// at `uri`, which returns to its checked-out version.
    pub async fn uncheckout(
        &self,
        uri: &str,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        let response = self
            .send(Method::UNCHECKOUT, uri, if_headers(condition)?, None)
            .await?;
        self.expect(response, &[200, 204]).await.map(drop)
    }

    /// `UPDATE` (RFC 3253 §7.1): changes the checked-in version of the
    /// resource at `uri`; the 207 (Multi-Status) answer lists the
    /// resources updated, with the properties `request` asks for.
    pub async fn update(
        &self,
        uri: &str,
        request: &Update,
        condition: Option<&IfHeader>,
    ) -> Result<MultiStatus, DavError> {
        let response = self
            .send(
                Method::UPDATE,
                uri,
                if_headers(condition)?,
                Some(request.to_element()),
            )
            .await?;
        self.multistatus(response).await
    }

    /// `LABEL` (RFC 3253 §8.2): adds, sets or removes a label of the
    /// version at `uri`, or of the checked-in versions of the resources
    /// `depth` covers below a collection (a 207 answer for failures,
    /// [`DavError::Partial`]).
    pub async fn label(
        &self,
        uri: &str,
        request: &LabelRequest,
        depth: Option<Depth>,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        let mut headers = if_headers(condition)?;
        if let Some(depth) = depth {
            headers.insert(HeaderName::DEPTH, HeaderValue::from_static(depth.as_str()));
        }
        let response = self
            .send(Method::LABEL, uri, headers, Some(request.to_element()))
            .await?;
        self.expect(response, &[200, 204]).await.map(drop)
    }

    /// The `DAV:version-tree` report (RFC 3253 §3.7): properties of every
    /// version in the history of the version or version-controlled
    /// resource at `uri`.
    pub async fn version_tree(
        &self,
        uri: &str,
        request: &VersionTree,
        depth: Option<Depth>,
    ) -> Result<MultiStatus, DavError> {
        self.report(uri, depth, &request.to_element()).await
    }

    /// The `DAV:locate-by-history` report (RFC 3253 §5.4): the members of
    /// the collection at `uri` that are version-controlled resources of
    /// the given version histories.
    pub async fn locate_by_history(
        &self,
        uri: &str,
        request: &LocateByHistory,
        depth: Option<Depth>,
    ) -> Result<MultiStatus, DavError> {
        self.report(uri, depth, &request.to_element()).await
    }

    /// `OPTIONS` with a `DAV:options` body (RFC 3253 §5.5, §6.4, §13.7):
    /// the collections of version histories, workspaces or activities
    /// that `request` asks for. An answer without a
    /// `DAV:options-response` body, such as an empty or HTML one, gives
    /// an empty response.
    pub async fn versioning_options(
        &self,
        uri: &str,
        request: &OptionsRequest,
    ) -> Result<OptionsResponse, DavError> {
        let response = self
            .send(
                Method::OPTIONS,
                uri,
                HeaderMap::new(),
                Some(request.to_element()),
            )
            .await?;
        let response = self.expect(response, &[200, 204]).await?;
        let body = self.read(response).await?;
        let is_answer = xml::parse(&body, &self.limits)
            .is_ok_and(|root| root.name == Name::dav("options-response"));
        if !is_answer {
            return Ok(OptionsResponse::default());
        }
        Ok(OptionsResponse::parse(&body, &self.limits)?)
    }
}

/// `headers` with the `Label` field `label`, if any and if the request
/// does not set the field itself; fails for a method that RFC 3253 does
/// not define the field for.
pub(super) fn label(
    mut headers: HeaderMap,
    label: Option<&HeaderValue>,
    method: &Method,
) -> Result<HeaderMap, DavError> {
    let Some(label) = label else {
        return Ok(headers);
    };
    let defined = [
        Method::GET,
        Method::HEAD,
        Method::PROPFIND,
        Method::COPY,
        Method::CHECKOUT,
        Method::LABEL,
    ];
    if !defined.contains(method) {
        return Err(DavError::Invalid("method on a labeled client"));
    }
    if headers.get(HeaderName::LABEL).is_none() {
        headers.insert(HeaderName::LABEL, label.clone());
    }
    Ok(headers)
}
