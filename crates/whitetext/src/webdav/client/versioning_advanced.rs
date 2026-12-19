//! The advanced versioning packages (RFC 3253 §10–§14) on [`DavClient`]:
//! workspaces, activities, merges, baselines and their reports.

use whitetext_core::webdav::xml::{Element, Name};
use whitetext_core::webdav::{IfHeader, MultiStatus};
use whitetext_core::webdav_versioning::{
    BaselineControl, CompareBaselineReport, Merge, MergePreviewReport, compare_baseline,
    latest_activity_version, merge_preview, parse_latest_activity_version_report,
};

use super::{DavClient, DavError, if_headers};
use crate::Method;

impl DavClient {
    /// `MKWORKSPACE` (RFC 3253 §6.3): creates a workspace at `uri`.
    /// `body`, if given, is a `DAV:mkworkspace` element, whose content
    /// RFC 3253 leaves to extensions.
    pub async fn mkworkspace(
        &self,
        uri: &str,
        body: Option<&Element>,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        self.create(Method::MKWORKSPACE, "mkworkspace", uri, body, condition)
            .await
    }

    /// `MKACTIVITY` (RFC 3253 §13.5): creates an activity at `uri`.
    /// `body`, if given, is a `DAV:mkactivity` element.
    pub async fn mkactivity(
        &self,
        uri: &str,
        body: Option<&Element>,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        self.create(Method::MKACTIVITY, "mkactivity", uri, body, condition)
            .await
    }

    /// `MERGE` (RFC 3253 §11.2): merges the sources of `request` into the
    /// resource at `uri`. The 207 (Multi-Status) answer lists the
    /// resources the merge changed, with the properties `request` asks
    /// for, and those it left checked out with merge conflicts in their
    /// `DAV:merge-set`.
    pub async fn merge(
        &self,
        uri: &str,
        request: &Merge,
        condition: Option<&IfHeader>,
    ) -> Result<MultiStatus, DavError> {
        if request.sources.is_empty() {
            return Err(DavError::Invalid("MERGE without a source"));
        }
        let response = self
            .send(
                Method::MERGE,
                uri,
                if_headers(condition)?,
                Some(request.to_element()),
            )
            .await?;
        self.multistatus(response).await
    }

    /// `BASELINE-CONTROL` (RFC 3253 §12.6): puts the collection at `uri`
    /// under baseline control, from `request.baseline` if given.
    pub async fn baseline_control(
        &self,
        uri: &str,
        request: &BaselineControl,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        let response = self
            .send(
                Method::BASELINE_CONTROL,
                uri,
                if_headers(condition)?,
                Some(request.to_element()),
            )
            .await?;
        self.expect(response, &[200, 201, 204]).await.map(drop)
    }

    /// The `DAV:merge-preview` report (RFC 3253 §11.3): what a `MERGE` of
    /// `source` into the resource at `uri` would update, conflict with or
    /// ignore.
    pub async fn merge_preview(
        &self,
        uri: &str,
        source: &str,
    ) -> Result<MergePreviewReport, DavError> {
        let body = self
            .report_document(uri, None, &merge_preview(source))
            .await?;
        Ok(MergePreviewReport::parse(&body, &self.limits)?)
    }

    /// The `DAV:compare-baseline` report (RFC 3253 §12.7): the versions
    /// added, deleted or changed between the baseline at `uri` and
    /// `baseline`.
    pub async fn compare_baseline(
        &self,
        uri: &str,
        baseline: &str,
    ) -> Result<CompareBaselineReport, DavError> {
        let body = self
            .report_document(uri, None, &compare_baseline(baseline))
            .await?;
        Ok(CompareBaselineReport::parse(&body, &self.limits)?)
    }

    /// The `DAV:latest-activity-version` report (RFC 3253 §13.6): the
    /// latest version of the version history at `uri` that `activity`
    /// selects.
    pub async fn latest_activity_version(
        &self,
        uri: &str,
        activity: &str,
    ) -> Result<String, DavError> {
        let body = self
            .report_document(uri, None, &latest_activity_version(activity))
            .await?;
        Ok(parse_latest_activity_version_report(&body, &self.limits)?)
    }

    /// Sends `method`, which creates a resource at `uri` with an optional
    /// body under the root `DAV:<root>`; success is 201 (Created).
    async fn create(
        &self,
        method: Method,
        root: &'static str,
        uri: &str,
        body: Option<&Element>,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        if let Some(body) = body
            && body.name != Name::dav(root)
        {
            return Err(DavError::Invalid("request body root"));
        }
        let response = self
            .send(method, uri, if_headers(condition)?, body.cloned())
            .await?;
        self.expect(response, &[201]).await.map(drop)
    }
}
