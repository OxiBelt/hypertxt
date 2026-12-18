//! Collection synchronization (RFC 6578) on [`DavClient`].

use whitetext_core::webdav::Depth;
use whitetext_core::webdav_sync::{SyncCollection, SyncResponse};

use super::{DavClient, DavError};

impl DavClient {
    /// The `DAV:sync-collection` report (RFC 6578 §3.2) on the collection
    /// `uri`: the members that changed since `request.sync_token`, or all
    /// of them for an initial synchronization, with the properties the
    /// request names, and the token to send next time.
    ///
    /// The report is sent with `Depth: 0`, as §3.2 requires, so
    /// `request.level` must be given (the `Depth` fallback of Appendix A
    /// is for servers): [`DavError::Invalid`] without it, and for a
    /// limit of 0, which `DAV:nresults` cannot hold.
    ///
    /// A server that cannot answer from the token refuses it with 403
    /// (Forbidden) and the
    /// [`VALID_SYNC_TOKEN`](whitetext_core::webdav_sync::VALID_SYNC_TOKEN)
    /// precondition, which comes back as [`DavError::Status`]: the client
    /// then synchronizes again from an empty token (§3.2). A server that
    /// cannot keep within the limit fails with 507 (Insufficient
    /// Storage) and the
    /// [`NUMBER_OF_MATCHES_WITHIN_LIMITS`](whitetext_core::webdav_sync::NUMBER_OF_MATCHES_WITHIN_LIMITS)
    /// condition, as [`DavError::Status`] too. A truncated result is a
    /// success: [`SyncResponse::truncated`] tells, and the client repeats
    /// the report with the new token for the rest (§3.6).
    ///
    /// ```no_run
    /// # async fn run() -> Result<(), whitetext::webdav::DavError> {
    /// use whitetext::webdav::{DavClient, property};
    /// use whitetext::webdav_sync::{SyncCollection, SyncLevel};
    ///
    /// let dav = DavClient::new(whitetext::client::Client::new());
    /// let mut request = SyncCollection {
    ///     sync_token: None,
    ///     level: Some(SyncLevel::One),
    ///     limit: None,
    ///     properties: vec![property::GETETAG],
    /// };
    /// loop {
    ///     let answer = dav
    ///         .sync_collection("http://example.com/cal/", &request)
    ///         .await?;
    ///     for response in &answer.multistatus.responses {
    ///         println!("{:?}", response.hrefs);
    ///     }
    ///     let truncated = answer.truncated();
    ///     request.sync_token = Some(answer.sync_token);
    ///     if !truncated {
    ///         break;
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn sync_collection(
        &self,
        uri: &str,
        request: &SyncCollection,
    ) -> Result<SyncResponse, DavError> {
        if request.level.is_none() {
            return Err(DavError::Invalid("sync level"));
        }
        if request.limit == Some(0) {
            return Err(DavError::Invalid("sync limit"));
        }
        let body = self
            .report_body(uri, Some(Depth::Zero), request.to_element())
            .await?;
        Ok(SyncResponse::parse(&body, self.limits())?)
    }
}
