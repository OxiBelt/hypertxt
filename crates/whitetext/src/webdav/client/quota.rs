//! Quota and size properties (RFC 4331) on [`DavClient`].

use whitetext_core::webdav_quota::{QUOTA_AVAILABLE_BYTES, QUOTA_USED_BYTES, Quota, parse_bytes};

use super::{DavClient, DavError};

impl DavClient {
    /// The quota of the resource at `uri` (RFC 4331): its
    /// `DAV:quota-used-bytes` and, if the server reports a limit,
    /// `DAV:quota-available-bytes`. `None` if the server does not report
    /// the octets used, as servers without quotas do; RFC 4331 requires
    /// the properties on collections only.
    pub async fn quota(&self, uri: &str) -> Result<Option<Quota>, DavError> {
        let names = [QUOTA_AVAILABLE_BYTES, QUOTA_USED_BYTES];
        let properties = self.properties(uri, &names).await?;
        let find = |name| properties.iter().find(|p| p.name == name);
        let Some(used) = find(QUOTA_USED_BYTES) else {
            return Ok(None);
        };
        let available = match find(QUOTA_AVAILABLE_BYTES) {
            Some(element) => Some(parse_bytes(element)?),
            None => None,
        };
        Ok(Some(Quota {
            available,
            used: parse_bytes(used)?,
        }))
    }
}
