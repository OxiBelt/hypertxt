//! CardDAV (RFC 6352) on [`DavClient`]: the reports and the address book
//! home set.
//!
//! Address books are created with the extended `MKCOL` of RFC 5689 (RFC
//! 6352 §6.3.1), which sets their `DAV:resourcetype`; a plain `MKCOL`
//! makes a collection that is not an address book, and `PROPPATCH`
//! is not meant to set the resource type (RFC 4918 §15.9), so creation is
//! left to the extended `MKCOL`.

use whitetext_core::carddav::property::{ADDRESSBOOK_HOME_SET, addressbook_home_set};
use whitetext_core::carddav::{AddressbookMultiget, AddressbookQuery};
use whitetext_core::webdav::{Depth, MultiStatus};

use super::{DavClient, DavError};

impl DavClient {
    /// The `CARDDAV:addressbook-query` report (RFC 6352 §8.6) on `uri`:
    /// the address object resources within `depth` that match the
    /// filter, with the properties the request names. Each response
    /// holds its address data, if asked for, in `CARDDAV:address-data`,
    /// which
    /// [`AddressData::from_propstat`](whitetext_core::carddav::AddressData::from_propstat)
    /// reads.
    ///
    /// A server that returns fewer matches than it found, as for the
    /// limit of the request, adds a 507 (Insufficient Storage) response
    /// for `uri` with the
    /// [`NUMBER_OF_MATCHES_WITHIN_LIMITS`](whitetext_core::carddav::condition::NUMBER_OF_MATCHES_WITHIN_LIMITS)
    /// condition (§8.6.2); filters it does not support are refused with
    /// 403 (Forbidden) and
    /// [`SUPPORTED_FILTER`](whitetext_core::carddav::condition::SUPPORTED_FILTER).
    pub async fn addressbook_query(
        &self,
        uri: &str,
        depth: Depth,
        request: &AddressbookQuery,
    ) -> Result<MultiStatus, DavError> {
        let body = self
            .report_body(uri, Some(depth), request.to_element())
            .await?;
        Ok(MultiStatus::parse(&body, self.limits())?)
    }

    /// The `CARDDAV:addressbook-multiget` report (RFC 6352 §8.7) on
    /// `uri`: the properties and address data of the resources that
    /// `request` lists, at least one ([`DavError::Invalid`] otherwise),
    /// in one response each; those that fail have their status, such as
    /// 404 (Not Found). The report is sent with `Depth: 0`, as §8.7
    /// requires.
    pub async fn addressbook_multiget(
        &self,
        uri: &str,
        request: &AddressbookMultiget,
    ) -> Result<MultiStatus, DavError> {
        if request.hrefs.is_empty() {
            return Err(DavError::Invalid("href"));
        }
        let body = self
            .report_body(uri, Some(Depth::Zero), request.to_element())
            .await?;
        Ok(MultiStatus::parse(&body, self.limits())?)
    }

    /// The URLs of the collections that hold the address books of the
    /// principal `uri`: its `CARDDAV:addressbook-home-set` (RFC 6352
    /// §7.1.1), as the server wrote them; empty when it has none.
    pub async fn addressbook_home_set(&self, uri: &str) -> Result<Vec<String>, DavError> {
        match self.own_property(uri, &ADDRESSBOOK_HOME_SET).await? {
            Some(property) => Ok(addressbook_home_set(&property)?),
            None => Ok(Vec::new()),
        }
    }
}
