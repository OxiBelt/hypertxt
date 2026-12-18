//! Discovery of a user's principal (RFC 5397) and the properties of one
//! resource, on [`DavClient`].
//!
//! The URLs come back as the server wrote them in `DAV:href`, often as
//! absolute paths: resolve them against the URI of the request (RFC 3986
//! §5) before using them, and do not follow one to another origin
//! without deciding to trust it, since the server chooses them.

use whitetext_core::webdav::xml::{Element, Name};
use whitetext_core::webdav::{Depth, Outcome, PropFind};

use super::{DavClient, DavError};

/// `DAV:current-user-principal` (RFC 5397 §3): the principal of the
/// authenticated user, as a `DAV:href`, or `DAV:unauthenticated`.
const CURRENT_USER_PRINCIPAL: Name = Name::dav("current-user-principal");

impl DavClient {
    /// The URL of the principal of the user the requests are sent as,
    /// from the `DAV:current-user-principal` property of `uri` (RFC 5397
    /// §3), as the server wrote it (often an absolute path); `None` when
    /// the server says the requests are unauthenticated or does not
    /// return the property.
    ///
    /// CalDAV and CardDAV clients start from it: the principal's
    /// properties name the user's calendar and address book homes.
    pub async fn current_user_principal(&self, uri: &str) -> Result<Option<String>, DavError> {
        let Some(property) = self.own_property(uri, &CURRENT_USER_PRINCIPAL).await? else {
            return Ok(None);
        };
        Ok(property.dav_child("href").map(href_text))
    }

    /// The value of the property `name` of `uri` itself: a `PROPFIND`
    /// with `Depth: 0` for it, and the element of the first response
    /// that returns it with a success status; `None` if none does (as
    /// with 404 (Not Found) for a property the resource lacks).
    pub(crate) async fn own_property(
        &self,
        uri: &str,
        name: &Name,
    ) -> Result<Option<Element>, DavError> {
        let answer = self
            .propfind(uri, Depth::Zero, &PropFind::Prop(vec![name.clone()]))
            .await?;
        for response in answer.responses {
            let Outcome::PropStat(propstats) = response.outcome else {
                continue;
            };
            for propstat in propstats {
                if !propstat.status.is_success() {
                    continue;
                }
                if let Some(found) = propstat.properties.into_iter().find(|p| p.name == *name) {
                    return Ok(Some(found));
                }
            }
        }
        Ok(None)
    }
}

/// The text of a `DAV:href` without the XML whitespace around it.
pub(crate) fn href_text(element: &Element) -> String {
    element
        .text()
        .trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
        .to_owned()
}
