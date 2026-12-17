//! Redirect reference resources (RFC 4437) on [`DavClient`].

use whitetext_core::webdav::IfHeader;
use whitetext_core::webdav_redirectref::{
    Lifetime, MkRedirectRef, REDIRECT_LIFETIME, REFTARGET, UpdateRedirectRef, is_legal_target,
    reftarget,
};

use super::{DavClient, DavError, if_headers};
use crate::{HeaderMap, HeaderName, HeaderValue, Method};

/// The target and lifetime of a redirect reference, from its properties
/// (RFC 4437 §13).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RedirectTarget {
    /// `DAV:reftarget` as stored: a URI or a relative reference to
    /// resolve against the URI of the reference
    /// ([`resolve_target`](whitetext_core::webdav_redirectref::resolve_target)).
    pub target: String,
    /// `DAV:redirect-lifetime`; temporary if not reported.
    pub lifetime: Lifetime,
}

/// `Apply-To-Redirect-Ref: T` (RFC 4437 §12.2).
const APPLY: HeaderValue = HeaderValue::from_static("T");

impl DavClient {
    /// A client whose requests apply to redirect references themselves
    /// rather than to their targets: every request carries
    /// `Apply-To-Redirect-Ref: T` (RFC 4437 §12.2). Without it, a server
    /// answers a request to a redirect reference with a redirection, 302
    /// (Found) or 301 (Moved Permanently), to its target (§5), so that
    /// `DELETE`, `MOVE`, `COPY`, `LOCK` or `PROPFIND` of a reference need
    /// this client. Servers without redirect references ignore the field.
    #[must_use]
    pub fn apply_to_redirect_refs(mut self) -> Self {
        self.apply_to_redirect_refs = true;
        self
    }

    /// `MKREDIRECTREF` (RFC 4437 §6): creates a redirect reference at
    /// `uri` to `request.target`, a URI or a relative reference resolved
    /// against `uri`, with the lifetime of the request (temporary, 302,
    /// if it names none). The target must be legal
    /// ([`is_legal_target`]): neither empty nor fragment-only.
    pub async fn mkredirectref(
        &self,
        uri: &str,
        request: &MkRedirectRef,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        if !is_legal_target(&request.target) {
            return Err(DavError::Invalid("redirect target"));
        }
        let response = self
            .send(
                Method::MKREDIRECTREF,
                uri,
                if_headers(condition)?,
                Some(request.to_element()),
            )
            .await?;
        self.expect(response, &[201]).await.map(drop)
    }

    /// `UPDATEREDIRECTREF` (RFC 4437 §7): changes the target, the
    /// lifetime or both of the redirect reference at `uri`.
    pub async fn update_redirectref(
        &self,
        uri: &str,
        request: &UpdateRedirectRef,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        if let Some(target) = &request.target
            && !is_legal_target(target)
        {
            return Err(DavError::Invalid("redirect target"));
        }
        let response = self
            .send(
                Method::UPDATEREDIRECTREF,
                uri,
                if_headers(condition)?,
                Some(request.to_element()),
            )
            .await?;
        self.expect(response, &[200, 204]).await.map(drop)
    }

    /// The target and lifetime of the redirect reference at `uri`, from
    /// its `DAV:reftarget` and `DAV:redirect-lifetime` properties (RFC
    /// 4437 §13), read with `Apply-To-Redirect-Ref: T`. `None` if `uri`
    /// is not a redirect reference.
    pub async fn redirect_target(&self, uri: &str) -> Result<Option<RedirectTarget>, DavError> {
        let mut headers = HeaderMap::new();
        headers.insert(HeaderName::APPLY_TO_REDIRECT_REF, APPLY);
        let names = [REFTARGET, REDIRECT_LIFETIME];
        let properties = self.found_properties(uri, &names, headers).await?;
        let Some(target) = properties.iter().find(|p| p.name == REFTARGET) else {
            return Ok(None);
        };
        let lifetime = match properties.iter().find(|p| p.name == REDIRECT_LIFETIME) {
            Some(element) => Lifetime::from_element(element)?,
            None => Lifetime::default(),
        };
        Ok(Some(RedirectTarget {
            target: reftarget(target)?,
            lifetime,
        }))
    }
}

/// `headers` with `Apply-To-Redirect-Ref: T` if `apply` and the request
/// does not set the field itself.
pub(super) fn apply(mut headers: HeaderMap, apply: bool) -> HeaderMap {
    if apply && headers.get(HeaderName::APPLY_TO_REDIRECT_REF).is_none() {
        headers.insert(HeaderName::APPLY_TO_REDIRECT_REF, APPLY);
    }
    headers
}
