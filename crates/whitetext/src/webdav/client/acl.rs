//! Access control (RFC 3744) on [`DavClient`]: the access control
//! properties, the `ACL` method and the reports of §9.

use whitetext_core::webdav::xml::{self, Element, Name};
use whitetext_core::webdav::{BodyError, Depth, IfHeader, MultiStatus};
use whitetext_core::webdav_acl::{
    ACL, Acl, AclPrincipalPropSet, CURRENT_USER_PRIVILEGE_SET, PRINCIPAL_COLLECTION_SET,
    PRINCIPAL_SEARCH_PROPERTY_SET, PrincipalMatch, PrincipalPropertySearch,
    PrincipalSearchPropertySet, SUPPORTED_PRIVILEGE_SET, SupportedPrivilegeSet, parse_href_set,
    parse_privileges,
};

use super::{DavClient, DavError, if_headers};
use crate::Method;

impl DavClient {
    /// The access control list of the resource at `uri`: its `DAV:acl`
    /// property (RFC 3744 §5.5), with the protected and inherited ACEs
    /// marked. `None` if the server does not report it, such as to a
    /// user without the `DAV:read-acl` privilege, which servers answer
    /// with 403 (Forbidden) for the property.
    pub async fn read_acl(&self, uri: &str) -> Result<Option<Acl>, DavError> {
        let properties = self.properties(uri, &[ACL]).await?;
        match properties.iter().find(|p| p.name == ACL) {
            Some(element) => Ok(Some(Acl::from_element(element)?)),
            None => Ok(None),
        }
    }

    /// `ACL` (RFC 3744 §8.1): replaces the access control list of the
    /// resource at `uri` with `acl`. The server keeps the protected and
    /// inherited ACEs: `acl` holds the others, and may repeat a
    /// protected or inherited ACE only as it stands. A refusal names the
    /// failed precondition, such as `DAV:no-ace-conflict` or
    /// `DAV:not-supported-privilege`, in [`DavError::Status`].
    pub async fn set_acl(
        &self,
        uri: &str,
        acl: &Acl,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        let response = self
            .send(
                Method::ACL,
                uri,
                if_headers(condition)?,
                Some(acl.to_element()),
            )
            .await?;
        self.expect(response, &[200, 204]).await.map(drop)
    }

    /// The privileges the resource at `uri` supports, from its
    /// `DAV:supported-privilege-set` property (RFC 3744 §5.3); `None` if
    /// the server does not report it.
    pub async fn supported_privileges(
        &self,
        uri: &str,
    ) -> Result<Option<SupportedPrivilegeSet>, DavError> {
        let properties = self.properties(uri, &[SUPPORTED_PRIVILEGE_SET]).await?;
        match properties
            .iter()
            .find(|p| p.name == SUPPORTED_PRIVILEGE_SET)
        {
            Some(element) => Ok(Some(SupportedPrivilegeSet::from_element(element)?)),
            None => Ok(None),
        }
    }

    /// The privileges the current user has on the resource at `uri`, from
    /// its `DAV:current-user-privilege-set` property (RFC 3744 §5.4);
    /// `None` if the server does not report it.
    pub async fn current_user_privileges(&self, uri: &str) -> Result<Option<Vec<Name>>, DavError> {
        let properties = self.properties(uri, &[CURRENT_USER_PRIVILEGE_SET]).await?;
        match properties
            .iter()
            .find(|p| p.name == CURRENT_USER_PRIVILEGE_SET)
        {
            Some(element) => Ok(Some(parse_privileges(element)?)),
            None => Ok(None),
        }
    }

    /// The collections that hold principals, from the
    /// `DAV:principal-collection-set` property of the resource at `uri`
    /// (RFC 3744 §5.8), as their `DAV:href`s; empty if the server does
    /// not report it.
    pub async fn principal_collections(&self, uri: &str) -> Result<Vec<String>, DavError> {
        let properties = self.properties(uri, &[PRINCIPAL_COLLECTION_SET]).await?;
        Ok(properties
            .iter()
            .find(|p| p.name == PRINCIPAL_COLLECTION_SET)
            .map(parse_href_set)
            .unwrap_or_default())
    }

    /// The `DAV:acl-principal-prop-set` report (RFC 3744 §9.2): properties
    /// of the principals in the ACL of the resource at `uri`.
    pub async fn acl_principal_prop_set(
        &self,
        uri: &str,
        request: &AclPrincipalPropSet,
    ) -> Result<MultiStatus, DavError> {
        self.report(uri, Some(Depth::Zero), &request.to_element())
            .await
    }

    /// The `DAV:principal-match` report (RFC 3744 §9.3): the members of
    /// the collection at `uri` that match the current user, or whose
    /// principal property does.
    pub async fn principal_match(
        &self,
        uri: &str,
        request: &PrincipalMatch,
    ) -> Result<MultiStatus, DavError> {
        self.report(uri, Some(Depth::Zero), &request.to_element())
            .await
    }

    /// The `DAV:principal-property-search` report (RFC 3744 §9.4): the
    /// principals in the collection at `uri` whose properties match. A
    /// server may stop at a limit and answer 507 (Insufficient Storage)
    /// for `uri` among the responses.
    pub async fn principal_property_search(
        &self,
        uri: &str,
        request: &PrincipalPropertySearch,
    ) -> Result<MultiStatus, DavError> {
        self.report(uri, Some(Depth::Zero), &request.to_element())
            .await
    }

    /// The `DAV:principal-search-property-set` report (RFC 3744 §9.5): the
    /// properties [`DavClient::principal_property_search`] can search in
    /// the collection at `uri`, from a 200 (OK) answer.
    pub async fn principal_search_property_set(
        &self,
        uri: &str,
    ) -> Result<PrincipalSearchPropertySet, DavError> {
        let request = Element::new(PRINCIPAL_SEARCH_PROPERTY_SET);
        let body = self
            .report_document(uri, Some(Depth::Zero), &request)
            .await?;
        let element = xml::parse(&body, &self.limits).map_err(BodyError::from)?;
        Ok(PrincipalSearchPropertySet::from_element(&element)?)
    }
}
