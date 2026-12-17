//! `POST` to add collection members (RFC 5995) on [`DavClient`].

use whitetext_core::media_type::MediaType;
use whitetext_core::uri::Reference;
use whitetext_core::webdav_add_member::{ADD_MEMBER, add_member, encode_slug};

use super::{DavClient, DavError, header_value};
use crate::{Body, HeaderMap, HeaderName, Method};

impl DavClient {
    /// The Add-Member URI of the collection at `collection` (RFC 5995
    /// §3.2.1): its `DAV:add-member` property, resolved against
    /// `collection`. `None` if
    /// the server does not report one, as servers without RFC 5995 do.
    pub async fn add_member_uri(&self, collection: &str) -> Result<Option<String>, DavError> {
        let properties = self.properties(collection, &[ADD_MEMBER]).await?;
        let Some(element) = properties.iter().find(|p| p.name == ADD_MEMBER) else {
            return Ok(None);
        };
        let target = add_member(element)?;
        resolve(collection, &target).map(Some)
    }

    /// `POST` of a new member to the Add-Member URI `add_member_uri`
    /// (RFC 5995 §3.2): the server creates a member of the collection
    /// with `body`, of the media type `content_type` (a valid media type
    /// such as `text/plain`, checked before sending), and answers 201
    /// (Created) with its URI in `Location`, which is returned, resolved
    /// against `add_member_uri`. `slug` suggests the name of the member
    /// (the `Slug` field, RFC 5023 §9.7); the server may take another.
    ///
    /// `POST` is not idempotent, so the request is not sent again if a
    /// pooled connection turns out to be closed. A server that refuses
    /// the member as it stands may answer with the
    /// `DAV:allow-client-defined-uri` precondition and another Add-Member
    /// URI (RFC 5995 §4.1), in [`DavError::Status`]
    /// ([`add_member_from_error`](whitetext_core::webdav_add_member::add_member_from_error)
    /// reads it from a `DAV:error` body).
    pub async fn post_member(
        &self,
        add_member_uri: &str,
        content_type: &str,
        body: Body,
        slug: Option<&str>,
    ) -> Result<String, DavError> {
        if MediaType::parse(content_type.as_bytes()).is_err() {
            return Err(DavError::Invalid("media type"));
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::CONTENT_TYPE,
            header_value(content_type.to_owned())?,
        );
        if let Some(slug) = slug {
            headers.insert(HeaderName::SLUG, header_value(encode_slug(slug))?);
        }
        let response = self
            .send_body(Method::POST, add_member_uri, headers, body)
            .await?;
        let response = self.expect(response, &[201]).await?;
        let location = response
            .headers()
            .get(HeaderName::LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(DavError::Invalid("Location field"))?;
        resolve(add_member_uri, location)
    }

    /// Adds a member to the collection at `collection`: finds its
    /// Add-Member URI ([`DavClient::add_member_uri`]) and posts `body`
    /// to it ([`DavClient::post_member`]). Fails with
    /// [`DavError::Invalid`] if the collection has no Add-Member URI.
    pub async fn add_member(
        &self,
        collection: &str,
        content_type: &str,
        body: Body,
        slug: Option<&str>,
    ) -> Result<String, DavError> {
        let Some(target) = self.add_member_uri(collection).await? else {
            return Err(DavError::Invalid("collection without DAV:add-member"));
        };
        self.post_member(&target, content_type, body, slug).await
    }
}

/// `reference` resolved against the absolute URI `base`.
fn resolve(base: &str, reference: &str) -> Result<String, DavError> {
    let base = Reference::parse(base.as_bytes()).map_err(|_| DavError::Invalid("URI"))?;
    let reference =
        Reference::parse(reference.as_bytes()).map_err(|_| DavError::Invalid("member URI"))?;
    let target = reference
        .resolve(&base)
        .map_err(|_| DavError::Invalid("member URI"))?;
    Ok(target.to_string())
}
