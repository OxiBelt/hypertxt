//! Ordered collections (RFC 3648) on [`DavClient`].
//!
//! `DavClient` has no `PUT`: to place a new resource with `PUT` (§6.1),
//! send it with [`Client`](crate::client::Client) and the
//! [`HeaderName::POSITION`] field of [`Position::to_value`].

use whitetext_core::webdav::{Depth, IfHeader, is_segment};
use whitetext_core::webdav_ordering::{
    ORDERING_TYPE, OrderPatch, Position, ordering_type, parse_ordering_type,
};

use super::{DavClient, DavError, Transfer, header_value, if_headers};
use crate::{HeaderMap, HeaderName, Method};

impl DavClient {
    /// The ordering type of the collection at `uri` (RFC 3648 §6): its
    /// `DAV:ordering-type` property, such as
    /// [`CUSTOM`](whitetext_core::webdav_ordering::CUSTOM) or
    /// [`UNORDERED`](whitetext_core::webdav_ordering::UNORDERED); `None`
    /// if the server does not report it, as servers without ordered
    /// collections do.
    pub async fn ordering_type(&self, uri: &str) -> Result<Option<String>, DavError> {
        let properties = self.properties(uri, &[ORDERING_TYPE]).await?;
        match properties.iter().find(|p| p.name == ORDERING_TYPE) {
            Some(element) => Ok(Some(ordering_type(element)?)),
            None => Ok(None),
        }
    }

    /// `MKCOL` (RFC 4918 §9.3) of an ordered collection: with the
    /// `Ordering-Type` field, an absolute URI, if `ordering_type` is
    /// given (RFC 3648 §5.1), and, if the new collection is a member of
    /// an ordered collection, with its `Position` there (§6.1).
    pub async fn mkcol_ordered(
        &self,
        uri: &str,
        ordering_type: Option<&str>,
        position: Option<&Position>,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        let mut headers = if_headers(condition)?;
        if let Some(ordering_type) = ordering_type {
            let value = parse_ordering_type(ordering_type.as_bytes())
                .map_err(|_| DavError::Invalid("ordering type"))?;
            headers.insert(HeaderName::ORDERING_TYPE, header_value(value)?);
        }
        if let Some(position) = position {
            position_header(&mut headers, position)?;
        }
        let response = self.send(Method::MKCOL, uri, headers, None).await?;
        self.expect(response, &[201]).await.map(drop)
    }

    /// `ORDERPATCH` (RFC 3648 §7): changes the ordering type of the
    /// collection at `uri` and moves its members, all or none. A refusal
    /// that names the instructions that failed is a 207 answer, which
    /// becomes [`DavError::Partial`].
    pub async fn orderpatch(
        &self,
        uri: &str,
        patch: &OrderPatch,
        condition: Option<&IfHeader>,
    ) -> Result<(), DavError> {
        if let Some(ordering_type) = &patch.ordering_type
            && parse_ordering_type(ordering_type.as_bytes()).is_err()
        {
            return Err(DavError::Invalid("ordering type"));
        }
        for member in &patch.members {
            if !is_segment(&member.segment) || !position_is_valid(&member.position) {
                return Err(DavError::Invalid("segment"));
            }
        }
        let response = self
            .send(
                Method::ORDERPATCH,
                uri,
                if_headers(condition)?,
                Some(patch.to_element()),
            )
            .await?;
        self.expect(response, &[200, 204]).await.map(drop)
    }

    /// [`DavClient::copy`] to `position` in the ordered collection of
    /// the destination (RFC 3648 §6.1).
    pub async fn copy_to_position(
        &self,
        uri: &str,
        destination: &str,
        depth: Depth,
        position: &Position,
        overwrite: bool,
        condition: Option<&IfHeader>,
    ) -> Result<Transfer, DavError> {
        if depth == Depth::One {
            return Err(DavError::Invalid("COPY depth"));
        }
        let mut headers = if_headers(condition)?;
        position_header(&mut headers, position)?;
        self.transfer(
            headers,
            Method::COPY,
            uri,
            destination,
            Some(depth),
            overwrite,
        )
        .await
    }

    /// [`DavClient::move_to`] to `position` in the ordered collection of
    /// the destination (RFC 3648 §6.1).
    pub async fn move_to_position(
        &self,
        uri: &str,
        destination: &str,
        position: &Position,
        overwrite: bool,
        condition: Option<&IfHeader>,
    ) -> Result<Transfer, DavError> {
        let mut headers = if_headers(condition)?;
        position_header(&mut headers, position)?;
        self.transfer(headers, Method::MOVE, uri, destination, None, overwrite)
            .await
    }
}

/// Whether the segment of `position`, if any, is a path segment.
fn position_is_valid(position: &Position) -> bool {
    match position {
        Position::First | Position::Last => true,
        Position::Before(segment) | Position::After(segment) => is_segment(segment),
    }
}

/// Adds the `Position` field for `position`; fails if its segment is not
/// a path segment.
fn position_header(headers: &mut HeaderMap, position: &Position) -> Result<(), DavError> {
    if !position_is_valid(position) {
        return Err(DavError::Invalid("position"));
    }
    headers.insert(HeaderName::POSITION, header_value(position.to_value())?);
    Ok(())
}
