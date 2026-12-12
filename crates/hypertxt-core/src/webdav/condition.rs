//! Preconditions and postconditions reported in a `DAV:error` body
//! (RFC 4918 §16, RFC 5842).

use alloc::string::String;
use alloc::vec::Vec;

use super::body::{BodyError, href, hrefs, parse_root};
use super::xml::{Element, Limits, Name, Node};

/// A failed precondition or postcondition: the name of its element and
/// the URLs some conditions list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    /// The element name, such as [`LOCK_TOKEN_SUBMITTED`].
    pub name: Name,
    /// The `DAV:href`s inside it: the locked resources for
    /// [`LOCK_TOKEN_SUBMITTED`], the root of the conflicting lock for
    /// [`NO_CONFLICTING_LOCK`].
    pub hrefs: Vec<String>,
}

impl Condition {
    /// A condition without URLs.
    pub fn new(name: Name) -> Self {
        Self {
            name,
            hrefs: Vec::new(),
        }
    }

    /// A condition listing `hrefs`.
    pub fn with_hrefs(name: Name, hrefs: Vec<String>) -> Self {
        Self { name, hrefs }
    }

    /// Reads the conditions of a `DAV:error` element. Every child is a
    /// condition, those that WebDAV does not define included; only their
    /// names and `DAV:href`s are kept.
    pub fn from_error(error: &Element) -> Vec<Self> {
        error
            .elements()
            .map(|e| Self {
                name: e.name.clone(),
                hrefs: hrefs(e),
            })
            .collect()
    }

    /// Parses a `DAV:error` response body (RFC 4918 §8.7, §16).
    pub fn parse_error(body: &[u8], limits: &Limits) -> Result<Vec<Self>, BodyError> {
        Ok(Self::from_error(&parse_root(body, limits, "error")?))
    }

    /// The `DAV:error` element reporting `conditions`.
    pub fn to_error(conditions: &[Self]) -> Element {
        let mut error = Element::new(Name::dav("error"));
        for condition in conditions {
            let mut element = Element::new(condition.name.clone());
            for uri in &condition.hrefs {
                element.children.push(Node::Element(href(uri.as_str())));
            }
            error.children.push(Node::Element(element));
        }
        error
    }
}

/// `DAV:lock-token-matches-request-uri` (RFC 4918 §16).
pub const LOCK_TOKEN_MATCHES_REQUEST_URI: Name = Name::dav("lock-token-matches-request-uri");
/// `DAV:lock-token-submitted`, with the locked URLs (RFC 4918 §16).
pub const LOCK_TOKEN_SUBMITTED: Name = Name::dav("lock-token-submitted");
/// `DAV:no-conflicting-lock`, with the root of the conflicting lock (RFC
/// 4918 §16).
pub const NO_CONFLICTING_LOCK: Name = Name::dav("no-conflicting-lock");
/// `DAV:no-external-entities` (RFC 4918 §16).
pub const NO_EXTERNAL_ENTITIES: Name = Name::dav("no-external-entities");
/// `DAV:preserved-live-properties` (RFC 4918 §16).
pub const PRESERVED_LIVE_PROPERTIES: Name = Name::dav("preserved-live-properties");
/// `DAV:propfind-finite-depth` (RFC 4918 §16).
pub const PROPFIND_FINITE_DEPTH: Name = Name::dav("propfind-finite-depth");
/// `DAV:cannot-modify-protected-property` (RFC 4918 §16).
pub const CANNOT_MODIFY_PROTECTED_PROPERTY: Name = Name::dav("cannot-modify-protected-property");

/// `DAV:bind-into-collection` (RFC 5842 §4).
pub const BIND_INTO_COLLECTION: Name = Name::dav("bind-into-collection");
/// `DAV:bind-source-exists` (RFC 5842 §4).
pub const BIND_SOURCE_EXISTS: Name = Name::dav("bind-source-exists");
/// `DAV:binding-allowed` (RFC 5842 §4).
pub const BINDING_ALLOWED: Name = Name::dav("binding-allowed");
/// `DAV:binding-deleted`, a postcondition (RFC 5842 §5).
pub const BINDING_DELETED: Name = Name::dav("binding-deleted");
/// `DAV:can-overwrite` (RFC 5842 §4).
pub const CAN_OVERWRITE: Name = Name::dav("can-overwrite");
/// `DAV:cross-server-binding` (RFC 5842 §4).
pub const CROSS_SERVER_BINDING: Name = Name::dav("cross-server-binding");
/// `DAV:cycle-allowed` (RFC 5842 §4).
pub const CYCLE_ALLOWED: Name = Name::dav("cycle-allowed");
/// `DAV:lock-deleted`, a postcondition (RFC 5842 §5).
pub const LOCK_DELETED: Name = Name::dav("lock-deleted");
/// `DAV:locked-overwrite-allowed` (RFC 5842 §4).
pub const LOCKED_OVERWRITE_ALLOWED: Name = Name::dav("locked-overwrite-allowed");
/// `DAV:locked-source-collection-update-allowed` (RFC 5842 §6).
pub const LOCKED_SOURCE_COLLECTION_UPDATE_ALLOWED: Name =
    Name::dav("locked-source-collection-update-allowed");
/// `DAV:locked-update-allowed` (RFC 5842 §4).
pub const LOCKED_UPDATE_ALLOWED: Name = Name::dav("locked-update-allowed");
/// `DAV:name-allowed` (RFC 5842 §4).
pub const NAME_ALLOWED: Name = Name::dav("name-allowed");
/// `DAV:new-binding`, a postcondition (RFC 5842 §4).
pub const NEW_BINDING: Name = Name::dav("new-binding");
/// `DAV:protected-source-url-deletion-allowed` (RFC 5842 §6).
pub const PROTECTED_SOURCE_URL_DELETION_ALLOWED: Name =
    Name::dav("protected-source-url-deletion-allowed");
/// `DAV:protected-url-deletion-allowed` (RFC 5842 §5).
pub const PROTECTED_URL_DELETION_ALLOWED: Name = Name::dav("protected-url-deletion-allowed");
/// `DAV:protected-url-modification-allowed` (RFC 5842 §6).
pub const PROTECTED_URL_MODIFICATION_ALLOWED: Name =
    Name::dav("protected-url-modification-allowed");
/// `DAV:rebind-into-collection` (RFC 5842 §6).
pub const REBIND_INTO_COLLECTION: Name = Name::dav("rebind-into-collection");
/// `DAV:rebind-source-exists` (RFC 5842 §6).
pub const REBIND_SOURCE_EXISTS: Name = Name::dav("rebind-source-exists");
/// `DAV:unbind-from-collection` (RFC 5842 §5).
pub const UNBIND_FROM_COLLECTION: Name = Name::dav("unbind-from-collection");
/// `DAV:unbind-source-exists` (RFC 5842 §5).
pub const UNBIND_SOURCE_EXISTS: Name = Name::dav("unbind-source-exists");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_body() {
        // RFC 4918 §16, lock-token-submitted example form.
        let body = "<?xml version='1.0' encoding='utf-8' ?>\
            <D:error xmlns:D='DAV:'><D:lock-token-submitted>\
            <D:href>/workspace/webdav/</D:href></D:lock-token-submitted>\
            <x:own xmlns:x='urn:x'/></D:error>";
        let conditions = Condition::parse_error(body.as_bytes(), &Limits::DEFAULT).unwrap();
        assert_eq!(
            conditions,
            [
                Condition::with_hrefs(
                    LOCK_TOKEN_SUBMITTED,
                    alloc::vec![String::from("/workspace/webdav/")]
                ),
                Condition::new(Name::new("urn:x", "own")),
            ]
        );
        let xml = Condition::to_error(&conditions).to_document().unwrap();
        assert_eq!(
            Condition::parse_error(xml.as_bytes(), &Limits::DEFAULT),
            Ok(conditions)
        );
    }
}
