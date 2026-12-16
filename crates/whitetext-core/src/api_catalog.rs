//! API catalogs (RFC 9727): the `api-catalog` well-known URI and link
//! relation type, and the API catalog document, a link set
//! (`application/linkset+json`, RFC 9264) that lists a publisher's APIs.
//!
//! ```
//! use whitetext_core::api_catalog::{self, ApiCatalog};
//!
//! let catalog = ApiCatalog::new("https://www.example.com/.well-known/api-catalog")?
//!     .with_api("https://developer.example.com/apis/foo_api")?
//!     .with_api("https://developer.example.com/apis/bar_api")?;
//! let body = catalog.to_json();
//!
//! let read = ApiCatalog::parse(body.as_bytes())?;
//! let apis: Vec<&str> = read.apis().map(|l| l.target()).collect();
//! assert_eq!(apis, ["https://developer.example.com/apis/foo_api",
//!                   "https://developer.example.com/apis/bar_api"]);
//! assert_eq!(api_catalog::WELL_KNOWN_PATH, "/.well-known/api-catalog");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! A publisher answers a GET of [`WELL_KNOWN_PATH`] with the catalog,
//! with the [`CONTENT_TYPE`] that names the RFC 9727 profile (§4.2), and
//! a HEAD with a `Link` field with the `api-catalog` relation type
//! ([`catalog_link`], §2). RFC 9727 meant the well-known URI for HTTPS
//! servers, so serving it waits for the TLS work; this module only reads
//! and builds the documents and links.
//!
//! The catalog lists APIs with the `item` relation type (§3.1); other
//! relation types, such as `service-desc` and `service-doc`, describe
//! them (Appendix A.1), and `api-catalog` links point to further catalogs
//! (§4.3). Nested catalogs come from other origins: a client that follows
//! them should bound how many it fetches.

use alloc::string::String;
use alloc::vec::Vec;

use crate::link::{InvalidLink, Link, rel};
use crate::linkset::{self, ParseError};

/// The path of the well-known URI (§2, RFC 8615).
pub const WELL_KNOWN_PATH: &str = "/.well-known/api-catalog";

/// The profile URI of an API catalog link set (§4.2).
pub const PROFILE: &str = "https://www.rfc-editor.org/info/rfc9727";

/// The content type of an API catalog document: `application/linkset+json`
/// with the RFC 9727 profile (§4.2).
pub const CONTENT_TYPE: &str =
    "application/linkset+json; profile=\"https://www.rfc-editor.org/info/rfc9727\"";

/// A link to an API catalog at `target`, for a `Link` field (§2, §3).
pub fn catalog_link(target: impl Into<String>) -> Result<Link, InvalidLink> {
    Link::new(target)?.with_rel(rel::API_CATALOG)
}

/// An API catalog document (§4): a link set. Catalogs are equal when
/// their links are.
#[derive(Clone, Debug, Default)]
pub struct ApiCatalog {
    anchor: Option<String>,
    links: Vec<Link>,
}

impl ApiCatalog {
    /// An empty catalog whose `item` and `api-catalog` links have
    /// `anchor`, the URI of the catalog, as their context, as in the
    /// example of Appendix A.2. An absolute URI makes the document usable
    /// on its own (RFC 9264 §4).
    pub fn new(anchor: impl Into<String>) -> Result<Self, InvalidLink> {
        let anchor = anchor.into();
        Link::new("")?.with_anchor(anchor.as_str())?;
        Ok(Self {
            anchor: Some(anchor),
            links: Vec::new(),
        })
    }

    /// Reads an API catalog document, as [`linkset::parse_json`] reads a
    /// link set. When every `item` and `api-catalog` link has the same
    /// anchor, the links that [`with_api`](Self::with_api) and
    /// [`with_catalog`](Self::with_catalog) add get it too.
    pub fn parse(input: &[u8]) -> Result<Self, ParseError> {
        let links = linkset::parse_json(input)?;
        let mut anchors = links
            .iter()
            .filter(|l| l.has_rel(rel::ITEM) || l.has_rel(rel::API_CATALOG))
            .map(Link::anchor);
        let first = anchors.next().flatten();
        let anchor = first
            .filter(|a| anchors.all(|b| b == Some(*a)))
            .map(String::from);
        Ok(Self { anchor, links })
    }

    /// The anchor of the links that [`with_api`](Self::with_api) and
    /// [`with_catalog`](Self::with_catalog) add.
    pub fn anchor(&self) -> Option<&str> {
        self.anchor.as_deref()
    }

    /// Every link of the catalog.
    pub fn links(&self) -> &[Link] {
        &self.links
    }

    /// The APIs: the targets of the `item` links (§3.1).
    pub fn apis(&self) -> impl Iterator<Item = &Link> {
        self.with_rel(rel::ITEM)
    }

    /// Further API catalogs: the targets of the `api-catalog` links
    /// (§4.3).
    pub fn catalogs(&self) -> impl Iterator<Item = &Link> {
        self.with_rel(rel::API_CATALOG)
    }

    /// The links with relation type `rel`, such as `service-desc` for the
    /// machine-readable descriptions of APIs (Appendix A.1).
    pub fn with_rel<'a>(&'a self, rel: &'a str) -> impl Iterator<Item = &'a Link> {
        self.links.iter().filter(move |l| l.has_rel(rel))
    }

    /// Adds an API at `target` (an `item` link, §3.1).
    pub fn with_api(self, target: impl Into<String>) -> Result<Self, InvalidLink> {
        self.with_anchored(target, rel::ITEM)
    }

    /// Adds a link to a further API catalog at `target` (§4.3).
    pub fn with_catalog(self, target: impl Into<String>) -> Result<Self, InvalidLink> {
        self.with_anchored(target, rel::API_CATALOG)
    }

    /// Adds any link, such as a `service-desc` link with an API as its
    /// anchor (Appendix A.1).
    pub fn with_link(mut self, link: Link) -> Self {
        self.links.push(link);
        self
    }

    fn with_anchored(self, target: impl Into<String>, rel: &str) -> Result<Self, InvalidLink> {
        let mut link = Link::new(target)?.with_rel(rel)?;
        if let Some(anchor) = &self.anchor {
            link = link.with_anchor(anchor.as_str())?;
        }
        Ok(self.with_link(link))
    }

    /// The `application/linkset+json` document (§4.2), for a response
    /// with [`CONTENT_TYPE`].
    pub fn to_json(&self) -> String {
        linkset::to_json(&self.links)
    }
}

impl PartialEq for ApiCatalog {
    fn eq(&self, other: &Self) -> bool {
        self.links == other.links
    }
}

impl Eq for ApiCatalog {}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn reads_the_examples() {
        // Appendix A.1, abridged.
        let a1 = br#"{"linkset": [
            {"anchor": "https://developer.example.com/apis/foo_api",
             "service-desc": [{"href": "https://developer.example.com/apis/foo_api/spec",
                               "type": "application/yaml"}],
             "status": [{"href": "https://developer.example.com/apis/foo_api/status",
                         "type": "application/json"}]},
            {"anchor": "https://apis.example.net/apis/cantona_api",
             "service-desc": [{"href": "https://apis.example.net/apis/cantona_api/spec",
                               "type": "text/n3"}]}]}"#;
        let c = ApiCatalog::parse(a1).unwrap();
        assert_eq!(c.apis().count(), 0);
        let specs: Vec<_> = c.with_rel(rel::SERVICE_DESC).map(Link::target).collect();
        assert_eq!(
            specs,
            [
                "https://developer.example.com/apis/foo_api/spec",
                "https://apis.example.net/apis/cantona_api/spec"
            ]
        );

        // Section 5.1, with a bare api-catalog target.
        let s51 = br#"{"linkset": [{
            "anchor": "https://www.example.com/.well-known/api-catalog",
            "item": [{"href": "https://developer.example.com/apis/foo_api"},
                     {"href": "https://developer.example.com/apis/bar_api"}],
            "api-catalog": "https://www.example.net/.well-known/api-catalog"}]}"#;
        let c = ApiCatalog::parse(s51).unwrap();
        assert_eq!(c.apis().count(), 2);
        let nested: Vec<_> = c.catalogs().map(Link::target).collect();
        assert_eq!(nested, ["https://www.example.net/.well-known/api-catalog"]);
        assert_eq!(
            c.catalogs().next().and_then(Link::anchor),
            Some("https://www.example.com/.well-known/api-catalog")
        );
    }

    #[test]
    fn builds_the_example_of_appendix_a_2() {
        let c = ApiCatalog::new("https://www.example.com/.well-known/api-catalog")
            .unwrap()
            .with_api("https://developer.example.com/apis/foo_api")
            .unwrap()
            .with_catalog("https://www.example.net/.well-known/api-catalog")
            .unwrap();
        assert_eq!(
            c.to_json(),
            r#"{"linkset":[{"anchor":"https://www.example.com/.well-known/api-catalog","item":[{"href":"https://developer.example.com/apis/foo_api"}],"api-catalog":[{"href":"https://www.example.net/.well-known/api-catalog"}]}]}"#
        );
        let read = ApiCatalog::parse(c.to_json().as_bytes()).unwrap();
        assert_eq!(read, c);
        assert_eq!(read.anchor(), c.anchor());
        let more = read.with_api("https://y.example/").unwrap();
        assert_eq!(
            more.apis().last().and_then(Link::anchor),
            Some("https://www.example.com/.well-known/api-catalog")
        );
        let mixed = br#"{"linkset":[{"anchor":"https://a/","item":[{"href":"/1"}]},
                                     {"anchor":"https://b/","item":[{"href":"/2"}]}]}"#;
        assert_eq!(ApiCatalog::parse(mixed).unwrap().anchor(), None);
        assert!(ApiCatalog::new("not a uri").is_err());
        assert!(ApiCatalog::new("/x").unwrap().with_api("a b").is_err());
    }

    #[test]
    fn links_to_the_catalog() {
        let l = catalog_link("/my_api_catalog.json").unwrap();
        assert_eq!(l.to_string(), "</my_api_catalog.json>; rel=\"api-catalog\"");
        assert!(CONTENT_TYPE.contains(PROFILE));
    }
}
