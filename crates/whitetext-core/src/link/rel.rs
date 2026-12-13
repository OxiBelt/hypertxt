//! Registered link relation types (RFC 8288 §2.1.1) that whitetext and the
//! specifications it implements use. The IANA "Link Relations" registry
//! lists them all; any of them, or an extension URI, can be passed to
//! [`Link::with_rel`](super::Link::with_rel).

/// `alternate`: a substitute for the context (HTML).
pub const ALTERNATE: &str = "alternate";
/// `api-catalog`: a list of APIs the publisher offers (RFC 9727).
pub const API_CATALOG: &str = "api-catalog";
/// `blocked-by`: the entity blocking access to a resource after a 451
/// response (RFC 7725).
pub const BLOCKED_BY: &str = "blocked-by";
/// `canonical`: the preferred URI of the context (RFC 6596).
pub const CANONICAL: &str = "canonical";
/// `deprecation`: information about the deprecation of the context
/// (RFC 9745).
pub const DEPRECATION: &str = "deprecation";
/// `describedby`: a resource describing the context (POWDER).
pub const DESCRIBEDBY: &str = "describedby";
/// `item`: a member of the collection the context is (RFC 6573).
pub const ITEM: &str = "item";
/// `linkset`: a set of links about the context (RFC 9264).
pub const LINKSET: &str = "linkset";
/// `next`: the next resource of a series (HTML).
pub const NEXT: &str = "next";
/// `preconnect`: an origin to connect to early (Resource Hints).
pub const PRECONNECT: &str = "preconnect";
/// `preload`: a resource to fetch early, as in 103 Early Hints (RFC 8297).
pub const PRELOAD: &str = "preload";
/// `prev`: the previous resource of a series (HTML).
pub const PREV: &str = "prev";
/// `service-desc`: a machine-readable description of a service (RFC 8631).
pub const SERVICE_DESC: &str = "service-desc";
/// `service-doc`: documentation of a service for people (RFC 8631).
pub const SERVICE_DOC: &str = "service-doc";
/// `service-meta`: metadata about a service (RFC 8631).
pub const SERVICE_META: &str = "service-meta";
/// `status`: the status of a service (RFC 8631).
pub const STATUS: &str = "status";
/// `sunset`: information about the sunset of the context (RFC 8594).
pub const SUNSET: &str = "sunset";
