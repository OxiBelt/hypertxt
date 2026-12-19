//! Protocol-independent HTTP types shared by the whitetext crates.
//!
//! This crate holds what every protocol layer and the high-level API have
//! in common (RFC 9110 semantics): [`Method`], [`StatusCode`], [`Version`],
//! the fields of [`header`], the target URI components of [`uri`] (with
//! the rest of RFC 3986: URI references, their resolution and
//! normalization, and percent-encoding), and the [`RequestHead`] and
//! [`ResponseHead`] of a message. It also holds the
//! common syntax of field values in [`field`] (RFC 9110 §5.6), which the
//! parsers of individual fields build on, the values that many fields
//! share (dates in [`date`], media types in [`media_type`], entity tags in
//! [`etag`]), and the RFC 4648 data [`encoding`]s that field values use
//! for binary data.
//!
//! Optional parts of the semantics are features, each a module:
//!
//! | Feature | Module | Specification |
//! |---|---|---|
//! | `auth` | `auth` | The authentication framework (RFC 9110 §11) |
//! | `cache` | `cache` | HTTP caching (RFC 9111) |
//! | `immutable` | `cache` | Immutable responses (RFC 8246); enables `cache` |
//! | `stale-content` | `cache` | `stale-while-revalidate` and `stale-if-error` (RFC 5861); enables `cache` |
//! | `conditional` | `conditional` | Conditional requests (RFC 9110 §13) |
//! | `negotiation` | `negotiation` | Content negotiation (RFC 9110 §12) |
//! | `range` | `range` | Range requests (RFC 9110 §14) |
//! | `redirect` | `redirect` | Following redirects (RFC 9110 §15.4) |
//! | `iri` | `iri` | Internationalized Resource Identifiers (RFC 3987) |
//! | `origin` | `origin` | The Web origin concept and the `Origin` field (RFC 6454) |
//!
//! The protocol crates (`whitetext-h1`, `whitetext-h2` and later
//! `whitetext-h3`) map their wire formats onto these types, so code written
//! against them does not depend on the negotiated HTTP version.
//!
//! The types validate what they hold against the rules that every HTTP
//! version shares; each protocol layer adds its own stricter wire rules.
//! The crate needs only `alloc` and has no dependencies.
//!
//! Header field syntaxes that not every application needs are optional
//! modules, each behind a Cargo feature:
//!
//! | Feature | Module | Specification |
//! |---|---|---|
//! | `sf` | [`sf`] | Structured Field Values (RFC 9651) |
//! | `ext-value` | [`ext_value`] | Extended parameter values (RFC 8187) |
//! | `content-disposition` | [`content_disposition`] | `Content-Disposition` (RFC 6266); enables `ext-value` |
//! | `link` | [`link`] | The `Link` field (RFC 8288); enables `ext-value` |
//! | `uri-template` | [`uri_template`] | URI Templates (RFC 6570) |
//! | `link-template` | [`link_template`] | The `Link-Template` field (RFC 9652); enables `sf`, `uri-template` and `link` |
//! | `client-hints` | [`client_hints`] | The `Accept-CH` field (RFC 8942); enables `sf` |
//! | `deprecation` | [`deprecation`] | The `Deprecation` field (RFC 9745); enables `sf` |
//! | `sunset` | [`sunset`] | The `Sunset` field (RFC 8594) |
//! | `json` | [`json`] | JSON (RFC 8259), strict, with the I-JSON rules |
//! | `problem-details` | [`problem_details`] | Problem Details for HTTP APIs (RFC 9457); enables `json` |
//! | `linkset` | [`linkset`] | Link sets (RFC 9264); enables `link` and `json` |
//! | `query` | [`query`] | The QUERY method's fields and checks (RFC 10008) |
//! | `incremental` | [`incremental`] | Incremental forwarding of messages (RFC 10036) |
//! | `cache-status` | [`cache_status`] | The `Cache-Status` field (RFC 9211); enables `sf` |
//! | `api-catalog` | [`api_catalog`] | API catalogs (RFC 9727); enables `linkset` |
//! | `priority` | [`priority`] | The `Priority` field (RFC 9218); enables `sf` |
//! | `alt-svc` | [`alt_svc`] | The `Alt-Svc` field and a cache of alternative services (RFC 7838) |
//! | `icalendar` | [`icalendar`] | The iCalendar data format (RFC 5545) |
//! | `webdav` | [`webdav`] | WebDAV (RFC 4918) and bindings (RFC 5842) |
//! | `prefer` | [`prefer`] | The `Prefer` and `Preference-Applied` fields (RFC 7240) |
//! | `webdav-prefer` | [`webdav_prefer`] | `Prefer` in WebDAV (RFC 8144); enables `webdav` and `prefer` |
//! | `webdav-mkcol` | [`webdav_mkcol`] | Extended `MKCOL` (RFC 5689); enables `webdav` |
//! | `webdav-add-member` | [`webdav_add_member`] | `POST` to add collection members (RFC 5995); enables `webdav` |
//! | `webdav-quota` | [`webdav_quota`] | Quota and size properties (RFC 4331); enables `webdav` |
//! | `webdav-ordering` | [`webdav_ordering`] | Ordered collections (RFC 3648); enables `webdav` |
//! | `webdav-redirectref` | [`webdav_redirectref`] | Redirect reference resources (RFC 4437); enables `webdav` |
//! | `webdav-acl` | [`webdav_acl`] | Access control: principals, privileges, ACLs and their reports (RFC 3744); enables `webdav` |
//! | `webdav-search` | [`webdav_search`] | `SEARCH` with `DAV:basicsearch` (RFC 5323); enables `webdav` |
//! | `webdav-versioning` | [`webdav_versioning`] | Versioning (RFC 3253), all packages: version histories, checkout and checkin, labels, merges, baselines, activities and workspaces; enables `webdav` |
//! | `webdav-versioning` | [`webdav_versioning`] | Versioning (RFC 3253): version histories, checkout and checkin, labels; enables `webdav` |
//! | `webdav-sync` | [`webdav_sync`] | Collection synchronization for WebDAV (RFC 6578); enables `webdav` |
//! | `caldav` | [`caldav`] | Calendaring extensions to WebDAV, CalDAV (RFC 4791); enables `webdav` and `icalendar` |
//! | `caldav-scheduling` | [`caldav_scheduling`] | Scheduling extensions to CalDAV (RFC 6638); enables `caldav` |
//! | `vcard` | [`vcard`] | The vCard data format (RFC 6350, and RFC 2426 for vCard 3.0) |
//! | `carddav` | [`carddav`] | vCard extensions to WebDAV, CardDAV (RFC 6352); enables `webdav` and `vcard` |
//! | `patch` | [`patch`] | `PATCH` and `Accept-Patch` (RFC 5789) |
//! | `early-data` | [`early_data`] | `Early-Data` and 425 (RFC 8470) |
//! | `delta` | [`delta`] | Delta encoding negotiation (RFC 3229) |
//! | `tcn` | [`tcn`] | Transparent content negotiation (RFC 2295) |
//! | `forwarded` | [`forwarded`] | The `Forwarded` field of proxies (RFC 7239) |
//! | `cdn-loop` | [`cdn_loop`] | The `CDN-Loop` field (RFC 8586) |
//! | `well-known` | [`well_known`] | Well-known URIs (RFC 8615) |
//! | `capsule` | [`capsule`] | The Capsule Protocol and HTTP Datagrams (RFC 9297); enables `sf` |
//! | `bhttp` | [`bhttp`] | Binary Representation of HTTP Messages (RFC 9292) |
//! | `connect-ip` | [`connect_ip`] | Proxying IP in HTTP (RFC 9484); enables `capsule` and `uri-template` |
//! | `connect-tcp` | [`connect_tcp`] | Template-driven TCP proxying (draft-ietf-httpbis-connect-tcp-18); enables `capsule` and `uri-template` |
//! | `connect-udp` | [`connect_udp`] | Proxying UDP in HTTP (RFC 9298); enables `capsule` and `uri-template` |
//! | `proxy-status` | [`proxy_status`] | The `Proxy-Status` field (RFC 9209, RFC 9532); enables `sf` |
//! | `resumable-upload` | [`resumable_upload`] | Resumable uploads (draft-ietf-httpbis-resumable-upload-16); enables `sf` and `problem-details` |
//! | `no-vary-search` | [`no_vary_search`] | The `No-Vary-Search` field (draft-ietf-httpbis-no-vary-search-11); enables `sf` |
//! | `pre-denied` | [`pre_denied`] | The 419 (Purpose Declined) status code and `Sec-Purpose` (draft-ietf-httpbis-pre-denied-01); enables `sf` |
//!
//! Without a feature, since it needs no more than a status code and a
//! link, [`legal`] builds 451 (Unavailable For Legal Reasons) answers
//! (RFC 7725). The status codes of RFC 6585 (428, 429,
//! 431, 511) are [`StatusCode`] constants; the HTTP/1.1 and HTTP/2
//! layers answer 431 to field sections over their limits.

#![no_std]

extern crate alloc;

// The minimum x86-64 CPU of whitetext is the x86-64-v3 microarchitecture
// level (docs/Maintenance.md#cpu-baseline). Every whitetext crate depends on
// this one, so refusing to compile it below that level holds the baseline
// for applications that depend on whitetext too, whose builds do not read
// the repository's `.cargo/config.toml`. Rustdoc does not receive the
// rustc flags and generates no machine code, so documentation and the
// collection of doctests are exempt; the doctests link the library that
// rustc compiled under this check.
#[cfg(all(
    target_arch = "x86_64",
    not(any(doc, doctest)),
    not(all(
        target_feature = "avx",
        target_feature = "avx2",
        target_feature = "bmi1",
        target_feature = "bmi2",
        target_feature = "cmpxchg16b",
        target_feature = "f16c",
        target_feature = "fma",
        target_feature = "lzcnt",
        target_feature = "movbe",
        target_feature = "popcnt",
        target_feature = "sse3",
        target_feature = "sse4.1",
        target_feature = "sse4.2",
        target_feature = "ssse3",
        target_feature = "xsave",
    ))
))]
compile_error!(
    "whitetext requires the x86-64-v3 CPU level on x86-64: build with \
     `-C target-cpu=x86-64-v3` (for example \
     `RUSTFLAGS=\"-C target-cpu=x86-64-v3\"`, or `rustflags` under \
     `[target.'cfg(target_arch = \"x86_64\")']` in `.cargo/config.toml`)"
);

#[cfg(feature = "alt-svc")]
pub mod alt_svc;
#[cfg(feature = "api-catalog")]
pub mod api_catalog;
#[cfg(feature = "auth")]
pub mod auth;
#[cfg(feature = "bhttp")]
pub mod bhttp;
#[cfg(feature = "cache")]
pub mod cache;
#[cfg(feature = "cache-status")]
pub mod cache_status;
#[cfg(feature = "caldav")]
pub mod caldav;
#[cfg(feature = "caldav-scheduling")]
pub mod caldav_scheduling;
#[cfg(feature = "capsule")]
pub mod capsule;
#[cfg(feature = "carddav")]
pub mod carddav;
#[cfg(feature = "cdn-loop")]
pub mod cdn_loop;
#[cfg(feature = "client-hints")]
pub mod client_hints;
#[cfg(feature = "conditional")]
pub mod conditional;
#[cfg(feature = "connect-ip")]
pub mod connect_ip;
#[cfg(feature = "connect-tcp")]
pub mod connect_tcp;
#[cfg(feature = "connect-udp")]
pub mod connect_udp;
#[cfg(feature = "content-disposition")]
pub mod content_disposition;
#[cfg(any(feature = "icalendar", feature = "vcard"))]
mod content_line;
pub mod date;
#[cfg(feature = "delta")]
pub mod delta;
#[cfg(feature = "deprecation")]
pub mod deprecation;
#[cfg(feature = "early-data")]
pub mod early_data;
pub mod encoding;
pub mod etag;
#[cfg(feature = "ext-value")]
pub mod ext_value;
pub mod field;
#[cfg(feature = "forwarded")]
pub mod forwarded;
pub mod header;
#[cfg(feature = "icalendar")]
pub mod icalendar;
#[cfg(feature = "incremental")]
pub mod incremental;
#[cfg(feature = "iri")]
pub mod iri;
#[cfg(feature = "json")]
pub mod json;
pub mod legal;
#[cfg(feature = "link")]
pub mod link;
#[cfg(feature = "link-template")]
pub mod link_template;
#[cfg(feature = "linkset")]
pub mod linkset;
#[cfg(any(
    feature = "connect-udp",
    feature = "connect-ip",
    feature = "connect-tcp"
))]
mod masque;
pub mod media_type;
mod message;
mod method;
#[cfg(feature = "negotiation")]
pub mod negotiation;
#[cfg(feature = "no-vary-search")]
pub mod no_vary_search;
#[cfg(feature = "origin")]
pub mod origin;
#[cfg(feature = "patch")]
pub mod patch;
#[cfg(feature = "pre-denied")]
pub mod pre_denied;
#[cfg(feature = "prefer")]
pub mod prefer;
#[cfg(feature = "priority")]
pub mod priority;
#[cfg(feature = "problem-details")]
pub mod problem_details;
mod protocol;
#[cfg(feature = "proxy-status")]
pub mod proxy_status;
#[cfg(feature = "query")]
pub mod query;
#[cfg(feature = "range")]
pub mod range;
#[cfg(feature = "redirect")]
pub mod redirect;
#[cfg(feature = "resumable-upload")]
pub mod resumable_upload;
#[cfg(feature = "sf")]
pub mod sf;
mod status;
#[cfg(feature = "sunset")]
pub mod sunset;
#[cfg(any(
    feature = "patch",
    feature = "delta",
    feature = "tcn",
    feature = "resumable-upload"
))]
mod syntax;
#[cfg(feature = "tcn")]
pub mod tcn;
mod token;
pub mod uri;
#[cfg(feature = "uri-template")]
pub mod uri_template;
#[cfg(feature = "vcard")]
pub mod vcard;
mod version;
#[cfg(feature = "webdav")]
pub mod webdav;
#[cfg(feature = "webdav-acl")]
pub mod webdav_acl;
#[cfg(feature = "webdav-add-member")]
pub mod webdav_add_member;
#[cfg(feature = "webdav-mkcol")]
pub mod webdav_mkcol;
#[cfg(feature = "webdav-ordering")]
pub mod webdav_ordering;
#[cfg(feature = "webdav-prefer")]
pub mod webdav_prefer;
#[cfg(feature = "webdav-quota")]
pub mod webdav_quota;
#[cfg(feature = "webdav-redirectref")]
pub mod webdav_redirectref;
#[cfg(feature = "webdav-search")]
pub mod webdav_search;
#[cfg(feature = "webdav-sync")]
pub mod webdav_sync;
#[cfg(feature = "webdav-versioning")]
pub mod webdav_versioning;
#[cfg(feature = "well-known")]
pub mod well_known;

#[doc(inline)]
pub use header::{HeaderMap, HeaderName, HeaderValue};
pub use message::{Request, RequestHead, Response, ResponseHead};
pub use method::{InvalidMethod, Method};
pub use protocol::{InvalidProtocol, Protocol};
pub use status::{InvalidStatusCode, StatusCode};
#[doc(inline)]
pub use uri::{Authority, PathAndQuery, Scheme, Uri};
pub use version::Version;
