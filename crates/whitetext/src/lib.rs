//! whitetext: an HTTP library with high-level and low-level APIs for
//! HTTP/1.1 and HTTP/2 (`h2` over TLS and `h2c` over cleartext TCP).
//! HTTP/3 will follow once the QUIC library it builds on exists.
//!
//! This is the crate an application depends on. Its root holds the
//! protocol-independent types of `whitetext-core` ([`Method`],
//! [`StatusCode`], [`HeaderMap`], [`Request`], [`Response`] and the
//! others) and the high-level API on Tokio:
//!
//! - [`client::Client`]: sends requests, with a pool of persistent
//!   connections;
//! - [`server::Server`]: answers requests with a [`server::Service`];
//! - [`Body`]: request and response bodies, in memory or streamed;
//! - [`clock`]: the system clock for the [`date::HttpDate`] of fields.
//!
//! The high-level API speaks HTTP/1.1 over TCP, and HTTP/2 over cleartext
//! (`h2c`) with the `h2` feature: the server with prior knowledge or after
//! `Upgrade`, the client with prior knowledge. HTTPS waits for the TLS
//! integration. Each protocol is also a feature that adds its
//! low-level crate as a module, for applications that drive the I/O
//! themselves:
//!
//! | Feature | Module | Crate | Protocol |
//! |---|---|---|---|
//! | `h1` (default) | `whitetext::h1` | `whitetext-h1` | HTTP/1.1 |
//! | `h2` (default) | `whitetext::h2` | `whitetext-h2` | HTTP/2 (`h2`, `h2c`) |
//! | `ws` | `whitetext::ws` | `whitetext-ws` | WebSocket (RFC 6455) |
//!
//! Optional HTTP semantics are features too, each the sans-I/O module of
//! `whitetext-core` with the same name plus what the client and server do
//! with it:
//!
//! | Feature | Module | Client and server |
//! |---|---|---|
//! | `auth` | `whitetext::auth` (RFC 9110 §11) | `client::Authenticator` answers `401` challenges |
//! | `cache` | `whitetext::cache` (RFC 9111) | `client::Builder::cache` with a `client::MemoryCache` |
//! | `immutable` | `whitetext::cache` (RFC 8246) | `client::MemoryCache` serves fresh `immutable` responses to reloads |
//! | `stale-content` | `whitetext::cache` (RFC 5861) | `client::MemoryCache` honours `stale-while-revalidate` and `stale-if-error` |
//! | `conditional` | `whitetext::conditional` (RFC 9110 §13) | `server::check_preconditions` answers `304` and `412` |
//! | `negotiation` | `whitetext::negotiation` (RFC 9110 §12) | `server::choose_media_type` answers `406` |
//! | `range` | `whitetext::range` (RFC 9110 §14) | `server::respond_with_ranges` answers `206` and `416` |
//! | `redirect` | `whitetext::redirect` (RFC 9110 §15.4) | `client::Builder::follow_redirects` |
//! | `iri` | `whitetext::iri` (RFC 3987) | |
//! | `origin` | `whitetext::origin` (RFC 6454) | |
//!
//! The optional field syntaxes of `whitetext-core` are features of the same
//! name, re-exported at the root with the other shared types:
//!
//! | Feature | Module | Specification |
//! |---|---|---|
//! | `sf` (default) | `whitetext::sf` | Structured Field Values (RFC 9651) |
//! | `ext-value` (default) | `whitetext::ext_value` | Extended parameter values (RFC 8187) |
//! | `content-disposition` (default) | `whitetext::content_disposition` | `Content-Disposition` (RFC 6266) |
//! | `link` (default) | `whitetext::link` | The `Link` field (RFC 8288) |
//! | `uri-template` (default) | `whitetext::uri_template` | URI Templates (RFC 6570) |
//! | `link-template` (default) | `whitetext::link_template` | The `Link-Template` field (RFC 9652) |
//! | `client-hints` (default) | `whitetext::client_hints` | The `Accept-CH` field (RFC 8942) |
//! | `deprecation` (default) | `whitetext::deprecation` | The `Deprecation` field (RFC 9745) |
//! | `sunset` (default) | `whitetext::sunset` | The `Sunset` field (RFC 8594) |
//! | `json` (default) | `whitetext::json` | JSON (RFC 8259) |
//! | `problem-details` (default) | `whitetext::problem_details` | Problem Details for HTTP APIs (RFC 9457) |
//! | `linkset` (default) | `whitetext::linkset` | Link sets (RFC 9264) |
//! | `query` (default) | `whitetext::query` | The QUERY method's fields and checks (RFC 10008) |
//! | `incremental` (default) | `whitetext::incremental` | Incremental forwarding of messages (RFC 10036) |
//! | `cache-status` | `whitetext::cache_status` | The `Cache-Status` field (RFC 9211) |
//! | `api-catalog` (default) | `whitetext::api_catalog` | API catalogs (RFC 9727) |
//!
//! HTTP extensions are features too, off by default; each enables the
//! sans-I/O part in the low-level crates and the high-level API on top:
//!
//! | Feature | RFC | High-level API |
//! |---|---|---|
//! | `extended-connect` | RFC 8441 | `server::Builder::extended_connect`, [`RequestHead::protocol`] in the `h2c` client |
//! | `priority` | RFC 9218 | `whitetext::priority`; the `h2c` server sends responses in the order of their priorities |
//! | `alt-svc` | RFC 7838 | `whitetext::alt_svc`, `server::Builder::alt_svc`, `client::Client::alternatives` |
//! | `origin-frame` | RFC 8336 | None yet: `whitetext::h2` only, since the frame applies to `h2` over TLS |
//! | `ws` | RFC 6455 | With `h1`, `whitetext::websocket`: `ws://` in the client and the server, over `h2c` with `extended-connect` |
//!
//! The optional field syntaxes of `whitetext-core` are features of the same
//! name, re-exported at the root with the other shared types:
//!
//! | Feature | Module | Specification |
//! |---|---|---|
//! | `sf` (default) | `whitetext::sf` | Structured Field Values (RFC 9651) |
//!
//! Extensions are features as well: `webdav` adds `whitetext::webdav`,
//! WebDAV (RFC 4918, RFC 5842), with a client on `client::Client` and a
//! file system server; `webdav-sync` adds `whitetext::webdav_sync`,
//! collection synchronization (RFC 6578), and with `h1` its report on
//! the WebDAV client; `icalendar` adds
//! `whitetext::icalendar`, the iCalendar format (RFC 5545);
//! `caldav` adds `whitetext::caldav`, the protocol elements of
//! CalDAV (RFC 4791) and the evaluation of its queries, calendar data
//! and free busy time, with `webdav` and `icalendar`, and with `h1` its
//! methods, reports and calendar object resources on the WebDAV client;
//! `caldav-scheduling` adds `whitetext::caldav_scheduling`, implicit
//! scheduling of CalDAV (RFC 6638) without I/O, with `caldav`, and with
//! `h1` schedule tags and busy time requests on the WebDAV client;
//! `vcard` adds `whitetext::vcard`, the vCard format (RFC 6350, RFC
//! 2426); `carddav` adds `whitetext::carddav`, the protocol elements of
//! CardDAV (RFC 6352), with `webdav` and `vcard`, and with `h1` its
//! reports on the WebDAV client; `patch` adds
//! `whitetext::patch` (RFC 5789); `early-data` adds
//! `whitetext::early_data` (RFC 8470) and a
//! server wrapper that answers 425 (Too Early); `delta` adds
//! `whitetext::delta`, the negotiation of delta encoding (RFC 3229); `tcn` adds
//! `whitetext::tcn`, transparent content negotiation (RFC 2295);
//! `forwarded` adds `whitetext::forwarded`, the `Forwarded` field of
//! proxies (RFC 7239), and with `h1` `server::Builder::forwarded`, which
//! adds an element for each request's connection; `proxy-status` adds
//! `whitetext::proxy_status`, the `Proxy-Status` field (RFC 9209, RFC
//! 9532), which with `h1` maps client errors to proxy error types for
//! gateways (`proxy_status::error_response`); `cdn-loop` adds
//! `whitetext::cdn_loop`, the `CDN-Loop` field (RFC 8586), and with `h1`
//! `server::DetectCdnLoop`, which refuses looping requests; `well-known`
//! adds `whitetext::well_known`, well-known URIs (RFC 8615), and with
//! `h1` `server::WellKnownRoutes` and `client::Client::well_known`;
//! `capsule` adds `whitetext::capsule`, the Capsule Protocol and HTTP
//! Datagrams (RFC 9297), and with `h1` tunnels that carry capsules
//! (`capsule::Accept`, `client::Client::open_tunnel`); `connect-udp` adds
//! `whitetext::connect_udp`, proxying UDP in HTTP (RFC 9298), and with
//! `h1` `client::Client::connect_udp` and `server::UdpProxy`; `connect-ip`
//! adds `whitetext::connect_ip`, proxying IP in HTTP (RFC 9484) without
//! I/O, since IP proxying requires TLS; `connect-tcp` adds
//! `whitetext::connect_tcp`, template-driven TCP proxying
//! (draft-ietf-httpbis-connect-tcp-18), and with `h1`
//! `client::Client::connect_tcp` and `server::TcpProxy`; `bhttp` adds
//! `whitetext::bhttp`, binary HTTP messages (RFC 9292) and their
//! conversions from and to requests and responses, and with `h1`
//! `client::Client::send_binary`;
//! `resumable-upload` adds `whitetext::resumable_upload`, resumable uploads
//! (draft-ietf-httpbis-resumable-upload-16), and with `h1`
//! `server::ResumableUploads` and `client::Client::upload`;
//! `no-vary-search` adds `whitetext::no_vary_search`, the `No-Vary-Search`
//! field (draft-ietf-httpbis-no-vary-search-11), and with `h1` the client's
//! `client::MemoryCache` serves stored responses for equivalent URIs;
//! `pre-denied` adds `whitetext::pre_denied`, the 419 (Purpose Declined)
//! status code and the `Sec-Purpose` field
//! (draft-ietf-httpbis-pre-denied-01), and with `h1`
//! `server::DeclinePurpose`, which declines requests by their purpose,
//! and a client that discards the content of 419 responses.
//!
//! Preferences and the WebDAV extensions are features too; so far each
//! brings its sans-I/O module, re-exported from `whitetext-core`:
//!
//! | Feature | Module | Specification |
//! |---|---|---|
//! | `prefer` | `whitetext::prefer` | Preferences: `Prefer`, `Preference-Applied` (RFC 7240) |
//! | `webdav-prefer` | `whitetext::webdav_prefer` | The `Prefer` field in WebDAV (RFC 8144) |
//! | `webdav-mkcol` | `whitetext::webdav_mkcol` | Extended `MKCOL` (RFC 5689) |
//! | `webdav-add-member` | `whitetext::webdav_add_member` | `POST` to add collection members (RFC 5995) |
//! | `webdav-quota` | `whitetext::webdav_quota` | Quota and size properties (RFC 4331) |
//! | `webdav-ordering` | `whitetext::webdav_ordering` | Ordered collections (RFC 3648) |
//! | `webdav-redirectref` | `whitetext::webdav_redirectref` | Redirect reference resources (RFC 4437) |
//! | `webdav-acl` | `whitetext::webdav_acl` | Access control (RFC 3744) |
//! | `webdav-search` | `whitetext::webdav_search` | `SEARCH` with `DAV:basicsearch` (RFC 5323) |
//! | `webdav-versioning` | `whitetext::webdav_versioning` | Versioning (RFC 3253) |
//!
//! With `h1`, `webdav::DavClient` sends the requests of the extensions:
//! any `REPORT` (`report`, `report_document`), the expand-property report
//! and `DAV:supported-report-set` with `webdav`, and the named properties
//! of a resource (`properties`); minimal `PROPFIND`, `REPORT` and
//! `PROPPATCH` answers with `webdav-prefer`; extended `MKCOL` with
//! `webdav-mkcol`; `POST` of new members with `webdav-add-member`; and
//! quotas with `webdav-quota`; ordering types, `ORDERPATCH` and
//! positioned `MKCOL`, `COPY` and `MOVE` with `webdav-ordering`; and
//! redirect references with `webdav-redirectref`; `SEARCH` with
//! `webdav-search`; and access control lists, privileges and the
//! principal reports with `webdav-acl`; and version control, checkout,
//! checkin, labels, updates, workspaces, activities, merges, baselines
//! and their reports with `webdav-versioning`.
//!
//! The `security` feature adds the HTTP security mechanisms of
//! `whitetext-security` as `whitetext::security`, with the cryptography
//! provider of the `rustcrypto` feature (on by default). Each mechanism is
//! a feature of the same name that turns `security` on: `basic`, `bearer`,
//! `digest-auth`, `digest-fields`, `ece`, `hoba`, `mutual`, `precis`,
//! `scram` and `signatures`, and `unencoded-digest`
//! (draft-ietf-httpbis-unencoded-digest-05), which enables
//! `digest-fields` and adds `whitetext::integrity`, which adds the
//! integrity fields to bodies as they are sent and checks them as they
//! are read. With `h1`, the authentication schemes also reach the
//! client and the server:
//!
//! | Feature | Client | Server |
//! |---|---|---|
//! | `basic` | `client::BasicAuthenticator` | `server::RequireBasic` |
//! | `bearer` | `client::BearerAuthenticator` | `server::RequireBearer` |
//! | `digest-auth` | `client::DigestAuthenticator` | `server::RequireDigest` |
//! | `scram` | `client::ScramAuthenticator` | `server::RequireScram` |
//! | `mutual` | `client::MutualAuthenticator` | `server::RequireMutual` |
//!
//! The authenticators send credentials only to their
//! `client::ProtectionSpace` (an origin and, optionally, a realm), and
//! over `http` only by explicit opt-in.
//!
//! ```no_run
//! # #[cfg(feature = "h1")]
//! # async fn run() -> Result<(), whitetext::Error> {
//! let client = whitetext::client::Client::new();
//! let response = client.get("http://example.com/").await?;
//! println!("{}", response.status());
//! let body = response.body.collect().await?;
//! # Ok(())
//! # }
//! ```
//!
//! See the
//! [architecture](https://github.com/OxiBelt/whitetext/blob/main/docs/Architecture.md)
//! and the
//! [roadmap](https://github.com/OxiBelt/whitetext/blob/main/docs/Roadmap.md).

#[cfg(feature = "bhttp")]
pub mod bhttp;
mod body;
#[cfg(feature = "caldav")]
pub mod caldav;
#[cfg(feature = "capsule")]
pub mod capsule;
#[cfg(feature = "h1")]
pub mod client;
pub mod clock;
#[cfg(feature = "connect-tcp")]
pub mod connect_tcp;
#[cfg(feature = "connect-udp")]
pub mod connect_udp;
mod error;
#[cfg(all(feature = "h1", feature = "h2"))]
mod http2;
#[cfg(feature = "unencoded-digest")]
pub mod integrity;
#[cfg(feature = "proxy-status")]
pub mod proxy_status;
#[cfg(all(feature = "forwarded", feature = "h1"))]
mod random;
#[cfg(feature = "h1")]
pub mod server;
#[cfg(all(feature = "h1", any(feature = "ws", feature = "capsule")))]
mod tunnel;
#[cfg(feature = "webdav")]
pub mod webdav;
#[cfg(all(feature = "ws", feature = "h1"))]
pub mod websocket;

pub use body::{Body, BodySender, Frame};
pub use error::{Error, ErrorKind};
#[doc(inline)]
pub use whitetext_core::*;

#[cfg(feature = "h1")]
#[doc(inline)]
pub use whitetext_h1 as h1;

#[cfg(feature = "h2")]
#[doc(inline)]
pub use whitetext_h2 as h2;

#[cfg(feature = "security")]
#[doc(inline)]
pub use whitetext_security as security;
#[cfg(feature = "ws")]
#[doc(inline)]
pub use whitetext_ws as ws;

// `ws` without `h1` only re-exports `whitetext-ws`; the client that draws
// its keys and masks from `getrandom` needs `h1`, as does the server of
// `resumable-upload`, which draws upload resource identifiers from it.
#[cfg(all(any(feature = "ws", feature = "resumable-upload"), not(feature = "h1")))]
use getrandom as _;
