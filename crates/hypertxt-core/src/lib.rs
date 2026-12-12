//! Protocol-independent HTTP types shared by the hypertxt crates.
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
//! | `conditional` | `conditional` | Conditional requests (RFC 9110 §13) |
//! | `negotiation` | `negotiation` | Content negotiation (RFC 9110 §12) |
//! | `range` | `range` | Range requests (RFC 9110 §14) |
//! | `redirect` | `redirect` | Following redirects (RFC 9110 §15.4) |
//! | `iri` | `iri` | Internationalized Resource Identifiers (RFC 3987) |
//! | `origin` | `origin` | The Web origin concept and the `Origin` field (RFC 6454) |
//!
//! The protocol crates (`hypertxt-h1`, `hypertxt-h2` and later
//! `hypertxt-h3`) map their wire formats onto these types, so code written
//! against them does not depend on the negotiated HTTP version.
//!
//! The types validate what they hold against the rules that every HTTP
//! version shares; each protocol layer adds its own stricter wire rules.
//! The crate needs only `alloc` and has no dependencies.

#![no_std]

extern crate alloc;

// The minimum x86-64 CPU of hypertxt is the x86-64-v3 microarchitecture
// level (docs/Maintenance.md#cpu-baseline). Every hypertxt crate depends on
// this one, so refusing to compile it below that level holds the baseline
// for applications that depend on hypertxt too, whose builds do not read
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
    "hypertxt requires the x86-64-v3 CPU level on x86-64: build with \
     `-C target-cpu=x86-64-v3` (for example \
     `RUSTFLAGS=\"-C target-cpu=x86-64-v3\"`, or `rustflags` under \
     `[target.'cfg(target_arch = \"x86_64\")']` in `.cargo/config.toml`)"
);

#[cfg(feature = "auth")]
pub mod auth;
#[cfg(feature = "cache")]
pub mod cache;
#[cfg(feature = "conditional")]
pub mod conditional;
pub mod date;
pub mod encoding;
pub mod etag;
pub mod field;
pub mod header;
#[cfg(feature = "iri")]
pub mod iri;
pub mod media_type;
mod message;
mod method;
#[cfg(feature = "negotiation")]
pub mod negotiation;
#[cfg(feature = "origin")]
pub mod origin;
#[cfg(feature = "range")]
pub mod range;
#[cfg(feature = "redirect")]
pub mod redirect;
mod status;
mod token;
pub mod uri;
mod version;

#[doc(inline)]
pub use header::{HeaderMap, HeaderName, HeaderValue};
pub use message::{Request, RequestHead, Response, ResponseHead};
pub use method::{InvalidMethod, Method};
pub use status::{InvalidStatusCode, StatusCode};
#[doc(inline)]
pub use uri::{Authority, PathAndQuery, Scheme, Uri};
pub use version::Version;
