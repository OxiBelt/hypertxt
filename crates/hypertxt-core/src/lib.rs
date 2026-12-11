//! Protocol-independent HTTP types shared by the hypertxt crates.
//!
//! This crate holds what every protocol layer and the high-level API have
//! in common (RFC 9110 semantics): [`Method`], [`StatusCode`], [`Version`],
//! the fields of [`header`], the target URI components of [`uri`], and the
//! [`RequestHead`] and [`ResponseHead`] of a message. The protocol crates
//! (`hypertxt-h1`, `hypertxt-h2` and later `hypertxt-h3`) map their wire
//! formats onto these types, so code written against them does not depend
//! on the negotiated HTTP version.
//!
//! The types validate what they hold against the rules that every HTTP
//! version shares; each protocol layer adds its own stricter wire rules.
//! The crate needs only `alloc` and has no dependencies.
//!
//! Extensions are features, each adding a module without I/O that the
//! `hypertxt` crate builds on:
//!
//! | Feature | Module | Specification |
//! |---|---|---|
//! | `webdav` | [`webdav`] | WebDAV (RFC 4918) and bindings (RFC 5842) |
//! | `patch` | [`patch`] | `PATCH` and `Accept-Patch` (RFC 5789) |
//! | `early-data` | [`early_data`] | `Early-Data` and 425 (RFC 8470) |
//! | `delta` | [`delta`] | Delta encoding negotiation (RFC 3229) |
//! | `tcn` | [`tcn`] | Transparent content negotiation (RFC 2295) |
//!
//! Without a feature, since it needs no more than a status code and a
//! link, [`legal`] builds 451 (Unavailable For Legal Reasons) answers
//! (RFC 7725). The status codes of RFC 6585 (428, 429,
//! 431, 511) are [`StatusCode`] constants; the HTTP/1.1 and HTTP/2
//! layers answer 431 to field sections over their limits.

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

#[cfg(feature = "delta")]
pub mod delta;
#[cfg(feature = "early-data")]
pub mod early_data;
pub mod header;
pub mod legal;
mod message;
mod method;
#[cfg(feature = "patch")]
pub mod patch;
mod status;
#[cfg(any(feature = "patch", feature = "delta", feature = "tcn"))]
mod syntax;
#[cfg(feature = "tcn")]
pub mod tcn;
mod token;
pub mod uri;
mod version;
#[cfg(feature = "webdav")]
pub mod webdav;

#[doc(inline)]
pub use header::{HeaderMap, HeaderName, HeaderValue};
pub use message::{Request, RequestHead, Response, ResponseHead};
pub use method::{InvalidMethod, Method};
pub use status::{InvalidStatusCode, StatusCode};
#[doc(inline)]
pub use uri::{Authority, PathAndQuery, Scheme, Uri};
pub use version::Version;
