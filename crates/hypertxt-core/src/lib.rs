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

#![no_std]

extern crate alloc;

pub mod header;
mod message;
mod method;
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
