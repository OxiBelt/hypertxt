//! Protocol-independent HTTP types shared by the hypertxt crates.
//!
//! This crate will hold what every protocol layer and the high-level API
//! have in common: methods, status codes, header fields, request and
//! response heads, bodies and errors (RFC 9110 semantics). The protocol
//! crates (`hypertxt-h1`, `hypertxt-h2` and later `hypertxt-h3`) map their
//! wire formats onto these types, so code written against them does not
//! depend on the negotiated HTTP version.
//!
//! The crate is a scaffold: it has no items yet. See the
//! [roadmap](https://github.com/OxiBelt/hypertxt/blob/main/docs/Roadmap.md).
