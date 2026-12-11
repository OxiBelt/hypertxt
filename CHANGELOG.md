# Changelog

Release notes are maintained here. Each version section (`## X.Y.Z` or
`## X.Y.Z-beta.N`) is used verbatim for its GitHub release and covers every
published crate of the workspace (docs/Maintenance.md#releases).

## Unreleased

- Repository foundation: workspace and crate layout, MSRV 1.100.0, CI,
  Docker end-to-end matrix and crates.io release automation. No library
  functionality yet.
- `hypertxt-core`: the shared HTTP types (`Method`, `StatusCode`,
  `Version`, `HeaderName`, `HeaderValue`, `HeaderMap`, `Scheme`,
  `Authority`, `PathAndQuery`, `Uri`, `RequestHead`, `ResponseHead`,
  `Request` and `Response`), re-exported at the root of `hypertxt`.
- `hypertxt-h1`: HTTP/1.1 message syntax without I/O: request and response
  heads, trailer sections, body framing that refuses ambiguous
  `Content-Length` and `Transfer-Encoding` combinations, the chunked
  transfer coding and limits on peer-controlled input; and the
  `ServerConnection` and `ClientConnection` state machines (persistent
  connections, pipelined requests answered in order, `100-continue`,
  `Upgrade` and `CONNECT`).
