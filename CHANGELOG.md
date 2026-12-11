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
- `hypertxt-h2`: the HTTP/2 framing layer (`frame`): decoding and encoding
  of every RFC 9113 frame type with the checks a frame needs on its own.
- `hypertxt-h2`: HPACK field compression (`hpack`, RFC 7541) with bounded
  decoding of untrusted field blocks.
- `hypertxt-h2`: the sans-I/O connection state machine (`conn`) for
  clients and servers, mapping messages onto the `hypertxt-core` heads,
  with flow control driven by the application and limits against abusive
  peers. Server push is not supported.
- `hypertxt-h2`: starting a connection from an HTTP/1.1 `Upgrade: h2c`
  (`Connection::client_upgraded`, `Connection::server_upgraded`,
  `Config::upgrade_settings`).
