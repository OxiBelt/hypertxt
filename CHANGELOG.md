# Changelog

Release notes are maintained here. Each version section (`## X.Y.Z` or
`## X.Y.Z-beta.N`) is used verbatim for its GitHub release and covers every
published crate of the workspace (docs/Maintenance.md#releases).

## Unreleased

- Docker end-to-end tests: WebDAV and Early Hints scenarios. curl and the
  hypertxt WebDAV client run the same requests (collections, files,
  properties, `COPY`, `MOVE` and locks) against nginx's WebDAV module,
  Apache httpd's mod_dav and the hypertxt file system server; curl and the
  hypertxt client read 103 (Early Hints) from the hypertxt server and,
  on HTTP/2, from httpd. The
  httpd suite moves to the Debian httpd image, whose APR has the DBM
  driver that mod_dav_fs needs for dead properties.
- `hypertxt-core`: the `tcn` feature (passed on by `hypertxt`) with
  `tcn`, transparent content negotiation (RFC 2295): `Negotiate`, `TCN`
  and `Variant-Vary`, structured entity tags, list and choice responses,
  506 (Variant Also Negotiates) for a variant that negotiates too, and
  feature negotiation: feature sets, predicates, features attributes and
  `Accept-Features`; and `Alternates` with its variant descriptions.
- `hypertxt-core`: the `delta` feature (passed on by `hypertxt`) with
  `delta`, the negotiation of delta encoding (RFC 3229): `A-IM`, `IM`,
  `Delta-Base`, delta requests and the 226 (IM Used) and 406 heads,
  without the delta and compression formats.
- `hypertxt-core`: the `patch` feature (passed on by `hypertxt`) with
  `patch::AcceptPatch`, the `Accept-Patch` field of RFC 5789 and its 415
  answer; the `early-data` feature with `early_data`, the `Early-Data`
  field and 425 (Too Early) of RFC 8470, and `server::RejectEarlyData` in
  `hypertxt`; and `legal`, 451 answers with a `blocked-by` link (RFC
  7725).
- `hypertxt` (`webdav`): `webdav::FileSystem` supports locking (RFC
  4918 class 2): `LOCK` and `UNLOCK`, lock tokens in `If`, 423 for writes
  without the tokens of the locks they change, `DAV:lockdiscovery` and
  `DAV:supportedlock`, with limits on the lock count and timeout.
- `hypertxt` (`webdav`): `webdav::FileSystem`, a class 1 WebDAV server
  `Service` over a directory (`GET`, `HEAD`, `PUT`, `DELETE`, `MKCOL`,
  `COPY`, `MOVE`, `PROPFIND`, `PROPPATCH` with in-memory dead properties
  and `If` entity tags) that keeps requests under its root, refuses
  symbolic links and bounds request, upload, listing and property sizes.
- `hypertxt` (`webdav`): `webdav::DavClient`, the WebDAV methods of RFC
  4918 and RFC 5842 on `Client` (`OPTIONS` compliance classes,
  `PROPFIND`, `PROPPATCH`, `MKCOL`, `DELETE`, `COPY`, `MOVE`, `LOCK` and
  refresh, `UNLOCK`, `BIND`, `UNBIND`, `REBIND`), with `DAV:error`
  conditions and 207 answers as errors and a response body size limit.
  `hypertxt-core` adds `webdav::Resource`, the common properties of a
  resource read from a `PROPFIND` answer.
- `hypertxt-core` (`webdav`): `LockTable`, the write locks of a WebDAV
  server without I/O or clock: conflicts between exclusive and shared
  locks of depth 0 and infinity, refresh, `UNLOCK`, expiry, the locks
  covering a resource, the lock tokens a write must submit (one for each
  locked resource it changes), and the creator of each lock (RFC 4918
  §6, §7, §9.10, §9.11); `urn_uuid` makes lock tokens from random bytes.
- `hypertxt-core` (`webdav`): the WebDAV header fields: `If` (RFC 4918
  §10.4) with its evaluation against the caller's resource state and
  the state tokens it submits, `DAV` compliance classes, `Destination`
  and `Lock-Token`, and the `Simple-ref` and `Coded-URL` forms they use.
- `hypertxt-core` (`webdav`): the WebDAV request and response bodies of
  RFC 4918 and RFC 5842 (`PropFind`, `PropPatch`, `MultiStatus`,
  `LockInfo`, `LockDiscovery`, `SupportedLock`, `Condition`, `Bind` and
  the binding properties) and the `Depth`, `Timeout` and `Overwrite`
  values.
- `hypertxt-core`: the `webdav` feature (passed on by `hypertxt`) and
  `webdav::xml`, the XML reader and writer of WebDAV bodies: namespaces
  resolved to expanded names, no document type declarations or entities
  beyond the predefined ones, UTF-8 only, bounded depth and counts, and
  no recursion.
- `hypertxt`: interim responses in the high-level API, in HTTP/1.1 and
  `h2c`: a service sends 103 (Early Hints, RFC 8297) and other 1xx
  responses before its final response through `server::Informational`,
  and `Client::request_with_informational` passes the interim responses
  it receives to a callback. New error kind `ErrorKind::Informational`.
- `hypertxt-core`: the WebDAV methods (RFC 4918) and binding methods
  (RFC 5842) as `Method` constants, safe and idempotent as the IANA method
  registry records them; the status codes 207, 208, 226, 423, 424, 425,
  451, 506, 507, 508 and 511 (RFC 4918, 5842, 3229, 8470, 7725, 2295 and
  6585); and the field names of PATCH, Early-Data, WebDAV, delta encoding
  and transparent content negotiation. 102 (Processing) gets no constant,
  since RFC 4918 removed it. The HTTP/1.1 client now sends the idempotent
  WebDAV methods again, once, when a pooled connection turns out to be
  closed, as it does for `PUT` and `DELETE`; a repeated `COPY` or `MOVE`
  may then report a different status, such as 404 when the first attempt
  had moved the source.
- x86-64 builds of the repository (tests, CI and the Docker end-to-end
  image) target x86-64-v3 as their minimum CPU through
  `.cargo/config.toml`.
- The crates require the x86-64-v3 CPU level on x86-64: `hypertxt-core`
  does not compile for x86-64 without its target features, so
  applications build with `-C target-cpu=x86-64-v3`.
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
- `hypertxt`: the high-level HTTP/1.1 API on Tokio: `client::Client` with
  a connection pool, `server::Server` and `server::serve_connection` with
  `server::Service`, streamed `Body`, time limits against idle and slow
  peers, and an upgrade hook.
- Docker end-to-end tests: `hypertxt-e2e` runs HTTP/1.1 as a client
  against nginx and Apache httpd and as a server for curl.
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
- `hypertxt`: the server speaks HTTP/2 over cleartext (`h2c`) with prior
  knowledge or after `Upgrade: h2c`, with concurrent streams, flow
  control following the service's reads, and `Builder::http2` and
  `Builder::http2_config`. `ErrorKind` gains `Http2`, `Http2Stream` and
  `Http2Send`.
- `hypertxt`: the client speaks HTTP/2 over cleartext with prior
  knowledge (`client::Builder::http2_prior_knowledge`), with one shared
  connection per host; requests a closing connection did not send go to
  a new one, and small in-memory requests the server refused unprocessed
  are sent once more.
- Fuzzing: a cargo-fuzz project (`fuzz/`, outside the workspace) with
  property-checking targets for the `hypertxt-core` parsers, the HTTP/1.1
  heads, chunked coding and connection state machines, and the HTTP/2
  frames, HPACK and connection state machine; a Fuzz workflow that fuzzes
  changed targets on pull requests and every target weekly, sealing
  findings to the maintainers' certificate; and a stable-toolchain check
  of the harnesses in the Rust workflow.
- Docker end-to-end tests: `hypertxt-e2e` also runs `h2c` with prior
  knowledge as a client against nginx and Apache httpd and as a server
  for curl.
