# Changelog

Release notes are maintained here. Each version section (`## X.Y.Z` or
`## X.Y.Z-beta.N`) is used verbatim for its GitHub release and covers every
published crate of the workspace (docs/Maintenance.md#releases).

## Unreleased

- `hypertxt`: incremental delivery (RFC 10036) in the high-level API. The
  client and server docs state that bodies are never buffered whole, so a
  request and its response marked `Incremental: ?1` carry content in both
  directions at once; integration tests check it over HTTP/1.1 and h2c,
  and the Docker end-to-end matrix runs an incremental `POST` from curl
  and from hypertxt to the hypertxt server, whose echo of the first piece
  the hypertxt client waits for before sending the second.
- `hypertxt-core`: incremental forwarding (RFC 10036) in the
  `incremental` module and feature (needs `sf`; on by default in
  `hypertxt`, re-exported as `hypertxt::incremental`): reading and writing
  the `Incremental` field (only a Boolean counts, parameters are ignored),
  and the 501 and 429 refusals of RFC 10036 §4 with their `Proxy-Status`
  field; `HeaderName::INCREMENTAL` and `HeaderName::PROXY_STATUS`.
- `hypertxt`: QUERY (RFC 10008) in the high-level API. `Client::query`
  sends a QUERY request with its required `Content-Type`, and, when the
  content is held in memory, retries it on a stale pooled connection like
  any idempotent request; with the
  `query` feature, `server::query::check` and `server::query::refusal`
  answer a QUERY request that fails the checks of RFC 10008 §2.1 with 400
  or 415 and `Accept-Query`. The Docker end-to-end matrix sends QUERY from
  curl and from hypertxt to the hypertxt server over HTTP/1.1 and h2c.
- `hypertxt-core`: the QUERY method (RFC 10008). `Method::QUERY`, safe
  and idempotent, in every build; the `query` module and feature (needs
  `sf`; on by default in `hypertxt`, re-exported as `hypertxt::query`)
  with the `Accept-Query` field (`AcceptQuery`, `MediaRange`), media type
  parsing (`MediaType`), the request checks of RFC 10008 §2.1
  (`check_request`: 400 without a valid `Content-Type`, 415 outside
  `Accept-Query`) and `redirect_method` (§2.5);
  `HeaderName::ACCEPT_QUERY`.
- `hypertxt-core`: Structured Field Values for HTTP (RFC 9651) in the
  `sf` module, behind the `sf` feature (on by default in `hypertxt`, which
  re-exports it as `hypertxt::sf`): parsing of Items, Lists and
  Dictionaries, also from several field lines, and canonical
  serialization, tested against the HTTP working group's
  structured-field-tests.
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
- Docker end-to-end tests: `hypertxt-e2e` also runs `h2c` with prior
  knowledge as a client against nginx and Apache httpd and as a server
  for curl.
