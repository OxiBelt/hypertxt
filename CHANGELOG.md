# Changelog

Release notes are maintained here. Each version section (`## X.Y.Z` or
`## X.Y.Z-beta.N`) is used verbatim for its GitHub release and covers every
published crate of the workspace (docs/Maintenance.md#releases).

## Unreleased

- `hypertxt-core`: Structured Field Values for HTTP (RFC 9651) in the
  `sf` module, behind the `sf` feature (on by default in `hypertxt`, which
  re-exports it as `hypertxt::sf`): parsing of Items, Lists and
  Dictionaries, also from several field lines, and canonical
  serialization, tested against the HTTP working group's
  structured-field-tests.
- `hypertxt-core`: the common field value syntax of RFC 9110 §5.6
  (`field`): comma-separated lists, tokens, quoted strings, comments,
  parameters and weights; and the field names of RFC 9110 and RFC 9111 as
  `HeaderName` constants.
- `hypertxt-core`: the RFC 4648 data encodings (`encoding`): base64,
  base64url, base32, base32hex and base16, with and without padding, and
  strict canonical decoding.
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
- Extended `CONNECT` (RFC 8441), feature `extended-connect`:
  `RequestHead::protocol` in `hypertxt-core`,
  `SETTINGS_ENABLE_CONNECT_PROTOCOL` and `:protocol` in `hypertxt-h2`,
  and tunnels such as WebSockets in the bodies of the `h2c` client and
  server of `hypertxt` (`server::Builder::extended_connect`). `CONNECT`
  streams refuse content lengths and trailers where RFC 9110 and RFC 9113
  forbid them, and a plain `CONNECT` needs an authority with a port.
- Extensible priorities (RFC 9218), feature `priority`: the `Priority`
  field in `hypertxt_core::priority`, `PRIORITY_UPDATE`,
  `SETTINGS_NO_RFC7540_PRIORITIES` and a response `Scheduler` in
  `hypertxt-h2`, and the `h2c` server of `hypertxt` sends responses in
  the order of their priorities.
- Alternative services (RFC 7838), feature `alt-svc`: the `Alt-Svc`
  field and a bounded cache of advertised alternatives in
  `hypertxt_core::alt_svc`, re-exported as `hypertxt::alt_svc`, and the
  `ALTSVC` frame in `hypertxt-h2` (`Event::AltSvc`,
  `Connection::send_altsvc`); the server advertises alternatives
  (`server::Builder::alt_svc`) and the client keeps what servers advertise
  (`Client::alternatives`, `Client::network_changed`) without connecting
  to them.
- The WebSocket Protocol (RFC 6455) in the new crate `hypertxt-ws`, without
  I/O: the opening handshake over HTTP/1.1 and over an HTTP/2 extended
  `CONNECT` (`handshake::ClientHandshake`, `handshake::ServerHandshake`),
  frame headers, masking and close payloads (`frame`), and the connection
  state machine (`conn::Connection`): messages, fragments, control
  frames, UTF-8 checks, a message size limit and the closing handshake.
- WebSocket connections on Tokio, feature `ws` of `hypertxt` (which also
  re-exports `hypertxt-ws` as `hypertxt::ws`): `websocket::WebSocket`
  with its `Sender` and `Receiver` halves, `Client::websocket` and
  `Client::websocket_with` for `ws://` URIs, and `websocket::Accept` and
  `websocket::Upgrade` for services, over HTTP/1.1 `Upgrade` and, with
  `extended-connect`, over `h2c` (RFC 8441). `server::Upgraded::deliver`
  hands a connection over for callers of `serve_connection`, and
  `server::Upgraded` is now `#[non_exhaustive]`; new error kinds
  `WebSocketHandshake`, `WebSocket` and `WebSocketSend`.
- The `ORIGIN` frame (RFC 8336), feature `origin-frame` of `hypertxt-h2`
  and `hypertxt`: `frame::OriginFrame`, `frame::encode_origin`, the
  bounded `origin::OriginSet`, `Config::initial_origin`,
  `Connection::origin_set`, `Connection::origin_misdirected`,
  `Connection::send_origin` and `SendError::InvalidOrigin`, for `h2`
  connections; without an initial origin, as over `h2c` (the `hypertxt`
  client clears it), the frame is ignored.
