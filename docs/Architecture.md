# Architecture

whitetext is an HTTP library with two levels of API:

- **Low level**: one crate per protocol version that implements its wire
  format and connection state machine. These crates are meant to be usable
  on their own by applications, proxies and test tools that drive the I/O
  themselves.
- **High level**: a client and a server in the `whitetext` crate that
  negotiate the protocol version, manage connections and drive the low-level
  layers.

This document records the structure; the [roadmap](Roadmap.md) tracks
which layers are implemented.

## Crates

| Crate | Level | Contents | Published |
|---|---|---|---|
| `whitetext-core` | shared | Methods, status codes, versions, header fields, target URI components, request and response heads, field value syntax, dates, media types, entity tags (RFC 9110), URI references, resolution, normalization and percent-encoding (RFC 3986), data encodings (RFC 4648), and by feature authentication (`auth`), HTTP caching (`cache`), conditional requests (`conditional`), content negotiation (`negotiation`), range requests (`range`) and redirects (`redirect`); optional field syntaxes by feature ([Header fields](#header-fields)); `no_std` with `alloc` | yes |
| `whitetext-h1` | low | HTTP/1.1 message syntax, body framing, persistent connections, `Upgrade` (RFC 9112) | yes |
| `whitetext-h2` | low | HTTP/2 framing, HPACK, streams, flow control, settings (RFC 9113, RFC 7541) | yes |
| `whitetext-ws` | low | The WebSocket Protocol (RFC 6455): opening handshake over HTTP/1.1 and HTTP/2 (RFC 8441), framing, the connection state machine, `ws` and `wss` URIs with their well-known URIs (RFC 8307); `no_std` with `alloc` | yes |
| `whitetext-h3` | low | Placeholder for HTTP/3 (RFC 9114) | no |
| `whitetext-security` | low | HTTP authentication schemes, message signatures, digests and encrypted content coding, behind a cryptography provider interface | yes |
| `whitetext` | high | Client and server API; re-exports the low-level crates by feature | yes |
| `whitetext-e2e` | test tool | HTTP peer of the [Docker end-to-end tests](../tests/e2e/README.md) | no |

The cargo-fuzz project in `fuzz/` is not a workspace member: it depends on
`whitetext-core`, `whitetext-h1`, `whitetext-h2`, `whitetext-ws` and
`whitetext-security` by path and fuzzes their untrusted-input surfaces
([Fuzz targets](../fuzz/README.md)).

The dependency graph points one way: `whitetext` depends on the protocol
crates and re-exports `whitetext-core` at its root, and each protocol crate
depends on `whitetext-core` once it has items. No protocol crate depends on
another, and the shared types do not depend on any protocol.
Of the workspace crates, `whitetext-security` depends on `whitetext-core`
only; it is re-exported as `whitetext::security` by the `security`
feature. Dependencies
are declared when the first item that uses them lands (Cargo warns about
unused ones).

## Protocols

| Protocol | Transport | How it is selected | Crate | Status |
|---|---|---|---|---|
| HTTP/1.1 | TCP or TLS | Default; ALPN `http/1.1` over TLS | `whitetext-h1` | Implemented over TCP; TLS planned |
| HTTP/2 (`h2`) | TLS | ALPN `h2` | `whitetext-h2` | Planned |
| HTTP/2 (`h2c`) | TCP | Prior knowledge of HTTP/2 support; HTTP/1.1 `Upgrade: h2c` | `whitetext-h2` | Implemented; the client uses prior knowledge only |
| HTTP/3 | QUIC | ALPN `h3`, `Alt-Svc` / HTTPS records | `whitetext-h3` | Waits for the QUIC library |

`h2c` means prior knowledge first. RFC 9113 deprecates the HTTP/1.1
`Upgrade: h2c` mechanism of RFC 7540, but older peers such as
`curl --http2` still use it, so `whitetext-h2` can also start a connection
from an upgrade (see [Upgrade](#upgrade-from-http11)).

## I/O model

The low-level crates are sans-I/O state machines, like the connections of
`browntls-core`: the caller feeds them the bytes read from a transport,
takes events out, sends messages in, and writes the bytes they produce.
They never block, spawn or time out on their own, so they work over any
transport and runtime, and they bound what a peer can make them buffer.
`whitetext-core` is `no_std` with `alloc`; the protocol crates use `std`.

The high-level API of `whitetext` drives them on Tokio, as `browntls-tokio`
does for `browntls-core`:

- `client::Client` sends requests over a pool of persistent connections;
  each exchange runs in a task that streams the request body out and the
  response body in, and a request whose body is in memory is sent again
  once when a pooled connection turns out to be closed. With HTTP/2 prior
  knowledge on, requests to a host share one `h2c` connection driven by a
  task of its own, which takes requests through a bounded channel, holds
  those beyond the server's concurrency limit; requests a closing
  connection did not send go to a new one, small in-memory requests the
  server refused unprocessed are sent once more, and complete responses
  are still delivered after the connection ends;
- `server::Server` accepts connections and answers requests with a
  `server::Service` (an async function from request to response), one
  task per connection, with time limits on idle connections and slow
  request heads; `server::serve_connection` serves one connection over
  any transport, and connections that switch protocols are handed to an
  `on_upgrade` hook. With HTTP/2 on, a connection that starts with the
  HTTP/2 preface, or an HTTP/1.1 request without content that asks for
  `Upgrade: h2c`, continues in HTTP/2: the connection task polls the
  transport and, for each stream, a future that runs the service call
  and then streams the response body, and moves what became ready
  through the connection state machine. Request data is released to the
  peer's flow control as it enters the body's channel of a few frames,
  response data enters the connection only while little output waits to
  be written, and input is not read while much output waits;
- `Body` is a body in memory or streamed through a bounded channel, so a
  peer is read only as fast as its body is consumed.
- interim responses other than 100 (Continue), such as 103 (Early Hints,
  RFC 8297), go from a service through the request's
  `server::Informational` sender, a bounded channel that the connection
  task drains before it sends the final response; the client passes them
  to the callback of `Client::request_with_informational`.

HTTP/1.1 is the first protocol of the high-level API; the server and the
client also speak `h2c`, and HTTPS and `h2` come with the TLS
integration.

## HTTP/2 (`whitetext-h2`)

`whitetext-h2` is sans-I/O: it never reads or writes a socket. The caller
hands it the bytes it received and sends the bytes it produces, so the same
code serves any transport, runtime or test harness. It is built in layers,
each usable on its own:

| Module | Contents | Status |
|---|---|---|
| `frame` | Frame header, the ten RFC 9113 frame types and unknown ones, decoding with the checks a frame needs on its own, encoding | Done |
| `hpack` | HPACK (RFC 7541): static and dynamic tables, integer, string and Huffman coding, `Encoder` and `Decoder` | Done |
| `conn` | The connection state machine for clients and servers: preface, settings, streams, flow control, field validation, mapping onto `whitetext-core` heads, abuse limits | Done (no server push) |

`frame::decode_frame` reads one frame from the front of a buffer and returns
the frame, borrowing its payload, or the error RFC 9113 §4 and §6 call for
on a frame of its own: a connection error (`GOAWAY`) or a stream error after
which decoding goes on. How a stream error is answered depends on the
stream's state, which only the connection layer knows: an idle stream cannot
be reset (§6.4), and a `WINDOW_UPDATE` on an idle stream is a connection
error (§5.1). The decoder checks the length against the advertised
`SETTINGS_MAX_FRAME_SIZE` as soon as the header is there, the stream
identifier each type allows, fixed payload sizes, padding (padding at least
as long as the payload is a `PROTOCOL_ERROR`) and the ranges of the known
settings. The reserved bits of stream identifiers and window increments are
ignored. The deprecated priority fields are parsed only to reject a stream
that depends on itself (RFC 7540 §5.3.1). A `HEADERS` frame that does is
returned as is: its field block must still be decoded to keep the HPACK
state in step, so the connection layer resets the stream.

The connection layer checks what depends on connection or stream state or
on the endpoint's role: which frames a stream may receive, field block
continuation, flow control, a client receiving `SETTINGS_ENABLE_PUSH` set to
1, and a `PUSH_PROMISE` received by a server, with push disabled or with an
invalid promised stream.

The encoders write no padding and no priority fields, split a field block
that does not fit one frame into `CONTINUATION` frames, and refuse
(`EncodeError`) a frame the peer would have to reject: a stream frame on
stream 0, a push promise on a server-initiated stream or of a stream that
is not server-initiated, a window increment out of range, a setting value
out of range or an oversized payload.

### HPACK

Each direction of a connection has its own compression context: an endpoint
encodes with `hpack::Encoder` and decodes the peer's blocks with
`hpack::Decoder`. Field blocks are decoded whole and in the order they
arrive. The decoder bounds what a peer controls:

- integers above 2^32 - 1, or with more than five continuation octets, are
  refused, so a run of zero continuation octets cannot loop;
- string lengths must fit in the block, Huffman strings must not contain
  EOS and must end in at most seven padding bits, all ones (RFC 7541 §5.2);
- table indexes must exist; the dynamic table never exceeds the size this
  endpoint advertised (`SETTINGS_HEADER_TABLE_SIZE`), and an entry larger
  than the table empties it (§4.4);
- dynamic table size updates must come first in a block, at most two of
  them, within the advertised size; after the advertised size is lowered,
  the next block must start with one (§4.2);
- the decoded list is bounded by a maximum field list size counted as
  `SETTINGS_MAX_HEADER_LIST_SIZE` counts it, which callers set even when
  they advertise none. A block over it is still decoded to the end, so that
  the dynamic table stays in step, but fields past the limit are dropped,
  and table entries they refer to are not copied unless an indexed literal
  needs them for the table. That error is a stream error
  (`DecodeError::HeaderListTooLarge`); every other decoding error is a
  connection error (`COMPRESSION_ERROR`).
- A decoder starts at the initial table size of 4,096 octets, which the
  peer's encoder uses until it acknowledges another
  `SETTINGS_HEADER_TABLE_SIZE`; the connection layer applies the new size
  on the acknowledgement (RFC 9113 §4.3.1). Since an indexed literal copies
  up to a table entry per few input octets, the table size also bounds the
  decoding work per octet, and the connection layer bounds the size of a
  buffered field block.

The encoder signals table size changes the peer's settings call for at the
start of the next block (the smallest size since the last block, then the
final one), and can be given a lower limit than the peer allows. It indexes
fields unless their values change with nearly every message (`:path`,
`content-length`, dates, validators and similar) or the entry would take
more than three quarters of the table. Fields marked sensitive,
`authorization`, `proxy-authorization` and cookies shorter than 20 octets
are sent as never-indexed literals (§7.1.3), and the decoder reports which
fields arrived that way so that an intermediary can keep them so. Strings
are Huffman-coded when that is shorter. The Huffman table is generated from
the RFC 7541 text and the decoder relies on the code being canonical, which
the generator checked. Every block an encoder produces must be sent, in
order, so the connection layer checks that a block can be sent before
encoding it. The encoder's own limit bounds its table whatever size the
peer allows.

### Connection

`conn::Connection` is one endpoint, created with `Connection::client` or
`Connection::server` and a `conn::Config`. The caller hands received bytes
to `recv`, sends what `pending_transmit` returns and reports it with
`consume_transmit`, and takes `Event`s from `poll_event`: requests (server),
interim and final responses (client), data, trailers, resets, `GOAWAY`,
ping acknowledgements and settings changes. `send_request`,
`send_response`, `send_data`, `send_trailers`, `reset_stream`, `ping`,
`go_away` and `abort` queue what the application sends. Requests and
responses are `whitetext_core::RequestHead` and `ResponseHead`; bodies are
bytes.

- Preface and settings: a client queues the preface and its settings when
  created, a server its settings; the peer's first frame must be `SETTINGS`.
  Increases of our settings (initial stream window, HPACK table size)
  apply at once, since the peer may use them before its acknowledgement
  arrives; decreases apply once it acknowledges them. A
  client sends `SETTINGS_ENABLE_PUSH` 0 and refuses `PUSH_PROMISE` and a
  server enabling push; a server refuses `PUSH_PROMISE` and never pushes.
- Streams (RFC 9113 §5.1): a frame on an idle stream other than `HEADERS` and
  `PRIORITY` is a connection error, as is a stream identifier that goes
  backwards or has the wrong parity. Frames on streams this endpoint reset
  lately (the last 1,024) are ignored, since they may have been in flight; on
  other closed streams (closed by the peer's `RST_STREAM` or `END_STREAM`, or
  forgotten), `DATA` resets the stream with `STREAM_CLOSED` and `HEADERS` is a
  connection error, while `PRIORITY`, `WINDOW_UPDATE` and `RST_STREAM` are
  ignored. A `PRIORITY` frame that is invalid on its own resets even an idle
  stream, the stream error of RFC 7540 §5.3.1 that h2spec checks, although RFC
  9113 §6.4 never resets idle streams; other frames on idle streams are
  connection errors. A field block must be followed by its `CONTINUATION` frames
  and nothing else. A new stream beyond `max_concurrent_streams` is refused with
  `REFUSED_STREAM`, which the peer may retry.
- Flow control (§5.2, §6.9): received data counts against the stream and
  connection windows until the application calls `release_capacity`;
  `WINDOW_UPDATE` frames are sent once half a window was released, and the
  connection window is raised to `connection_window_size` at the start.
  Padding is released at once, as is data the application will never see
  (reset or closed streams). `send_data` takes what the peer's windows
  allow, and a change of the peer's `SETTINGS_INITIAL_WINDOW_SIZE` moves
  every stream window, possibly below zero. Windows above 2^31 - 1 are flow
  control errors.
- Messages (§8): received field sections are checked as §8.2 and §8.3
  require (lowercase names, no connection-specific fields, `te` only with
  `trailers`, no whitespace around values, pseudo-header fields first, once,
  only the ones of a request or response, `CONNECT` with `:authority` only,
  `:path` `*` only for `OPTIONS`, `host` agreeing with `:authority`, no 101,
  no `END_STREAM` on 1xx, trailers ending the stream without pseudo-header
  fields), and `content-length` must match the data except in responses to
  `HEAD` and 204 and 304 responses, which must have no data at all. A
  malformed message resets its stream with `PROTOCOL_ERROR`. A client keeps
  a complete response that the server follows with `RST_STREAM`, which a
  server sends to stop a request body it does not need (§8.1). The data
  of a `CONNECT` stream is the tunnel's: `content-length` does not
  describe it (RFC 9110 §9.3.6). `:protocol` is accepted only as described
  in [Extended CONNECT](#extended-connect-rfc-8441). Outgoing heads get
  their pseudo-header fields from the head, and connection-specific fields
  are dropped.
- Limits (`conn::Config`): the field section size (`max_header_list_size`,
  answered with 431 by a server, with the HPACK state kept), the buffered
  field block (`max_field_block_size`, a connection error since the block
  cannot be skipped), streams cancelled beyond those completed
  (`max_cancelled_streams`, against the "rapid reset" attack; streams the
  peer makes this endpoint reset before it answered count too, against
  "MadeYouReset"), resets this endpoint sends for the peer's errors
  (`max_error_resets`), answers to pings and settings the peer does not
  read (`max_control_backlog`), and
  runs of empty `DATA` or `CONTINUATION` frames (`max_empty_frames`). Each
  ends the connection with `ENHANCE_YOUR_CALM`. A request the peer cancels
  before the application took it is dropped with its events and no
  `Reset` event, and streams answered with 431 earn no cancellation budget.
  Only answers that are still unsent count towards the control backlog,
  and dropping the events of a reset stream costs no scan of the queue.
- `GOAWAY` (§6.8): `go_away` lets open streams finish and ignores newer
  ones with every frame sent on them (their data still counts against the
  connection window); a received `GOAWAY` resets this endpoint's streams
  above its last stream with `REFUSED_STREAM`, and no stream can be opened
  after either.
  `is_closed` tells when the transport can be closed.

Not covered yet: server push, and the `SETTINGS` acknowledgement timeout
and other timers (the caller owns time). `HEADERS` on a lower peer stream
identifier that is not among the recently closed streams is a
`PROTOCOL_ERROR` (§5.1.1); one that is gets `STREAM_CLOSED`. Both end
the connection.

### Extensions

HTTP extensions are cargo features of the crate that implements them, as
in browntls: the sans-I/O part lives in `whitetext-core` or the protocol
crate behind the feature, and the `whitetext` crate passes the feature
through and adds the Tokio part, which lands after the sans-I/O part.
Without its feature, an extension costs nothing and the protocol behaves
as RFC 9113 alone says.

| Extension | Feature | Sans-I/O | Tokio | Status |
|---|---|---|---|---|
| Extended `CONNECT` (RFC 8441) | `extended-connect` | `whitetext-core`, `whitetext-h2` | `whitetext` | Done over `h2c` |
| Extensible priorities (RFC 9218) | `priority` | `whitetext-core`, `whitetext-h2` | `whitetext` | Done over `h2c` |
| Alternative services (RFC 7838) | `alt-svc` | `whitetext-core`, `whitetext-h2` | `whitetext` | Done over `h2c` and HTTP/1.1, without using alternatives |
| `ORIGIN` frame (RFC 8336) | `origin-frame` | `whitetext-h2` | waits for `h2` | Sans-I/O done; unused over `h2c` |

#### Extended CONNECT (RFC 8441)

`RequestHead::protocol` holds the `:protocol` pseudo-header field of an
extended `CONNECT` request, such as `websocket`; HTTP/1.1 refuses to write
a head that has one. With the `extended-connect` feature of `whitetext-h2`:

- a server with `Config::enable_connect_protocol` sends
  `SETTINGS_ENABLE_CONNECT_PROTOCOL` 1 and accepts `CONNECT` requests with
  `:protocol`, which must then have `:scheme` and `:path` like other
  requests, and an authority from `:authority` or else `host` (RFC 8441
  §4, RFC 9113 §8.3.1); `:protocol` on another method, or without the
  setting, makes the request malformed (`PROTOCOL_ERROR`);
- a client sends a head with a protocol only once the server's settings
  enabled it (`Connection::peer_enables_connect_protocol`), and
  `SendError::ExtendedConnectDisabled` otherwise, including before the
  server's first `SETTINGS` (`Connection::peer_settings_received`);
- a server that turns the setting back to 0 ends the connection with
  `PROTOCOL_ERROR` (§3);
- after a 2xx response, the `DATA` of the stream both ways is the tunnel,
  and `END_STREAM` closes it; the WebSocket Protocol (RFC 6455) that runs
  in it is not part of whitetext.

In the `whitetext` crate, `server::Builder::extended_connect` turns the
setting on, and the service gets the tunnel as the request body and answers
with the response body; a 2xx answer loses `Content-Length` and
`Transfer-Encoding`. The `h2c` client holds an extended `CONNECT` request
until the server's first `SETTINGS`, then sends it or fails it with
`SendError::ExtendedConnectDisabled`; the response body of a 2xx answer has
no length.

For every `CONNECT` stream, plain or extended (RFC 9110 §9.3.6, RFC 9113
§8.5): a request with a `content-length` above 0 is malformed, a 2xx
response cannot be sent with `content-length` or `transfer-encoding`, and a
client ignores them in a received one; trailers are malformed in a request
and after a 2xx response, and cannot be sent there. A plain `CONNECT`
needs an authority with a port.

#### Extensible priorities (RFC 9218)

`whitetext_core::priority` (feature `priority`, on the structured fields of
`sf`) holds `Priority`, an urgency from 0 to 7 and an incremental flag, and
`PriorityParams`, the parameters as received: the `Priority` field is a
Dictionary whose unknown members and values out of range or of another
type are ignored (§4), and a field that does not parse is ignored as a
whole (RFC 9651 §4.2). Missing parameters take their defaults in requests
and keep the client's value in responses (§8). With the `priority`
feature of `whitetext-h2`:

- each endpoint sends `SETTINGS_NO_RFC7540_PRIORITIES` 1, since it ignores
  the priority signals of RFC 7540, and a peer that changes the value of
  its first `SETTINGS` ends the connection with `PROTOCOL_ERROR` (§2.1);
- a server keeps the priority of each request, from its `Priority` field
  and then from each `PRIORITY_UPDATE` (`Connection::stream_priority`,
  `Event::PriorityUpdate`, at most one queued per stream, which reports
  the latest priority, so a flood of updates costs no memory). An update
  for a stream the client has not opened yet is kept, the latest one per
  stream, and applied when the stream opens. Priorities are kept for at
  most 128 such streams, but every one counts: the streams prioritized
  while idle and the open streams together may not exceed
  `max_concurrent_streams` (§7.1). Updates for closed streams, or streams
  whose response was sent, are ignored, as are values that do not parse.
  A change of `SETTINGS_NO_RFC7540_PRIORITIES` between the `HTTP2-Settings`
  of an h2c upgrade and the first `SETTINGS` frame is accepted;
- `PRIORITY_UPDATE` on a stream other than 0, for stream 0, for a push
  stream, or received by a client is a connection error (§7.1);
- a client sends one with `Connection::send_priority_update`;
- `priority::Scheduler` orders responses after §10: urgency first, then
  non-incremental responses in request order, then incremental ones in
  turn. Incremental responses thus wait for non-incremental ones of the
  same urgency, a case §10 says can be suboptimal.

In the `whitetext` crate, the `h2c` server moves the response bodies that
have data in hand into the connection in the scheduler's order, each turn
of its task: a response's priority is the client's
(`Connection::stream_priority`), with the parameters of the response's own
`Priority` field, if the service set one, replacing the client's (§8).
Each body moves at most one chunk of its channel per turn, which may
become several `DATA` frames as flow control allows, so the order decides
who goes first when flow control or the output buffer limit leaves room
for only some; a response without data in hand does not hold
back the ones after it. The client sends the `Priority` field like any
other, and the HTTP/1.1 server, which sends one response at a time, does
not schedule.

#### Alternative services (RFC 7838)

`whitetext_core::alt_svc` (feature `alt-svc`) parses and writes the
`Alt-Svc` field (§3) on the field syntax of RFC 9110 (`field`):

- `AltSvc` is `clear` or a list of `Alternative`s, the most preferred
  first. A value that holds `clear` is `Clear` whatever else it holds,
  since `clear` invalidates the rest of the reply too; otherwise a
  malformed element makes the whole value invalid, and
  `AltSvc::from_headers` ignores it.
- An `Alternative` is an ALPN protocol name, decoded from its percent
  encoding (lowercase hex digits accepted, uppercase written), an
  optional URI host and a port other than 0, `ma` (24 hours by default,
  at most 2^31 as for any `delta-seconds`, RFC 9111 §1.2.2) and
  `persist`. Protocol names and hosts have at most 255 bytes (RFC 7301
  §3.1). Other parameters and `persist` values other than `1` are
  ignored; an `ma` that is not `delta-seconds` makes the alternative
  stale, as invalid freshness information should be (RFC 9111 §4.2.1).
- `AltSvc::from_response` ignores the field of a 421 (Misdirected
  Request) response (§6).
- `alt_svc::Cache` keeps what each origin advertised (keyed by
  `alt_svc::origin`, the ASCII serialization of RFC 6454 §6.2), on a
  clock in seconds that the caller chooses: an advertisement replaces the
  origin's entries, its freshness shortened by the response's age
  (§3.1); `clear` removes them; `Cache::remove` drops an alternative that
  answered 421; `Cache::network_changed` keeps only the `persist` ones
  (§2.2). It holds at most 16 distinct alternatives per origin and the
  number of origins it was created with; a new origin in a full cache
  first drops the stale alternatives of every origin, then the origin
  whose last alternative expires first.

With the `alt-svc` feature of `whitetext-h2`, the `ALTSVC` frame (§4):

- a client reports one as `Event::AltSvc`: on stream 0 with the origin of
  the frame, normalized like `alt_svc::origin`, which the client ignores
  unless the connection is authoritative for it; on another stream for
  the origin of that stream's request, keeping the first 16
  alternatives, as many as the cache does. Frames on stream 0 without an
  origin (which must be `http` or `https`), on another stream with one,
  on a stream that is reset or whose response ended, or whose origin or
  field value does not parse are ignored;
- a payload too short for its origin is a `FRAME_SIZE_ERROR` (RFC 9113
  §4.2), of the connection on stream 0 and of the stream otherwise;
- a server ignores the frame, and sends one with
  `Connection::send_altsvc`, for an origin on stream 0 or on the stream
  of a request it is still answering, within the client's frame size.

In the `whitetext` crate, `server::Builder::alt_svc` advertises
alternatives in every response without an `Alt-Svc` field of its own,
except 421, interim responses and the 2xx response to a plain
`CONNECT`: as the field in HTTP/1.1, and in HTTP/2 as an `ALTSVC` frame
on the stream of the first response for each authority of a connection,
again once half the shortest `ma` passed, or as the field past 16
authorities. The client keeps what origins advertise in a cache of 256
origins by default (`client::Builder::alt_svc_origins`): the field of
every response but
421, aged by its `Age`, and over HTTP/2 the `ALTSVC` frames for the
connection's origin, the one origin a cleartext connection is
authoritative for. `Client::alternatives` returns the fresh ones and
`Client::network_changed` drops those without `persist`.

A client may use an alternative only with reasonable assurance that it
speaks for the origin, such as a TLS certificate (§2.1), so nothing in
whitetext connects to alternatives before TLS exists. The `Alt-Used`
request field (§5) has the syntax of `Authority`.

#### The `ORIGIN` frame (RFC 8336)

The `ORIGIN` frame (0xc) lets a server list the origins a client may use
an `h2` connection for: its Origin Set (§2.3). It applies only to `h2`;
over `h2c` a client MUST ignore it (§2.2), and so must a client talking to
a proxy. With the `origin-frame` feature of `whitetext-h2`:

- `frame::OriginFrame` reads the frame on stream 0 and `frame::encode_origin`
  writes one; a frame on another stream is ignored, and an entry longer
  than the rest of the payload is a `FRAME_SIZE_ERROR` unless a reserved
  flag (0x1 to 0x8) makes the client ignore the frame;
- `origin::OriginSet` is the set: uninitialized until the first frame
  without a reserved flag (0x1 to 0x8), which adds the initial origin
  (`https`, the TLS server name and the port) and the frame's origins;
  entries that are not `http` or `https` origins are skipped, a 421
  response removes the origin of its request (`misdirected`), and the set
  holds at most 128 origins of at most 269 octets;
- a client given `Config::initial_origin` processes the frames into
  `Connection::origin_set`, and `Connection::origin_misdirected` applies a
  421; without it, which is the only correct setting over `h2c`, the
  frames are ignored like any unknown frame;
- a server sends one with `Connection::send_origin` and ignores the ones
  it receives.

`origin::parse` and `origin::serialize` give the ASCII serialization of
origins (RFC 6454 §6.2) that `ALTSVC` uses too. Using the Origin Set to
choose connections (§2.4) needs certificates, so the `whitetext` client and
server leave the feature off until `h2` over TLS exists.

### Upgrade from HTTP/1.1

The HTTP/1.1 side of an upgrade (RFC 7540 §3.2) belongs to `whitetext-h1`:
the request with `Upgrade: h2c`, `Connection: Upgrade, HTTP2-Settings`
and one `HTTP2-Settings` field, and the 101 (Switching Protocols)
response. The connections then start in HTTP/2 with the request as
stream 1, sent and half closed:

- `Config::upgrade_settings` gives a client the `HTTP2-Settings` value,
  its settings in base64url, and `Connection::client_upgraded` the
  connection that sends the preface after the 101 response and receives
  the response on stream 1;
- `Connection::server_upgraded` checks the request: HTTP/1.1, `h2c` in
  `Upgrade`, `upgrade` and `http2-settings` in `Connection`, exactly one
  `HTTP2-Settings` field of at most 1,024 octets holding a valid
  `SETTINGS` payload, and no content. It applies the client's settings at
  once without an acknowledgement, and turns the HTTP/1.1 head into an
  `Event::Request` of stream 1: the authority from `host`, the scheme
  `http`, and the connection-specific fields, those that `connection`
  names and `HTTP2-Settings` dropped. It then expects the client
  preface. A server that gets `UpgradeError` answers the request in
  HTTP/1.1 instead.

A request with content is not upgraded: RFC 7540 would have its content
read in HTTP/1.1 before the switch while stream 1 is reported without
content, an inconsistency that a proxy could forward.

## WebSocket (`whitetext-ws`)

`whitetext-ws` holds the WebSocket Protocol (RFC 6455) without I/O, on the
heads of `whitetext-core`; it does not depend on `whitetext-h1` or
`whitetext-h2`, so the same code serves a connection opened with either.
Its updates are followed: RFC 8441 carries the opening handshake in an
HTTP/2 extended `CONNECT`, the close codes 1012 to 1014 registered with
IANA after RFC 6455 are accepted, and RFC 9110 replaces RFC 2616 for the
HTTP semantics (a 426 response carries `Upgrade`, and `Upgrade` in an
HTTP/1.0 request is ignored), RFC 8307 allows well-known URIs (RFC 8615)
in `ws` and `wss`, and RFC 7936 only changes the IANA procedure of the
subprotocol registry. `wss` needs TLS and waits for browntls. No extension
(§9) is negotiated: `permessage-deflate` (RFC 7692) is compression, which
whitetext leaves out for now, and a server declines an offer of it by
answering without `Sec-WebSocket-Extensions` (RFC 7692 §5).

WebSocket URIs (`uri`, §3): `WebSocketUri::parse` takes `ws` and `wss` (in
any case) with a host, an optional port, a path and a query, and refuses
other schemes, user information and fragments, which §3 forbids (a `#` in
the resource is written `%23`); it parses the rest as the equivalent `http`
or `https` URI of `whitetext-core`. It gives the /host/, the /port/ (80 or
443 by default), the /resource name/ (`/` for an empty path, `?` only
before a non-empty query) and the /secure/ flag, and `request_head` makes
the `GET` head with the `http` or `https` scheme that
`ClientHandshake::apply` turns into the handshake. The path and query are
checked as request targets are, and nothing is normalized.
`well_known_name` reads the registered name of a well-known URI (the first
segment after `/.well-known/`, RFC 8615 §3), none if a segment of the path
is `.` or `..`, which would resolve elsewhere; `WebSocketUri::well_known`
builds one from a `segment-nz` name other than `.` and `..`.

The opening handshake (`handshake`, §4):

- `ClientHandshake::http1` makes a `GET` with `Upgrade: websocket`,
  `Connection: Upgrade`, a `Sec-WebSocket-Key` from 16 octets that the
  caller draws from a source the server cannot predict, and
  `Sec-WebSocket-Version: 13`; `ClientHandshake::http2` makes an extended
  `CONNECT` with the `websocket` protocol, a scheme (`http` unless set)
  and no key. Both offer distinct subprotocols. `check` fails the
  connection unless the response is 101 with `Upgrade: websocket`,
  `Connection: upgrade` and the matching `Sec-WebSocket-Accept`
  (HTTP/1.1) or a 2xx (HTTP/2), names no extension, and chooses at most
  one subprotocol among those offered, in one field line.
- `ServerHandshake::is_websocket` tells which requests to route to it;
  `ServerHandshake::read` checks a request the same way (§4.2.1): an
  HTTP/1.1 `GET` with the upgrade fields and a key that decodes to
  16 octets, or an HTTP/2 extended `CONNECT`; an authority; version 13; and
  subprotocols that are tokens. `response` accepts it with 101 or 200 and a
  subprotocol among those offered. A failed request gets
  `HandshakeError::response`: 426 with `Sec-WebSocket-Version: 13`,
  `Upgrade` and `Connection` for another version, 400 otherwise.
- `accept_key` is the base64 of the SHA-1 digest of the key and the GUID;
  the crate's SHA-1 serves only this, which needs no collision resistance.

The framing (`frame`, §5.2) reads and writes frame headers, with lengths
in the fewest octets when writing and accepted in any number when reading,
and a 64-bit length with its top bit set refused; masks and unmasks
payloads in pieces; and reads and writes close payloads: empty, or a code
an endpoint may send (1000 to 1003, 1007 to 1014, 3000 to 4999) and a UTF-8
reason.

The connection (`conn`, §5 to §7) runs after the handshake, for a client
(`Connection::client`, given a source of masking keys the server cannot
predict, §5.3) or a server. The caller passes the octets it reads to
`recv` in any pieces, polls `Event`s (whole messages, pings, pongs and the
peer's close frame), sends with `send_text`, `send_binary`, `send_ping`,
`send_pong` and `close`, and writes `pending_transmit`. It enforces:

- masking: every frame from a client masked, none from a server;
- no reserved bits or opcodes, since no extension is negotiated;
- control frames final and at most 125 octets, possibly between the
  fragments of a message;
- fragments in order: a continuation only inside a message, a new message
  only after the last one ended;
- text in UTF-8, checked as it arrives so that invalid text fails at once,
  with a character allowed to span fragments (§8.1);
- `Config::max_message_size` (16 MiB by default) for a message, all
  fragments together, checked at each frame header (1009).

A broken rule fails the connection (§7.1.7): a close frame with 1002, 1007
or 1009 is queued, and `recv` keeps returning the `Error`. A ping is
answered with a pong until the peer's close frame, even after this
endpoint's (§5.5.2). While an automatic pong is in the output, the pong
for a later ping waits until it is written, and a still later ping
replaces the waiting one (§5.5.3 allows answering only the latest ping),
so a peer that never reads cannot grow the output, and octets of the
output never change once returned. Events are queued per `recv` call, so
the caller polls them after each one. A close frame is answered with the
same code, after which nothing is received and no pong is sent;
`is_closed` says when the transport may be closed, by the server first
(§7.1.1). Messages are sent
in one frame each.

### Tokio API (`whitetext::websocket`)

With the `ws` and `h1` features, `whitetext::websocket` runs a `whitetext-
ws` connection in a Tokio task of its own. A `WebSocket` is a handle to
that task: a bounded channel of commands (messages and pings) and one of
events, so sending and receiving can go on in separate tasks after
`split`. A close skips that queue: the task takes it with the commands
queued before it, whatever the output holds, and fails the senders still
waiting, so its deadline starts at once. The task reads only while the
application has room for events, takes commands only while less than 64
KiB of output waits, answers pings and the closing handshake, and fails
the connection as `whitetext-ws` says. After a close frame it waits at most
`CLOSE_TIMEOUT` (10 s) for the peer; after both close frames the server
closes the transport, and the client waits that long for it to (§7.1.1).
Dropping every handle closes with 1000 once the queued commands are
written, and gives the connection `CLOSE_TIMEOUT` to do so even if the
peer stops reading.

The transport is either the TCP connection after an HTTP/1.1 101
response, split into halves, or the request and response bodies of an
`h2c` extended `CONNECT` stream (RFC 8441), where finishing the outgoing
body (`END_STREAM`) takes the place of closing TCP. The output goes into
that body in pieces of at most 16 KiB, copied only once the body has
room.

- The client (`Client::websocket`, `Client::websocket_with`) maps `ws` to
  `http` and refuses `wss` until TLS. `Client::websocket` parses `ws` and
  `wss` URIs with `whitetext_ws::uri` and fails on an invalid one, such as
  one with a fragment (§4.1 step 1). Over HTTP/1.1 the handshake opens a
  connection of its own, never pooled, and checks the 101 response
  before the frames flow; with HTTP/2 prior knowledge it sends the
  extended `CONNECT` on the host's shared connection. Over HTTP/1.1 the
  client resolves the host itself and holds a lock per IP address and
  port from before the TCP connection until the handshake succeeded or
  failed, so at most one of its WebSocket connections to an address is
  CONNECTING at a time, whatever host name each used (§4.1 step 2); the
  lock is forgotten once nobody holds or waits for it. Keys and masks
  come from the operating system through `getrandom`, as RFC 6455 asks
  for a strong source of entropy (§10.3): masks are drawn 64 at a time,
  and a key or first batch of masks that cannot be drawn fails the
  handshake before the request is sent. Should a later batch fail, the
  connection goes on with masks from SipHash keyed with the standard
  library's `RandomState` rather than stop mid-connection.
- The server's service reads the handshake with `Accept::read`, which
  answers an invalid one with 400 or 426, and answers with the response of
  `Accept::accept`. Over HTTP/1.1 that response's body carries a one-shot
  channel: once the connection wrote the 101 response, `Server` hands the
  transport and the bytes read past the request to it
  (`Upgraded::deliver`, which callers of `serve_connection` use) before
  the `on_upgrade` hook sees other switches. The `Upgrade` the service
  got resolves to the `WebSocket` then. Over `h2c` the bodies are the
  transport at once.

## Header fields

Field syntaxes that only some applications need are optional modules of
`whitetext-core`, each behind a Cargo feature of the same name that the
`whitetext` crate passes through, as `browntls-core` and `browntls` do with
their features. They are sans-I/O: they parse field values into types and
serialize them back, and the protocol crates and the high-level API build
on them.

| Feature | Module | Contents | Status |
|---|---|---|---|
| `sf` | `sf` | Structured Field Values (RFC 9651): Items, Lists, Dictionaries, every bare item type, canonical serialization | Done |
| `ext-value` | `ext_value` | Extended parameter values (RFC 8187): `charset'language'value-chars`, decoding UTF-8 and ISO-8859-1, encoding UTF-8 | Done |
| `content-disposition` | `content_disposition` | `Content-Disposition` (RFC 6266): disposition type, `filename` and `filename*`, sanitized file names; enables `ext-value` | Done |
| `link` | `link` | Web Linking, the `Link` field (RFC 8288, which obsoletes RFC 5988): permissive parsing as in its Appendix B, building, common relation types; enables `ext-value` | Done |
| `uri-template` | `uri_template` | URI Templates (RFC 6570), levels 1 to 4: parsing and expansion | Done |
| `link-template` | `link_template` | The `Link-Template` field (RFC 9652): templated links in a Structured Field, expanded to `Link`s; enables `sf`, `uri-template` and `link` | Done |
| `iri` | `iri` | Internationalized Resource Identifiers (RFC 3987): IRI references on `uri::Reference`, resolution, mapping to URIs and back | Done; no IDNA, Unicode normalization or bidirectional checks, which need Unicode tables |
| `origin` | `origin` | The Web origin concept (RFC 6454): origins of URI references, comparison, ASCII serialization and the `Origin` field | Done; no IDNA and no Unicode serialization |
| `client-hints` | `client_hints` | HTTP Client Hints (RFC 8942): the `Accept-CH` field; enables `sf` | Done; the per-origin opt-in store of the client needs secure transports and waits for TLS |
| `deprecation` | `deprecation` | The `Deprecation` field (RFC 9745): a Structured Field Date, compared with a `Sunset` date; enables `sf` | Done |
| `sunset` | `sunset` | The `Sunset` field (RFC 8594): an HTTP-date in any of its formats, written as an IMF-fixdate, compared with the current time and a `Deprecation` date | Done |
| `json` | `json` | JSON (RFC 8259) for problem details and link sets: strict parsing with the I-JSON rules (RFC 7493) and a nesting limit, numbers kept as text, compact serialization | Done |
| `problem-details` | `problem_details` | Problem Details for HTTP APIs (RFC 9457, which obsoletes RFC 7807): `application/problem+json`, members of the wrong type ignored, extensions kept; enables `json` | Done; the XML format is not supported |
| `linkset` | `linkset` | Link sets (RFC 9264): `application/linkset` and `application/linkset+json`, converted to and from `Link`s; enables `link` and `json` | Done |
| `api-catalog` | `api_catalog` | API catalogs (RFC 9727): the `/.well-known/api-catalog` path, the profile, catalog documents and `api-catalog` links; enables `linkset` | Done; serving the well-known URI is meant for HTTPS and waits for TLS |
| `query` | `query` | The QUERY method (RFC 10008): `Accept-Query` and its media ranges (on the shared `MediaType`), request checks, redirect methods; needs `sf` | Done |
| `incremental` | `incremental` | Incremental forwarding (RFC 10036): the `Incremental` field, `Proxy-Status` refusals (RFC 9209); needs `sf` | Done |

`sf` parses exactly as RFC 9651 §4.2 says, without recursion and with
allocations proportional to the input, so the field size limits of the
protocol layers bound its cost; a field sent as several lines is parsed
as their combination. Byte Sequences accept missing padding and non-zero
pad bits, which §4.2.7 asks parsers not to refuse. The HTTP working
group's structured-field-tests run in its tests, as the uritemplate-test
suite does for `uri-template`. It is on by default in
`whitetext`.
## Proxies and tunnels

What intermediaries disclose and how tunnels are opened through them.
Each RFC is a cargo feature: a sans-I/O module of `whitetext-core`, which
the `whitetext` crate passes through and extends with the Tokio side.

| Feature | Module | Contents | Status |
|---|---|---|---|
| `forwarded` | `forwarded` | The `Forwarded` field (RFC 7239): elements with `for`, `by`, `host`, `proto` and extension parameters, node identifiers (IPv4, bracketed IPv6, `unknown`, obfuscated names and ports), lists over several field lines, appending an element as a new line; a malformed value or a repeated parameter invalidates the field. Tokio: `server::Builder::forwarded` with a `server::Forwarding` that sets what `for` and `by` disclose of the connection's addresses (nothing, `unknown`, a new obfuscated identifier per request, the IP address, or the address and port), `host`, `proto` and whether the incoming field is kept (a kept field that does not parse is removed) | Done |
| `proxy-status` | `proxy_status` | The `Proxy-Status` field (RFC 9209): members with String or Token names, `error` with every registered proxy error type (and `incremental_refused` of RFC 10036), their recommended status and whether only intermediaries generate them, `next-hop`, `next-protocol` (Token or Byte Sequence), `received-status`, `details`, extra parameters, trailer promotion; `next-hop-aliases` (RFC 9532) with its percent-encoding and DNS escapes; parameters of the wrong type are ignored; needs `sf`. Tokio: `whitetext::proxy_status::error_type` maps client errors (refused, reset and timed-out connections, unreachable addresses, failed name lookups, HTTP/1.1 and HTTP/2 errors, too large heads and bodies, incomplete responses) to error types, and `error_response` answers with the recommended status and the member, without the error message (§4) | Done |
| `cdn-loop` | `cdn_loop` | The `CDN-Loop` field (RFC 8586): entries with host or pseudonym identifiers and parameters, strict parsing, a lenient `count` of an identifier that garbage elsewhere in the field cannot hide (§3), appending an entry as a new line. Tokio: `server::DetectCdnLoop` answers a request that carries the CDN's identifier `max_hops` times (once by default) with 502 and `Proxy-Status: <id>; error=proxy_loop_detected` (RFC 9209), and adds the CDN's entry to the others before its service forwards them | Done |
| `well-known` | `well_known` | Well-known URIs (RFC 8615): registered names as `segment-nz`, the `/.well-known/` prefix only at the top of the path, splitting a path into the name and what follows, well-known URIs for `http`, `https`, `ws` and `wss` (RFC 8307). Tokio: `server::WellKnownRoutes` routes well-known names to fixed documents (at their own URI only; `GET` and `HEAD`, 405 otherwise) or handlers (which also take the paths below the name) and everything else to the wrapped service; `Client::well_known` fetches a name of an origin | Done |
| `capsule` | `capsule` | The Capsule Protocol (RFC 9297): variable-length integers (RFC 9000 §16), capsules, a streaming `Decoder` that buffers one capsule up to a maximum value length and skips longer ones without buffering them (§3.5), truncation at the end of the data stream (§3.3), the `DATAGRAM` capsule, `Capsule-Protocol` (§3.4) and the content fields and statuses that a message using the protocol must not have (§3.2); HTTP/3 datagrams wait for HTTP/3; needs `sf`. Tokio (with `h1`): `capsule::Tunnel` carries capsules over an HTTP/1.1 connection after 101 or the bodies of an `h2c` extended `CONNECT` stream (`extended-connect`), with `send`, `send_datagram`, `finish` (TCP write shutdown or `END_STREAM`), cancel-safe `recv` and `split`; `capsule::Accept` reads the carrier of a request for an upgrade token (`GET` with `Connection: upgrade` and the token in `Upgrade`, or `:protocol`), refuses others with 400 and answers with 101 or 200 and `Capsule-Protocol: ?1`; `Client::open_tunnel` sends such a request and sends no capsule before the response (RFC 9298 as updated by RFC 9484 and RFC 9931); refusals fail with `ErrorKind::TunnelRefused`, malformed streams and responses with `ErrorKind::Capsule`. The WebSocket and capsule tunnels share the crate-private `tunnel` transport and the server's `Upgraded::deliver` | Done |
| `connect-udp` | `connect_udp` | Proxying UDP in HTTP (RFC 9298): the `connect-udp` upgrade token (`Protocol::CONNECT_UDP`), URI templates of UDP proxies checked against every rule of §2 (level 3 or lower, absolute, variables only in the path and query, no `+`, `#`, `.`, `/` or `;` operators, ASCII 0x21-0x7E), the default `/.well-known/masque/udp/{target_host}/{target_port}/` template, expansion for a target (IPv6 colons percent-encoded) and matching of a request's path and query that finds the target (names, IPv4 and IPv6 addresses without zone identifiers, ports 1-65535), the HTTP/1.1 and HTTP/2 request rules (§3.2, §3.4) and responses (§3.3, §3.5), UDP payloads in HTTP Datagrams with Context ID 0 and their 65,527-byte bound (§5); needs `capsule` and `uri-template`. Tokio (with `h1`; the facade feature enables `proxy-status`): `connect_udp::UdpTunnel` sends and receives UDP payloads, drops other capsule types and contexts, and fails on payloads over the bound, which aborts the stream; `Client::connect_udp` expands the template and opens the tunnel over HTTP/1.1 or `h2c` with no datagram before the response; `server::UdpProxy` serves matching requests (400 for malformed ones, 404 outside the template), resolves names before answering (10-second limit), filters destinations as IPv4 when IPv4-mapped (unspecified, broadcast and multicast always refused; `allow` for the rest, by default refusing loopback and link-local), relays each direction on its own over a connected UDP socket, closes the stream when the socket fails or after an optional idle timeout of at least two minutes, closes HTTP/1.1 connections after refusals, and reports `dns_error`, `dns_timeout`, `destination_ip_prohibited` and `destination_ip_unroutable` in `Proxy-Status`; the don't-fragment bit is left to the operating system | Done |
| `connect-ip` | `connect_ip` | Proxying IP in HTTP (RFC 9484): the `connect-ip` upgrade token (`Protocol::CONNECT_IP`), URI templates with optional `target` and `ipproto` (the same §3 rules as `connect-udp`, shared in a crate-private `masque` module with the HTTP/1.1 and HTTP/2 request and response rules), the default `/.well-known/masque/ip/{target}/{ipproto}/` template, request `Scope`s (`*`, names, IP addresses and prefixes with zero host bits, protocol numbers; `*` accepted encoded or literal) and whether a packet's peer and protocol fall in one (ICMP always), `ADDRESS_ASSIGN`, `ADDRESS_REQUEST` and `ROUTE_ADVERTISEMENT` capsules with their checks (non-empty requests, nonzero Request IDs, ordered non-overlapping ranges; the optional protocol-0 overlap check is not made), IPv4 and IPv6 headers with the IPv6 extension header chain walked to the upper layer (§4.8), hop limit decrement with the IPv4 checksum update (§7.2), IP packets in HTTP Datagrams; needs `capsule` and `uri-template`. IP proxying must run over TLS or QUIC (§4), so the Tokio client and server wait for the TLS integration | Done (sans-I/O) |
| `connect-tcp` | `connect_tcp` | Template-driven TCP proxying (CONNECT-TCP, draft-ietf-httpbis-connect-tcp-18): the `connect-tcp` upgrade token (`Protocol::CONNECT_TCP`) and the `connect-tcp-12` token of interoperability tests (§8.1.1, `Token`), URI templates of TCP proxies under the rules of UDP proxying (shared with `connect_udp` in the crate-private `masque` module, with `Target`), the registered default `/.well-known/masque/tcp/{target_host}/{target_port}/` template (§5.2), the HTTP/1.1 and HTTP/2 request rules (§3.2, §3.3) and responses, the `DATA` and `FINAL_DATA` capsules (§3.1) with a `Decoder` that hands TCP payload on without buffering it and tells a clean end from a truncated, unfinished or invalid stream (§3.5, §3.5.1) and an `Encoder` that refuses payload after `FINAL_DATA`, `Cache-Control: no-store` on heuristically cacheable HTTP/1.1 refusals (§3.4.3), and the 426 or 501 refusal of a classic `CONNECT` with the client's check for it (§5.2); needs `capsule` and `uri-template`. Tokio (with `h1`; the facade feature enables `proxy-status`): `connect_tcp::TcpTunnel` sends payload in `DATA` capsules (16 KiB each), `FINAL_DATA` on `finish`, receives payload as it arrives without buffering whole capsules, drops capsules of other types unread, and closes the data stream cleanly only once `FINAL_DATA` went both ways; dropping or aborting it before that resets the HTTP/1.1 connection (a TCP RST through a zero linger) or the HTTP/2 stream (`CONNECT_ERROR`, which the HTTP/2 drivers now use for a body that fails that way); `TcpTunnel::relay` joins it to a TCP connection, a FIN becoming `FINAL_DATA` and back and an RST or an invalid stream resetting the other side; `Client::connect_tcp` (and `connect_tcp_with` for the `connect-tcp-12` token) expands the template and opens the tunnel over HTTP/1.1 or `h2c` with no payload before the response; `server::TcpProxy` serves matching requests with either token (400 for malformed ones with `http_request_error`, 404 without `Proxy-Status` outside the template), sends 100 (Continue), resolves names (10-second limit), filters destinations as `UdpProxy` does, races up to eight addresses 250 ms apart with IPv6 and IPv4 in turn under a connect timeout (30 s by default), answers 403 with `destination_ip_prohibited` and the recommended status of other failures with `Proxy-Status`, adds a member to success responses, keeps HTTP/1.1 refusals out of caches and closes their connections, and relays with an optional idle timeout that counts as an abrupt closure | Done |
| `bhttp` | `bhttp` | Binary Representation of HTTP Messages (RFC 9292, `message/bhttp`): requests and responses (with interim responses) as control data, header fields, content and trailer fields, encoded with known lengths or indeterminate lengths (§3.1, §3.2); decoding is strict and refuses field names that are not lowercase tokens, values with surrounding whitespace or forbidden bytes, pseudo-fields other than a request's `:protocol` (RFC 8441), invalid control data (CONNECT targets, missing scheme or path, `:protocol` outside an extended CONNECT with an authority), non-zero padding and truncation other than of empty content and trailer sections (§3.8); encoding refuses the same control data and values with surrounding whitespace; connection-specific fields are kept when decoding and left out when encoding (§3.6); each field line stays its own line; `remove_connection_fields`, and `prepare_forwarding` for decoded requests (authority from `Host`; several `Host` fields or one that differs from the authority fail) and responses to a method, which checks `Content-Length` against the content and leaves one value (kept without content for `HEAD` and 304; a 204 has neither content nor `Content-Length`) and removes it when trailer fields follow. Tokio: `bhttp::read_request` and `read_response` read a message with its body and trailers (a request without a scheme gets `http`), `into_request` and `into_response` turn decoded messages into ones to send (trailers in a chunked body, interim responses for `server::Informational`), and `Client::send_binary` (with `h1`) sends a binary request and returns the response with up to 32 interim responses; invalid messages fail with `ErrorKind::BinaryMessage` | Done |


WebDAV (RFC 4918) and its binding extensions (RFC 5842) follow the same
split as the protocols: `whitetext-core` holds what a client and a server
share, without I/O, in `whitetext_core::webdav` behind its `webdav`
feature, and the `whitetext` crate's `webdav` feature enables it and adds
the Tokio side. RFC 2518 is obsoleted by RFC 4918 and not implemented
separately; the 102 (Processing) status it defined was removed by RFC
4918 and has no constant.

| Module | Contents | Status |
|---|---|---|
| `webdav::xml` | XML 1.0 with namespaces for request and response bodies: a reader without recursion that refuses document type declarations (so no entity expansion or external entities, RFC 4918 §20.6), accepts UTF-8 only and bounds depth, element, attribute and namespace counts and namespace name length; namespace names shared and compared by identity; a writer that declares every namespace once, on the root, and refuses names that would not read back | Done |
| `webdav` bodies | `PropFind`, `PropPatch` (in document order), `MultiStatus` / `Response` / `PropStat`, `LockInfo`, `ActiveLock` / `LockDiscovery`, `SupportedLock`, `Condition` (`DAV:error`, RFC 4918 §16 and RFC 5842 names), `Bind` / `UNBIND` / `DAV:resource-id` / `DAV:parent-set`, and the values `Depth`, `Timeout` and `Overwrite`; unknown elements are ignored (RFC 4918 §17) | Done |
| `webdav` header fields | `IfHeader` (tagged and untagged lists, evaluated through an `IfResolver` that answers for entity tags and state tokens, and the tokens it submits), `DAV` compliance classes, `Destination` and `Lock-Token`, with `SimpleRef` (RFC 4918 §8.3) checked against the URI characters of RFC 3986 and without dot segments; `IfHeader` builds and writes values too and keeps each resource tag once | Done |
| `webdav::LockTable` | The write locks of a server, by root path: conflicts (exclusive and shared, depth 0 and infinity), refresh, unlock, expiry on a caller's clock, `covering` for `DAV:lockdiscovery` and `If`, `check_write` for the tokens a `Content`, `Create` or `Remove` write must submit (one token for each locked resource, including the parent collection's membership), lock creators and per-principal counts, a lock count limit, and `urn_uuid` tokens from caller-supplied random bytes | Done |
| `webdav::report` | The `REPORT` method of the WebDAV extensions (RFC 3253 §3.6): the request body's root names the report; `SupportedReportSet` (`DAV:supported-report-set`), the `DAV:supported-report` precondition, and the `DAV:expand-property` report (§3.8) with `ExpandProperty::expand`, which replaces each `DAV:href` of a property value by the response of the resource it names through a caller's `PropertySource`, bounded by a budget of resources and properties read, since values can refer to each other in cycles. In the base `webdav` feature, since access control, CalDAV, CardDAV and collection synchronization report without versioning | Done |
| `webdav::Resource` | The common live properties of a resource (collection, length, type, entity tag, dates, display name) read from a `PROPFIND` answer | Done |
| `whitetext::webdav::DavClient` (Tokio) | The WebDAV and binding methods on `Client`, with `If` conditions, `DAV:error` conditions and 207 answers reported as errors, XML limits and a response body size limit | Done |
| `whitetext::webdav::FileSystem` (Tokio) | A class 1 and 2 WebDAV `Service` over a directory: `GET`, `HEAD`, `PUT` (written to a file of a hidden staging directory at the root, or next to the target on another file system, and renamed), `DELETE`, `MKCOL`, `COPY`, `MOVE`, `PROPFIND` (depth 0 and 1), `PROPPATCH` with dead properties kept in memory, `If` entity tags and lock tokens; `LOCK` (new, refresh, unmapped paths) and `UNLOCK` on a `LockTable` in memory, with 423 and `DAV:lock-token-submitted` for writes without the tokens, `DAV:lockdiscovery` and `DAV:supportedlock`, lock count and timeout limits; paths are decoded once and checked segment by segment, symbolic links below the root and names Windows cannot hold (device names, on Windows) are refused, and request, upload, listing (`with_max_members`, `with_max_propfind_bytes`) and property sizes are bounded | Done |
| `webdav_sync` (feature `webdav-sync`) | Collection synchronization (RFC 6578): the `DAV:sync-collection` report body (`SyncCollection`: token, `SyncLevel`, `DAV:limit`, properties; a missing level left for the `Depth` fallback of Appendix A), `SyncResponse` (`DAV:multistatus` with `DAV:sync-token`, truncation by a 507 response), the property and condition names, and `SyncLog`: the latest change of each member path by revision, per-collection tokens, `since` for level 1 and infinite with limits and paging, removed collections' members left out, tokens refused once their changes are forgotten or their collection was removed | Done (sans-I/O) |
| `icalendar` (feature `icalendar`) | The iCalendar format (RFC 5545) that CalDAV stores: `Component` trees of `Property`s parsed from content lines (unfolding also inside UTF-8 sequences and after bare LF, RFC 6868 parameter escapes, `BEGIN`/`END` matched without recursion, line, depth and parameter `Limits`) and written with CRLF and 75-octet folding; values read on demand: `Date`, `Time`, `LocalDateTime`, `DateTime` (floating, UTC, `TZID`), `Duration` (nominal days, exact seconds), `Period`, `UtcOffset`, `TEXT` escapes and lists. The content line layer is crate-private and shared with `vcard`. `recur`: `RRULE` values (`Recur`, strict §3.3.10 grammar but one trailing `;` accepted, RFC 7529 parts refused) expanded on the wall clock of `DTSTART` (`Occurrences`: every `BYxxx` expand/limit rule, `BYSETPOS`, `WKST`, ISO weeks, invalid dates skipped, `DTSTART` counted first, inclusive `UNTIL`, lower and upper bounds, periods past them not built, `BYSECOND=60` generating nothing, `YEARLY` with `BYWEEKNO` by calendar year, a `Budget` of instances and steps, year 9999 as the end). `tz`: `VTIMEZONE` observances (`TimeZone`: a `TZID` of at most 1024 bytes, at most 256 observances, one `RRULE` each, `DAILY` or slower with one `BYHOUR`, `BYMINUTE` and `BYSECOND` value at most, 4096 `DTSTART`, `RDATE` and `COUNT` onsets expanded within 200 000 steps when read; other rule onsets computed by calendar year as lookups need them, each year once per conversion or expansion, at most 64 per observance and year, within a step budget, runs of computed years passed with one query so that the time spent follows the steps, a conversion that runs out failing rather than answering from part of the onsets) with gaps read with the offset before them and repeated times as the first (§3.3.5); `Timezones` resolves UTC, `TZID` and floating values (a default zone or UTC; a `TZID` shared by the values of a property and the instances of a set, looked up once for them), failing with a `TzError` (unknown `TZID`, budget run out, year out of range). `instances`: the instances of a master and its overrides that touch a UTC range, edges included, for the caller's RFC 4791 §9.9 test (`Instance::overlaps` for `VEVENT`) (`expand_instances`): `RDATE` dates and periods, `EXDATE`, `RECURRENCE-ID` matched by instant or date, `RANGE=THISANDFUTURE` moves, default and nominal durations, whether an end was explicit (for the strict `DTEND` test of RFC 4791 §9.9), one step budget for all rules and the time zone work, a truncation flag | Done (sans-I/O) |
| `caldav` (feature `caldav`) | CalDAV (RFC 4791), its protocol elements: the `CALDAV:` names (`CALENDAR` resource type, the reports, `read-free-busy`), `Method::MKCALENDAR` (not safe, idempotent, as the IANA registry has it), the properties with typed values (`SupportedCalendarComponentSet`, `SupportedCalendarData` with iCalendar 2.0 by default, `SupportedCollationSet`, the home set, UTC date-time limits, positive integer limits), the preconditions and postconditions (`SupportedFilter` carries the unsupported filter elements), `MkCalendar` / `MkCalendarResponse`, `CalendarQuery` (properties through `PropFind`, `CALDAV:timezone` kept as text and read into a `TimeZone` on demand), `CalendarMultiget`, `FreeBusyQuery`, `CalendarDataRequest` (`comp` trees, `expand` or `limit-recurrence-set`, `limit-freebusy-set`) and `CalendarData` of responses; `Filter` trees (`CompFilter`, `PropFilter`, `ParamFilter`, UTC `TimeRange`, `TextMatch`, `Collation`) with invalid filters reported apart from malformed XML (`InvalidFilter`, the `valid-filter` precondition): top level not `VCALENDAR`, RFC 5545 components nested as it does not nest them, time ranges not in UTC, with neither end, not ending after they start or on timeless components and properties, at most 16 levels; `validate_object` checks a calendar object resource against §4.1 (one component type, one `UID`, one master, distinct `RECURRENCE-ID`s, no `METHOD`, a `VTIMEZONE` for each `TZID`, `TZID`s of at most 1024 bytes) and the supported component set. On calendar data: `Filter::matches` (§9.7; time ranges of §9.9 on every instance of a recurrence set grouped by `UID`, overrides and `THISANDFUTURE` included, the `VEVENT`, `VTODO`, `VJOURNAL` and `VFREEBUSY` tables, `VALARM` triggers of every instance of the parent with `REPEAT` in constant time, property time ranges with the effective `DTEND`/`DUE`, text matches on unescaped `TEXT` values and list items in linear time, `i;ascii-casemap` and `i;octet`, `Filter::unsupported_collation` for `supported-collation`, unreadable times not matching), `CalendarDataRequest::shape` (`comp` selection and `novalue`, `expand` into one UTC component per instance without `VTIMEZONE`, `limit-recurrence-set` keeping the overrides whose current or original time impacts the range, `limit-freebusy-set`) and `FreeBusy` (§7.10: busy types from `TRANSP` and `STATUS`, stored `FREEBUSY` periods by `FBTYPE`, clipped and coalesced, at most 100 000 kept by default); floating times in a caller-given zone; time ranges without an end tested, for the sets whose rules have no end and their alarms, over consecutive growing windows expanded once each that stop when every component has a passing instance or all its instances (other sets expanded once), one expansion of a set shared by its alarms; an `EvalBudget` of steps, instances and output bytes, `EvalBudget::for_report` for a report (`PER_OBJECT` per object up to `REPORT_MAX`, 200 million steps) of which each object takes a share capped at `EvalBudget::DEFAULT` (one million steps, about 0.03 s) with `take`/`restore`, charging the bytes read and compared and the expanded output written, failing with `EvalError::Exhausted` rather than answering from part of the data | Done (sans-I/O) |
| `caldav_scheduling` (feature `caldav-scheduling`) | Scheduling extensions to CalDAV (RFC 6638), without I/O: the `CALDAV:` names (`schedule-inbox` and `schedule-outbox` resource types, the eight scheduling privileges as names only, without ACL machinery, the `calendar-auto-schedule` class), the principal and collection properties (Inbox and Outbox URLs, `calendar-user-address-set` as hrefs, `CalendarUserType`, `ScheduleCalendarTransp` opaque by default, `schedule-default-calendar-URL`, `schedule-tag`), the preconditions of §3.2.4, §4.3.1 and §5.2, the `Schedule-Reply`, `Schedule-Tag` and `If-Schedule-Tag-Match` fields (`ScheduleTag` with `etagc` characters, a tag list read leniently, `check_if_schedule_tag_match` answering 400 or 412, `merge_attendee_changes` for §3.2.10.1), the `SCHEDULE-AGENT`, `SCHEDULE-FORCE-SEND` and `SCHEDULE-STATUS` parameters and `ItipStatus` codes, `classify` (organizer or attendee copy by the owner's addresses, `mailto:` compared without regard to case; same organizer and agent in all components, same agent for each attendee, no instance named twice; charged to an `EvalBudget`). `Scheduler` computes implicit scheduling for one owner: `put`/`delete` follow the PUT table of §3.2.3.1 and the `SCHEDULE-AGENT` tables of §3.2.1 and §3.2.2 (attendee views per §3.2.6 with `EXDATE`s for the overrides that do not list them, recipients grouped by view, `CANCEL`s of instances when only instances go, up to `Limits::max_instances_per_change`, `PARTSTAT` reset on a §3.2.8 reschedule with times compared by instant and rules as written, `SEQUENCE` raised per RFC 5546 §2.1.4 and on `CANCEL` and never below the stored one (a new override's never below the old master's, a master that cancels overrides never below theirs), `SCHEDULE-STATUS` per `Delivery` (a client's dropped) from a caller's `Resolver`, the revision held by an attendee not sent a `REQUEST` kept in the server-owned `X-WHITETEXT-SENT-SEQUENCE` parameter that orders their replies (none for one sent a `REQUEST`, delivered or not, or whose last delivery failed, so their replies to older times are ignored), a `REQUEST` rather than a `CANCEL` of instances for an attendee whose last delivery failed and while an override has `RANGE=THISANDFUTURE`, 3.7 for users not on the server since there is no iMIP, 2.3 for an unknown `SCHEDULE-FORCE-SEND`, organizer-set `PARTSTAT`s refused; attendee `REPLY`s for `PARTSTAT` changes (and the overrides whose status differs from a changed master's), added `EXDATE`s of instances, overrides removed by the client (the master's status replied for the instance and the override stored back, or the instance declined without a master) and removal unless `Schedule-Reply: F`, `ORGANIZER` changes (whatever the `SCHEDULE-AGENT`), new overrides of no instance, `RANGE`s added and `EXDATE`s over a `RANGE` override and too many distinct added `EXDATE`s refused, the stored `SEQUENCE`, `DTSTAMP` and `RANGE` kept over the client's, so a `PUT` gets no strong `ETag`; `attendee_change_allowed` for §3.2.2.1), `deliver` processes `REQUEST`, `CANCEL` and `REPLY` into the owner's copy (§4; ordered by `SEQUENCE` and `DTSTAMP` per RFC 5546 §2.1.5; alarms, `TRANSP` and an unrescheduled `PARTSTAT` kept; a `CANCEL` of instances raising the copy's `SEQUENCE` to its own; overrides made from the master only for replies naming its instances and `SERVER` attendees; a reply's component for other times than the copy's instance ignored; replies forwarded to the other attendees without a new schedule tag; another organizer's message, and a `REQUEST` or `CANCEL` from the owner as organizer, refused; only the server's own messages delivered); `FreeBusyRequest` validates a busy time `POST` (RFC 5546 §3.3.2) and answers it once per recipient address with `caldav::FreeBusy` over opaque calendars, in a `ScheduleResponse` read and written. No recursion; instances are components and `EXDATE` and `RDATE` values keyed in every copy by what names them as RFC 5545 §3.8.4.4 has it (a small copied key: a `DATE` by day, a floating time by reading, UTC and `TZID` times by instant, read once in the object's zones, a date-time `RECURRENCE-ID` of a master starting on a date by its day as expansions match it; a time in an unknown zone by its reading, apart), whatever form each is written in (in a new scheduling object or a message, a `RECURRENCE-ID` floating where the master's `DTSTART` is fixed or the reverse refused, so that keys agree with expansions; stored and non-scheduling objects not refused; each `VTIMEZONE` read on its own and charged the memory of its zone), so a reply, decline, override, `CANCEL` or kept stamp in UTC reaches an instance in a zone, copies converge and the server's overrides take the master's form, `THISANDFUTURE` not followed (an attendee does not add or remove one), and a master is expanded only to check that values name its instances, around each value (values within a day share an expansion, `RDATE`s read once; budget exhaustion is 507), and for busy time; `Limits` of 1000 attendees per component, 1000 components and 100 instances per change, indexes, comparisons, `EXDATE` and `RDATE` values (read once for all attendees), expansions, property walks and each message component, override and copy charged to an `EvalBudget` before they are made, with what it takes in memory (overheads per component, property and parameter besides the text; keys and texts held only to compare given back once compared); objects near the limits need about 10 000 000 steps and 128 MiB of output rather than `EvalBudget::DEFAULT` | Done (sans-I/O) |
| `vcard` (feature `vcard`) | The vCard format, 4.0 (RFC 6350) and 3.0 (RFC 2426), that CardDAV stores: `VCard`s of `Property`s with their groups (`item1.EMAIL`), parsed with the content line layer of `icalendar` (unfolding, RFC 6868 parameter escapes in vCard 4.0 only, line and parameter `Limits`, no recursion), exactly one `VERSION` without a group each, written with CRLF and 75-octet folding (line breaks of values escaped as `\n`, other control characters left out, vCard 3.0 parameter values without RFC 6868 escapes); text escapes, lists, compound values (`N`, `ADR`) and `TYPE` lists read on demand; `Property::is_named` matches names with or without a group as CardDAV does. vCards do not nest: a `BEGIN:VCARD` inside one (vCard 2.1 agents) is refused, the vCard 3.0 `AGENT` text value is kept as text; only versions 3.0 and 4.0 are interpreted: another `VERSION`, such as 2.1, parses where its lines follow the vCard 3.0 syntax, its values kept as written, and `carddav::validate_object` refuses it | Done (sans-I/O) |
| `carddav` (feature `carddav`) | CardDAV (RFC 6352), its protocol elements: the `CARDDAV:` names (`ADDRESSBOOK` resource type, the reports, the `addressbook` compliance class), the properties with typed values (`SupportedAddressData` with vCard 3.0 by default, `SupportedCollationSet`, the home set, the principal address, the size limit), the preconditions and postconditions (`SupportedFilter` carries the unsupported filter elements), `AddressbookQuery` (properties through `PropFind`, `CARDDAV:limit`), `AddressbookMultiget`, `AddressDataRequest` (`allprop` or `prop`s with `novalue`, shaping a vCard into the answer with the ungrouped `VERSION` always kept, no conversion between versions) and `AddressData` of responses; `Filter`s (`anyof`/`allof` at filter and property level, `PropFilter`, `ParamFilter`, `TextMatch` with the four match types, `Collation`: `i;octet`, `i;ascii-casemap` and `i;unicode-casemap` as case folding without NFKD, `ẞ` folded like `ß`) evaluated against a `VCard` per property occurrence (a parameter of one occurrence tested as a whole, `negate-condition` negating the whole test), at most 64 tests and text matches of at most 1024 bytes per parsed filter (403 `supported-filter` beyond), in time linear in the tests times the vCard (texts folded once, `PreparedFilter` across vCards, values unescaped and folded once per vCard, only the parameters that tests name folded, linear searches), invalid filters reported apart from malformed XML (`InvalidFilter`); `validate_object` checks a stored address object resource (size, media type and version, exactly one vCard, one `UID`, an `FN`). The extended `MKCOL` that creates address books is the `webdav-mkcol` work | Done (sans-I/O) |
| `whitetext::webdav::DavClient` extensions (Tokio) | `current_user_principal` (RFC 5397) and, by feature: `sync_collection` (`webdav-sync`, RFC 6578: `Depth: 0`, a level required, truncation and token refusal reported); `mkcalendar`, `calendar_query`, `calendar_multiget` (no `Depth`), `free_busy_query`, `calendar_home_set` and `GET`/`PUT`/`DELETE` of calendar object resources with `If-None-Match: *` or `If-Match` and the `ETag` (`caldav`, RFC 4791; `caldav::ObjectCondition`, `CalendarObject`, `Stored`); `Schedule-Tag` and `If-Schedule-Tag-Match`, the Outbox and Inbox URLs and busy time requests to an Outbox, checked with `FreeBusyRequest` before they are sent (`caldav-scheduling`, RFC 6638); `addressbook_query`, `addressbook_multiget` (`Depth: 0`) and `addressbook_home_set` (`carddav`, RFC 6352). Bodies built and read by the sans-I/O modules, `REPORT` through `Method::from_bytes`, response bodies within the client's size and XML limits, calendar data within the default iCalendar limits. No extended `MKCOL` for address books (`webdav-mkcol`), no `Schedule-Reply`, no `GET`/`PUT` helpers for vCards | Done |
| `whitetext::webdav::FileSystem` extensions (Tokio) | Opt-in builder methods, a plain WebDAV server otherwise: `with_sync` (`webdav-sync`, RFC 6578): `DAV:sync-collection` on every collection (levels 1 and infinite, the `Depth` fallback of Appendix A, `DAV:limit` paging, a synchronization from a token truncated past the report result and byte limits, one from scratch refused with 507, removed collections reported with their `/`) and `DAV:sync-token`, also an `If` state token, from a `SyncLog` in memory fed by every `PUT`, `DELETE`, `MKCOL`, `MKCALENDAR`, `COPY`, `MOVE`, `PROPPATCH` and `LOCK` that creates, its tokens refused after a restart; `with_caldav` (`caldav`, RFC 4791): calendar collections made with `MKCALENDAR` or an extended `MKCOL` (RFC 5689), none below another typed collection, their type and kept properties in a hidden XML file of the collection (requests cannot name it; `COPY` and `MOVE` take it along), objects checked before `PUT`, `COPY` and `MOVE` store them as sent (`validate_object`, the zones read within a budget, the component set, the size limit, `no-uid-conflict` from a `UID` index built on demand, checked against file length and time and bounded in bytes, under one lock for object writes), `If-Match` and `If-None-Match` on objects, `calendar-query` (`Depth` 0 or 1), `calendar-multiget` and `free-busy-query` (a year past the start for an open range; no access control) within `EvalBudget::for_report`, each object a share capped at `EvalBudget::DEFAULT`; `with_carddav` (`carddav`, RFC 6352): address books made with an extended `MKCOL`, vCard 3.0 and 4.0 objects checked with `validate_object` and for `UID`s, `addressbook-query` with `CARDDAV:limit` and `addressbook-multiget`, address data as stored unless a version is asked (no conversion: `supported-address-data-conversion` for the property); `with_principal` and the home sets (one principal for every request; multi-user servers wrap the service); `DAV:supported-report-set`; limits on object size, report results and bytes (truncation with `DAV:number-of-matches-within-limits`), the bytes of objects a report reads (`with_max_report_input`), and the `UID` index (`UID`s of at most 4 KiB, entries checked against inode numbers on Unix, built before the lock is taken). Multigets answer each resource once, on typed collections and their objects only, and refuse hrefs outside the request URI; objects advertise the reports. Typed collections are made under a temporary name and renamed into place (removed if the request is dropped); kept properties the server could not read back (over 64 KiB) get 507, and a listing reports an unreadable member with 500. With typed collections, one global hold on the writes, taken after the bodies are read, orders the writes that depend on collection types or locks: `LOCK`, `MKCOL`, `MKCALENDAR`, `COPY`, `MOVE`, and `DELETE` and `PROPPATCH` of a collection hold it from before their checks of the tree, `If` and locks to the end, so no lock is granted between a write's lock check and the write; `PUT` stages and syncs its file first and takes it to check again and rename. A long copy or removal holds every other write and `LOCK` up. The `UID` index drops the least recently used collections for room. `DAV:sync-token` is computed only when asked for, from a tree of path segments with the latest change below each collection, mirroring the `SyncLog` at a step per segment. `with_scheduling` and `with_calendar_user` (`caldav-scheduling`, RFC 6638): calendar users of the server, each a home with its calendars and `inbox/` and `outbox/` members as Inbox and Outbox (only server deliveries and owner removals there), the principal's `calendar-user-address-set` and Inbox and Outbox URLs, the Inbox's `schedule-default-calendar-URL`, kept `schedule-calendar-transp`; implicit scheduling on `PUT`, `DELETE` (also of a calendar), `COPY` and `MOVE` per the tables of §3.2.3 through `caldav_scheduling::Scheduler`, planned in memory under the hold on the writes and then written (the stored object, each message in each recipient's Inbox, the recipients' copies, forwarded replies), recipients on the server only (3.7 otherwise, 5.3 for a full or missing Inbox), `unique-scheduling-object-resource` across the owner's calendars, schedule tags kept in the object (`X-WHITETEXT-SCHEDULE-TAG`) for `Schedule-Tag`, `CALDAV:schedule-tag` and `If-Schedule-Tag-Match` with the merge of §3.2.10.1, `Schedule-Reply`; Outbox `POST` busy time requests answered from the recipients' opaque calendars within the report limits; bounded attendees, Inbox size, message and object size, work (4 000 000 steps, 32 MiB) and deliveries per request (507). No iMIP, no ACL, no reports on Inboxes | Done |

## WebDAV extensions

The extensions of WebDAV each have a feature of their own in
`whitetext-core` that enables `webdav`, with a module named after it at the
crate root, and the `whitetext` crate passes each feature through and adds
what its `webdav::DavClient` and `webdav::FileSystem` do with it. The
generic `REPORT` method sits in the base feature (`webdav::report`), since
several extensions use it.

| Feature | Module | Contents | Status |
|---|---|---|---|
| `prefer` | `prefer` | The `Prefer` and `Preference-Applied` fields (RFC 7240): preferences with optional values and parameters (BWS around `=`, empty values as none), names compared without case, the first of a repeated preference kept, malformed list elements skipped since a server may ignore any preference, at most 64 kept; `return`, `respond-async`, `wait` and `handling` read; values written as tokens or quoted strings | Done (sans-I/O) |
| `webdav-prefer` | `webdav_prefer` | `Prefer` in WebDAV (RFC 8144): `minimize` leaves 404 properties out of a `PROPFIND` or `REPORT` answer and gives an emptied response a 200 propstat (§2.1), `proppatch_succeeded` tells when a minimal `PROPPATCH` may answer 204 (§2.2), `applies_noroot` for `depth-noroot` with `Depth` 1 or infinity (§4); the `Brief` field is ignored (Appendix A); enables `webdav` and `prefer` | Done (sans-I/O) |
| `webdav-mkcol` | `webdav_mkcol` | Extended `MKCOL` (RFC 5689): `ExtendedMkcol` (one or more `DAV:set`, properties in document order with their `xml:lang`, the requested `DAV:resourcetype` and whether it includes `DAV:collection`), `MkcolResponse` (`DAV:mkcol-response` propstats), both also under another root for CalDAV's `MKCALENDAR`; the `extended-mkcol` compliance class and the `DAV:valid-resourcetype` precondition; enables `webdav` | Done (sans-I/O) |
| `webdav-add-member` | `webdav_add_member` | `POST` to add collection members (RFC 5995): the `DAV:add-member` property, the `DAV:allow-client-defined-uri` precondition with the Add-Member URI (written, and read back from a `DAV:error`), `Slug` values (RFC 5023 §9.7) decoded and encoded; enables `webdav` | Done (sans-I/O) |
| `webdav-quota` | `webdav_quota` | Quota and size properties (RFC 4331): `Quota` with `DAV:quota-available-bytes` (none without a limit) and `DAV:quota-used-bytes`, written and read as decimal octet counts up to `u64::MAX`; the `DAV:quota-not-exceeded` and `DAV:sufficient-disk-space` preconditions of 507; enables `webdav` | Done (sans-I/O) |
| `webdav-ordering` | `webdav_ordering` | Ordered collections (RFC 3648): `DAV:ordering-type` (`DAV:custom`, `DAV:unordered`), the `Ordering-Type` field (an absolute URI), `Position` as a field and as `DAV:position` (segments checked as path segments), `OrderPatch`, the preconditions and postconditions, the `ordered-collections` compliance class; `Ordering` keeps a collection's order as a server does: new members at the end, replaced ones in place, positions applied or refused without a change, `ORDERPATCH` all or none with each failing instruction reported (moved members first after a change of ordering type), `sync` with the stored members and sorting a listing; enables `webdav` | Done (sans-I/O) |
| `webdav-redirectref` | `webdav_redirectref` | Redirect reference resources (RFC 4437): `MkRedirectRef` and `UpdateRedirectRef` bodies, `DAV:reftarget` (a URI or relative reference) and `DAV:redirect-lifetime` (`Lifetime`, 301 or the default 302), `Apply-To-Redirect-Ref`, the redirection head with `Location` and `Redirect-Ref`, 207 responses with `DAV:location`, how `Depth` methods treat member references (`PROPFIND` and `REPORT` inherit, others apply to them), relative targets resolved against the reference and the remainder of a request URI appended (§11), the preconditions and the `redirectrefs` compliance class; enables `webdav` | Done (sans-I/O) |
| `webdav-search` | `webdav_search` | `SEARCH` (RFC 5323): `SearchRequest` (`DAV:searchrequest` or `DAV:query-schema-discovery`), the `DASL` field and `DAV:supported-query-grammar-set`; the `DAV:basicsearch` grammar (`BasicSearch`: select, scopes with depth, conditions with every operator of §5, `orderby`, `limit`) and its evaluation over the caller's `Candidate`s in three-valued logic (`Truth`), with integer and date comparisons for the RFC 4918 properties, `caseless`, `xml:lang` matching and a `DAV:like` matcher whose patterns are checked when read and capped at `MAX_LIKE_PATTERN` characters, so matching stays linear in the value; candidates lend their properties (`Cow`); a total sort with undefined values first in ascending order; `DAV:typed-literal`, unknown operators and `DAV:contains` without content search fail with `Unsupported` (422); `BasicSearchSchema` and the query schema answer (§4, §5.19); the preconditions; enables `webdav` | Done (sans-I/O) |
| `webdav-acl` | `webdav_acl` | Access control (RFC 3744): privilege, principal and property names, `SupportedPrivilegeSet` (aggregation, abstract privileges, the RFC privilege tree), `Acl`/`Ace`/`Principal` (href, all, authenticated, unauthenticated, property, self, invert, protected, inherited), `AclRestrictions`; evaluation in ACE order (§6) for the caller's `User` and `AclTarget` through a `PrivilegeIndex` (a lookup per privilege; a deny of `DAV:all` denies every privilege, listed or not) with `DAV:current-user-privilege-set`, `NeedPrivileges` for 403 answers, `AclPolicy::apply` for the `ACL` method and its preconditions (protected and inherited ACEs kept, `deny-before-grant` over the resulting ACL when restricted, inherited conflicts left to evaluation), the four reports of §9 (caseless substring matching per character run) and the `access-control` compliance class; enables `webdav` | Done (sans-I/O) |
| `webdav-versioning` | `webdav_versioning` | Versioning (RFC 3253), all packages: compliance classes, property and precondition names, `Checkout`/`Checkin`/`VersionControl`/`Update`/`LabelRequest`/`OptionsRequest`/`OptionsResponse` bodies, the `Label` field, `DAV:auto-version` with what a write does around it, fork policies, `DAV:supported-method-set` and `DAV:supported-live-property-set`, the `DAV:version-tree` and `DAV:locate-by-history` reports, and `VersionHistory` with `CheckState`: checkout and checkin with the fork preconditions, `keep-checked-out`, `UNCHECKOUT`, `UPDATE`, labels and version deletion; the advanced packages: the `MERGE` and `BASELINE-CONTROL` bodies with `merge_kind` (ancestor, descendant or conflict with the nearest common ancestor), `MKWORKSPACE`/`MKACTIVITY` bodies, the `DAV:merge-preview`, `DAV:compare-baseline` and `DAV:latest-activity-version` reports, and the workspace, baseline, activity and version-controlled collection properties; enables `webdav` | Done (sans-I/O) |

The client side is `webdav::DavClient` in `whitetext`, whose methods for
an extension sit in a submodule of its own behind the extension's feature
and share the client's request and response handling:

| Feature | `DavClient` methods |
|---|---|
| `webdav` | `report` (207 answers), `report_document` (200 answers with a body of their own), `expand_property`, `supported_reports`, `properties` (the found properties of one resource) |
| `webdav-prefer` | `propfind_minimal` (with `depth-noroot` on request), `report_minimal`, `proppatch_minimal` (204, 200 or an all-success 207); answers are minimized by the client too, so they do not depend on the server applying the preference |
| `webdav-mkcol` | `mkcol_extended`; a refusal with a `DAV:mkcol-response` body becomes `DavError::Properties` (status and propstats), and its request path takes another method and roots so that CalDAV's `MKCALENDAR` can share it |
| `webdav-add-member` | `add_member_uri` (`DAV:add-member`, resolved), `post_member` (`Slug` encoded, `Location` resolved), `add_member` (both) |
| `webdav-quota` | `quota`: `Quota` from the two properties, `None` without `DAV:quota-used-bytes` |
| `webdav-ordering` | `ordering_type`, `mkcol_ordered` (`Ordering-Type` and `Position`), `orderpatch` (207 refusals as `DavError::Partial`), `copy_to_position`, `move_to_position`; ordering types and segments are checked before sending; a positioned `PUT` goes through `client::Client` with the `Position` field |
| `webdav-redirectref` | `mkredirectref`, `update_redirectref` (illegal targets refused before sending), `redirect_target` (`RedirectTarget`, read with `Apply-To-Redirect-Ref: T`), `apply_to_redirect_refs` (a client whose every request carries that field, for `DELETE`, `MOVE`, `LOCK` and the rest on references) |
| `webdav-acl` | `read_acl`, `set_acl` (the `ACL` method), `supported_privileges`, `current_user_privileges`, `principal_collections`, and the reports of §9 with `Depth: 0`: `acl_principal_prop_set`, `principal_match`, `principal_property_search`, `principal_search_property_set` |
| `webdav-versioning` | `labeled` (a client whose `PROPFIND`, `COPY`, `CHECKOUT` and `LABEL` requests carry the `Label` field; other methods are refused), `version_control`, `checkout` (the working resource from `Location`, or none in place), `checkin` (the new version from `Location`), `uncheckout`, `update`, `label`, `version_tree`, `locate_by_history`, `versioning_options` (`DAV:options` body); the advanced packages: `mkworkspace`, `mkactivity`, `merge`, `baseline_control`, `merge_preview`, `compare_baseline`, `latest_activity_version` |
| `webdav-search` | `search_grammars` (`DASL`), `supported_query_grammars`, `search` (any grammar element), `basic_search`, `query_schema` |

The server side is `webdav::FileSystem` in `whitetext`, whose support for
an extension sits in a module of its own behind the extension's feature:

| Feature | `FileSystem` support |
|---|---|
| `webdav` | `REPORT` with `DAV:expand-property` at `Depth` 0 or 1 (reports the server does not serve 403 with `DAV:supported-report`, `Depth: infinity` 403): `DAV:href`s in property values, dead ones included, resolved against the request URI and expanded when they name the server's own resources, on a thread of their own (at most four expansions and searches at once), within a budget of 100 000 property reads and 16 MiB of copied property values per request (507 beyond it); `DAV:supported-report-set` on every resource, reported when named or by `DAV:propname` and left out of `DAV:allprop` (RFC 3253 §3.1) |
| `webdav-prefer` | `return=minimal` for `PROPFIND` and the expand-property `REPORT` (404 propstats left out) and `PROPPATCH` (204 when every instruction succeeded), `depth-noroot` for `PROPFIND` and the expand-property `REPORT` at `Depth: 1`, `return=representation` for `PUT` outside calendars and address books (201 or 200 with the stored file, `Content-Location` and validators); the CalDAV, CardDAV and sync reports ignore preferences; `Preference-Applied` names what was applied |
| `webdav-mkcol` | Extended `MKCOL` with a `DAV:mkcol` body (other XML roots and bodies declared as something else 415): dead properties set on the new collection all or none, the collection removed again when they do not fit (507); a resource type other than a plain collection (403 `DAV:valid-resourcetype`) or a live property (403 `DAV:cannot-modify-protected-property`) refused before anything is created, with a `DAV:mkcol-response` body; `extended-mkcol` in the `DAV` field |
| `webdav-quota` | `FileSystem::with_quota`, a limit on the total size of the tree's files; every collection reports the usage of the whole tree in `DAV:quota-used-bytes` and, with a quota, the space left in `DAV:quota-available-bytes` (both left out of `DAV:allprop`, protected); `PUT` (declared and streamed lengths, a replaced file counted as freed; calendar and address book objects too), `POST` and `COPY` beyond the quota get 507 with `DAV:quota-not-exceeded`, while scheduling deliveries to other principals' inboxes are not checked; the usage is counted off the runtime's threads, one count at a time, over at most a million entries (507 beyond): anew for each write, while the properties use a count up to a second old unless the server changed the tree since; concurrent writes are each checked against the usage before them |
| `webdav-add-member` | `POST` to a collection, whose own URI is its `DAV:add-member` (left out of `DAV:allprop`): the body is stored as a new member named after the `Slug` field when it makes a usable name (numbered `-2`, `-3` before the extension when taken), else a name the server makes up, with 201 and `Location`; the body is written to a temporary file, within the `PUT` size limit and the quota, and linked to the first free name, so a `POST` never replaces another resource and a failed one leaves nothing (the file system must support hard links); names the file system refuses, such as too long ones, are passed over; `POST` to a file, a calendar or an address book 405 (with `Allow`); to a scheduling Inbox or Outbox, the `POST` of scheduling (RFC 6638); `DAV:supported-live-property-set` on every resource (RFC 5995 §3.2.1) |
| `webdav-search` | `SEARCH` with `DAV:basicsearch` over one or more scopes of the server (relative ones resolved against the request URI; others, missing ones and `DAV:include-versions` 409 with `DAV:search-scope-valid`), depth 0, 1 or infinity, each resource once; queries see the properties of `DAV:allprop`, are sorted and limited as asked, and stop after 100 000 resources with 507 for the search arbiter (RFC 5323 §2.3.1); collections listed within the member limit, as for `PROPFIND`; the resources are described, tested and sorted on a thread of their own (at most four expansions and searches at once); `DAV:contains` and other grammars 422; the query schema (`DAV:query-schema-discovery`) types the length and dates; `DASL` in `OPTIONS` and `DAV:supported-query-grammar-set` on collections |

`FileSystem` does not serve ordered collections, redirect references,
access control or versioning: they need state beside the files (member
orders, reference resources, ACLs and principals, version histories)
that a server of a plain directory tree does not keep. Applications that
need them build their server on the sans-I/O modules.

## Caching extensions

Extensions of HTTP caching (RFC 9111) extend the `cache` module of
`whitetext-core`, or add a module of their own, each behind a Cargo
feature of its own that the `whitetext` crate passes through, adding what
its `client::MemoryCache` does with it. The policy stays sans-I/O: it decides
from request and response heads and the caller's clock, and the client's
cache acts on its decisions.

| Feature | Specification | Policy (`whitetext-core`) | Client cache (`whitetext`) |
|---|---|---|---|
| `immutable` | Immutable responses (RFC 8246) | A fresh response with `immutable` is not revalidated on a reload (request `max-age`), only on a force reload (`no-cache`); honoured for `https` targets and content with a known end (§3), for `http` targets only with `CacheOptions::immutable_over_http` | Reloads served from the cache, force reloads revalidated |
| `stale-content` | `stale-while-revalidate` and `stale-if-error` (RFC 5861) | `BeforeRequest::StaleWhileRevalidate` within the response's window; `stale-if-error` of the request, else of the response, bounds `serves_stale_on_error`; RFC 9111 wins where it forbids stale responses (`must-revalidate`, `no-cache`, shared `proxy-revalidate` and `s-maxage`, request `no-cache`, `max-age`, `min-fresh`), and no `Warning` is added | Stale responses within `stale-while-revalidate` served and revalidated in the background, one revalidation per stored response at a time, foreground for requests with `Authorization`; stale answers to errors and `5xx` within `stale-if-error` |
| `cache-status` | The `Cache-Status` field (RFC 9211) | `cache_status` (needs `sf`, not `cache`): members read with unknown parameters kept and malformed ones skipped, a member written as a new field line after those of earlier caches | Planned |

## Smaller extensions

These follow the same split, each in a module of `whitetext-core` that
the `whitetext` crate re-exports:

| Item | Feature | Specification | Status |
|---|---|---|---|
| Methods, status codes and field names | none | RFC 5789, 6585, 7725, 8297, 8470, 4918, 5842, 3229, 2295 | Done |
| 103 Early Hints: `server::Informational`, `Client::request_with_informational` | none | RFC 8297 | Done |
| `patch::AcceptPatch`: `Accept-Patch` parsing and writing, media type matching, the 415 answer | `patch` | RFC 5789 | Done |
| `early_data`: marking, the default 425 policy for unsafe methods, removal from responses, `Connection` check; `server::RejectEarlyData` (Tokio) | `early-data` | RFC 8470 | Done |
| `legal`: 451 answers with a `blocked-by` link | none | RFC 7725 | Done |
| `delta`: `A-IM` with weights, `IM`, `Delta-Base`, a server's view of a delta request (`A-IM` with a delta coding and `If-None-Match` entity tags), the 226 and 406 heads; no delta or compression formats and no caching of 226 | `delta` | RFC 3229 | Done |
| `tcn`: `Negotiate`, `TCN`, `Variant-Vary`, structured entity tags, list and choice responses with the 506 check; feature tags, sets, predicates and features attributes, `Accept-Features` with three-valued truth; `Alternates` with variant descriptions; no remote variant selection algorithm (RFC 2295 defines none) | `tcn` | RFC 2295 | Done |
| 428, 429, 431, 511 | none | RFC 6585 | Constants; `whitetext-h1` and `whitetext-h2` answer 431 to field sections over their limits |

`Method::QUERY` is not behind `query`: a registered method's safety and
idempotence (RFC 9110 §16.1) do not depend on the features of a build, so
the client retries a QUERY request like any idempotent one in every build.
## Internet-Drafts

Some HTTP extensions are implemented from Internet-Drafts of the HTTP
working group, each pinned to one revision: when a newer revision or the
RFC changes the protocol, the module follows it in a change of its own.
They follow the same split as the RFCs: a sans-I/O module behind a Cargo
feature of the same name, off by default and passed through by
`whitetext`, then what the client and the server do with it.

| Feature | Draft | Sans-I/O | Tokio (`whitetext`) | Status |
|---|---|---|---|---|
| `unencoded-digest` | draft-ietf-httpbis-unencoded-digest-05 | In `digest_fields` of `whitetext-security` (enables `digest-fields`): `UNENCODED_DIGEST` and `WANT_UNENCODED_DIGEST`, read and built with `DigestField`, `Digests` and `WantDigest` like `Repr-Digest`; `IntegrityField` names the three integrity fields and their preference fields and reads them from a header or trailer section; `content_codings`, `is_unencoded` (no coding: the value equals `Repr-Digest`), `unencoded_digest_is_sensitive` (`aes128gcm`: omit the field, §7) | `whitetext::integrity::Integrity`: adds `Content-Digest`, `Repr-Digest` and `Unencoded-Digest` to requests and responses (`answer_preferences` answers the `Want-*` fields with the most preferred supported algorithm), in the header section of a body in memory and the trailer section of a streamed one; checks received bodies as they are read, ending them with `ErrorKind::Integrity` on a mismatch or a missing required field. Only fields whose bytes the content is are added or checked: `Repr-Digest` not on `HEAD`, 204, 206, 304 or `Content-Range` requests; `Unencoded-Digest` only without a content coding (whitetext decodes none) and never with `aes128gcm` | Done |
| `resumable-upload` | draft-ietf-httpbis-resumable-upload-16 (interop version 11) | `resumable_upload` in `whitetext-core` (enables `sf` and `problem-details`): `StatusCode::UPLOAD_RESUMPTION_SUPPORTED` (104, always available); `Upload-Offset`, `Upload-Complete`, `Upload-Length` and `Upload-Draft-Interop-Version` read as Items (other values ignored) and written; `Limits` of `Upload-Limit`, refused whole on an invalid member or combined range, `min-size=0` for `OPTIONS` without limits (§5.2), limit checks and changes (§5.3); `application/partial-upload`; the problem types of §14; `server::Upload` (creation, 104 interim responses, offset retrieval, append checks, deactivation past the length or `max-size`, cancellation, supersession of the transfer in progress, §10) and `client::ClientUpload` (request fields, interim and final response checks, next step with the heuristics of §11) | `server::ResumableUploads` (with `h1`): upload resources in memory at unguessable URIs (`getrandom`), 104 announcements and progress, the representation handed to the wrapped service once complete, `Upload-Limit` on `OPTIONS`, transfers ended with the resource's lifetime, completed uploads kept without data until it ends, 503 for a partial creation without room; `Client::upload`: optimistic or careful creation, resumption with the heuristics of §11, cancellation when giving up | In progress |
| `no-vary-search` | draft-ietf-httpbis-no-vary-search-11 | `no_vary_search` in `whitetext-core` (enables `sf`): `VariationConfig` obtained from a response (anything unexpected gives the default config, §5), built by origins (`ignoring`, `only`, `ignoring_key_order`) and written in its conventional form with names percent-encoded so that "parse a key" gives them back; `equivalent` compares normalized URIs (§6: also user information) and their queries parsed as WHATWG `application/x-www-form-urlencoded` (U+FFFD for invalid UTF-8, stable sort by UTF-16 code units); `simplified_query` gives a cache an index key (§7) | `client::MemoryCache` (the feature enables `cache`): a stored response with a non-default config also serves requests for equivalent URIs with the same request content; the most recently received match wins; a new response replaces the stored ones its request matched; unsafe requests also invalidate equivalent responses (§7 allows it) | Done |
| `pre-denied` | draft-ietf-httpbis-pre-denied-01 | `pre_denied` in `whitetext-core`: `StatusCode::PURPOSE_DECLINED` (419, always available), the `Sec-Purpose` field of WHATWG Fetch (an Item whose value is a Token, with parameters such as `prerender`), the 419 head with `Cache-Control: no-store`, which parties may send it | `server::DeclinePurpose` answers requests whose purpose a callback refuses (`DeclinePurpose::prefetch`: every prefetch) with 419, no content and `no-store`, before the service; the client discards the content of 419 responses | Done |

## Security (`whitetext-security`)

`whitetext-security` holds the HTTP security mechanisms without I/O: it
parses and builds the field values of authentication, signatures and
digests, keeps the state of a mechanism between messages where it has
one, and transforms body bytes for encrypted content coding. The caller
owns time, storage (nonce counters, credentials, keys) and the transport.
It is `no_std` with `alloc`.

The cryptography sits behind a provider interface, as in `browntls-core`:
the `crypto` module defines `CryptoProvider`, a table of the primitives the
mechanisms need (hashes, AEADs, signature algorithms, random numbers), and
builds HMAC, HKDF, PBKDF2 and constant-time comparison over its hashes.
The signature table lists `SignatureScheme`s (RSASSA-PSS, RSASSA-PKCS1-v1_5,
ECDSA P-256 and P-384, Ed25519), which load private keys from PKCS #8 and
other encodings and public keys from SPKI and others, and sign and verify
with them; ECDSA signatures are the fixed-length `r || s` that RFC 9421
uses. The KAM3 group table lists `KamGroup`s (the MODP groups of RFC 3526
and P-256 and P-521) with the operations of the key exchange of Mutual
authentication (RFC 8121), which check every received element. The
`rustcrypto` feature (on by default) provides
`crypto::rustcrypto::provider()`, built on the RustCrypto crates. A
provider built on browntls's own primitives can follow once browntls is
released ([dependencies](Maintenance.md#dependencies)).

Each mechanism is a feature that adds its module. The protocol rules come
from the newest RFC where two disagree:

| Module | Mechanism | Status |
|---|---|---|
| `crypto` | Provider interface, HMAC (RFC 2104), HKDF (RFC 5869), PBKDF2 (RFC 8018) | Done |
| `precis` | PRECIS username and password profiles (RFC 8265, obsoleting RFC 7613; RFC 8264) | Done |
| `basic` | `Basic` authentication (RFC 7617), with the PRECIS profiles of RFC 8265 for `charset="UTF-8"` and a bound on decoded credentials | Done |
| `bearer` | `Bearer` tokens (RFC 6750 as updated by RFC 9700): `Authorization`, the form body (only with methods whose content has defined semantics, ASCII only), the URI query by server opt-in only (RFC 9700 §4.3.2 forbids clients to send it), and `WWW-Authenticate` challenges with error codes | Done |
| `digest_auth` | `Digest` access authentication (RFC 7616) with `Authentication-Info` (RFC 9110 §11.6.3, obsoleting RFC 7615): `MD5`, `SHA-256`, `SHA-512-256` and `-sess`, `auth` and `auth-int`, `userhash`, `username*`, client sessions with `rspauth` checks, server verification against a password or `H(A1)`, and stateless HMAC nonces | Done |
| `scram` | SCRAM authentication (RFC 7804): SCRAM-SHA-256 and the legacy SCRAM-SHA-1, client and server, without channel binding | Done |
| `hoba` | HTTP Origin-Bound Authentication (RFC 7486): challenges, the to-be-signed blob, client results signed and verified with RSA-SHA256 or RSA-SHA1, `Hobareg`; not the registration and JavaScript flows | Done |
| `mutual` | Mutual authentication (RFC 8120) with the KAM3 algorithms of RFC 8121 (2048- and 4096-bit MODP groups, P-256, P-521) through the provider's KAM3 groups: every message and parameter of §4 with strict value parsing and bounds, `Optional-WWW-Authenticate` (RFC 8053), client and server state machines, stored `J(pi)` credentials, fake sessions for unknown users, a bounded `nc` window, `host` validation; `tls-server-end-point` and `tls-unique` only with caller-given channel binding data until the TLS integration | Done |
| `ece` | The `aes128gcm` encrypted content coding (RFC 8188) | Done |
| `digest_fields` | `Content-Digest`, `Repr-Digest` and `Want-*` (RFC 9530, obsoleting RFC 3230's `Digest` and `Want-Digest`, which are not implemented) | Done |
| `signatures` | HTTP Message Signatures (RFC 9421): component values, signature bases, `Signature-Input`, `Signature`, `Accept-Signature`, signing and verification with a caller-given policy and time | Done |

The authentication framework of RFC 9110 §11 (challenges, credentials and
their parameters) and Structured Fields (RFC 9651), which signatures and
digests are written in, belong to `whitetext-core`. The high-level API
drives these modules for the client (answering challenges, signing,
encrypting and digesting bodies) and the server (checking credentials,
signatures and digests), one mechanism at a time; the protocol logic stays
in `whitetext-security`, and `whitetext` moves it between requests,
responses and bodies.

With `h1`, the `auth` feature gives the client `client::Authenticator`. An
authenticator answers one `401` per request with `respond`, or, by returning a
`client::AuthSession` from `session`, drives the request's authentication over
as many round trips as its scheme needs: credentials before any challenge
(`initial`), an answer to each `401` (`respond`), and a check of the response
returned to the caller (`finish`, which sees whether the client's cache
answered; the cache stores a response, or updates a stored one from a `304`,
only once `finish` accepts it). The client sends a request at most
`client::MAX_ROUNDS` (4) more times, only while its body is held in memory, and
never sends again credentials that the server refused. SCRAM and Mutual need
these sessions, and the Digest authenticator uses one to check the server's
proof.

With `h1`, the `basic` and `bearer` features of `whitetext` add:

- to the client, `client::BasicAuthenticator` and
  `client::BearerAuthenticator`, which implement `client::Authenticator`
  for one `client::ProtectionSpace`: an origin (scheme, host and port)
  and, optionally, a realm (RFC 9110 §11.5). They answer only the `401`
  challenges of requests to that origin and realm, so a server cannot
  obtain credentials meant for another. Since passwords and tokens travel
  in clear text over `http` (RFC 7617 §4, RFC 6750 §5.3), they answer an
  `http` origin only after `allow_insecure_http`; with no TLS yet, every
  use needs that opt-in. The client has no hook that adds fields to every
  request, so a token sent before any challenge goes in `Authorization`
  on the request.
- to the server, `server::RequireBasic` and `server::RequireBearer`,
  wrappers of a `server::AuthenticatedService` (a service that also gets
  the identity the check returned, since requests carry no extensions).
  The caller's async check gets the decoded user-id and password (compared
  in constant time by `server::BasicLogin::password_matches`) or the
  token, and returns the identity or refuses. A refused `Basic` request
  gets `401` with the challenge (`charset="UTF-8"` by default) whatever
  was wrong. `RequireBearer` reads the token from `Authorization`, and
  from the form body or the URI query only by opt-in, and answers `401`,
  `400` or `403` with the `Bearer` challenge and error code of RFC 6750
  §3.1. The form body is read into memory, up to a caller-given bound,
  only for requests without a `Bearer` `Authorization`; a token in the
  query stays in the target that the service and its logs see.

With `h1`, `digest-auth` adds `client::DigestAuthenticator` and
`server::RequireDigest` in the same way:

- The authenticator answers the strongest `Digest` challenge of its
  protection space (`MD5` only by opt-in) with `qop=auth`, since it does not
  see the request body. It keeps one `DigestClient` session per realm (at
  most 8) behind a lock, so that the same challenge again continues the
  nonce count instead of replaying it, `stale=true` renews the nonce, and
  any other challenge starts a new session. Against forged challenges, it
  refuses a challenge of a realm with a weaker algorithm or without the
  `userhash` of the realm's session, and a challenge of a realm without a
  session that is below the strongest algorithm, or without the
  `userhash`, the authenticator has used; such a refusal lasts until the
  server offers what it expects or the caller resets the authenticator
  (`DigestAuthenticator::reset`). Each request gets a session
  (`client::AuthSession`) that answers up to two challenges (the second
  after a stale nonce) and checks the response: a `rspauth` in
  `Authentication-Info` must prove the password, or the request fails with
  `ErrorKind::Authentication`; a missing one fails only with
  `require_server_proof` (which then also refuses its `nextnonce`). Its
  `nextnonce` replaces the realm session's nonce. When the cache answers
  with a stored response that the server confirmed, the `304` is
  checked, and the cache takes its fields only once the session accepts
  it, so a forged `304` cannot make a stored response fresh. A challenge
  of the realm without `stale=true` after an answer is a refusal and goes
  to the caller. With `preemptive`, a request to the
  challenge's `domain` (the whole origin without one; a target with a dot
  segment matches no list) goes out with credentials of the only matching
  session that the server accepted before, without a challenge, which
  saves a round trip and puts `nextnonce` to use. A challenge without
  `stale=true` to such credentials stops the realm's preemption until the
  server accepts its credentials again, and gets one answer if its nonce
  is new, since the server may only have forgotten the old one: a
  departure from RFC 7616 §3.3, which reads it as a refusal, at the cost
  of a second try of a password that the server did refuse.
- The wrapper drives the caller's `DigestServer` with `qop=auth` only
  (`auth-int` would need whole bodies before the service runs and before
  the response head). Nonces come from the caller's `NonceKey`, bound to
  the realm and valid for a set lifetime. The nonce counts of verified
  requests go into a bounded in-memory store (a window of 64 counts per
  nonce, at most 16384 nonces by default), and so do those of requests
  refused for the nonce's age or for a nonce from further in the future
  than the key's clock skew. A nonce is forgotten once it is stale
  anyway, or, when a new nonce of the same second or later needs room in
  a full store, the oldest by issue time (from `NonceKey::check_issued`)
  makes way. The store keeps the latest issue time of a nonce it forgot
  or refused as stale without holding it, and answers any nonce it does
  not hold that was issued then or before as stale, so a request it
  recorded is never accepted again, whatever the system clock does. The
  one request it does not record is one on a nonce further ahead of the
  clock than both the skew and the lifetime (after the clock stepped
  back by more than the lifetime, or from a server sharing the key whose
  clock is that far ahead): it is refused, but accepted if replayed once
  the clock is within the skew of the nonce's time. The client of this
  crate answers one `401` per request, so a stale answer makes its
  request fail: a client that can authenticate and sustains more than
  `max_nonces` verified requests in one issue second makes other
  clients' requests fail as stale, so servers size `max_nonces` to their
  peak of verified requests per second and, when their users do not
  trust each other, limit requests per identity (the default is far
  above what one server verifies in practice). A server sharing the key
  whose clock is ahead within the skew can push that issue time past the
  clock, and the server's own nonces are then stale until its clock
  catches up. Expired nonces get `stale=true`, other failures a new
  challenge or `400`, and verified requests `Authentication-Info` with
  `rspauth`. The lookup of passwords
  or `H(A1)` is synchronous, as `DigestServer::verify` calls it between
  steps whose timing it equalizes.

With `h1`, `scram` adds `client::ScramAuthenticator` and
`server::RequireScram` (RFC 7804, SCRAM-SHA-256 of RFC 7677 over the
messages of RFC 5802):

- The authenticator works only through the request's session, since an
  exchange takes two round trips: a `SCRAM-SHA-256` challenge of its protection
  space gets the client-first-message (with the challenge's `realm`), and the
  challenge of the same mechanism with `sid` and the server-first-message gets
  the client-final-message, after PBKDF2 with the server's iteration count,
  bounded by `scram::Limits` (4096 to 1,000,000 by default). Nothing else is
  answered: a `401` to the client-final-message, a malformed or unexpected
  challenge and any third challenge go to the caller. `SCRAM-SHA-1` is answered
  only by opt-in, and never when the `401` holds a `SCRAM-SHA-256` challenge.
  The response to the client-final-message must carry the server-final-message
  in `Authentication-Info` (field lines joined), with the exchange's `sid` if it
  names one and a signature that verifies: otherwise the request fails with
  `ErrorKind::Authentication`, with no opt-out, since RFC 5802 makes the
  server's authentication part of the exchange. A response other than `401` to
  the client-first-message fails too; a response to a request the server never
  challenged is not authenticated, and the client cannot mark which ones were. A
  `304` that confirms a stored response is checked the same way; a response the
  cache answered on its own is not. PBKDF2 runs synchronously in the request's
  task, so a hostile iteration count holds a runtime worker thread up to the
  limit. Like the `Digest` authenticator, it answers an `http` origin only after
  `allow_insecure_http`: an eavesdropper can run an offline dictionary attack on
  an exchange (RFC 7804 §8). Reauthentication (RFC 7804 §5.1) is not
  implemented, so every request runs a full exchange.
- The wrapper offers `SCRAM-SHA-256` (and `SCRAM-SHA-1` if the caller adds
  it) in a realm. A client-first-message is looked up once with the
  caller's synchronous lookup, which returns the identity and the stored
  credentials, so the server never runs PBKDF2; an unknown user gets
  made-up credentials (`StoredCredentials::fake`: a salt from an HMAC of
  the name under the server's secret, random keys, a configurable
  iteration count of at least 4096), which the wrapper computes for every
  user, so that a wrong password and an unknown user get the same
  answers. The lookup and the made-up salt get the same name, mapped by
  case with `username_case_mapped`, so that spellings of a name do not
  tell known users from unknown ones; credentials of the wrong mechanism
  count as an unknown user. A client-first-message is limited to 512
  octets (`server::MAX_CLIENT_FIRST_LEN`), which bounds what a session
  keeps for a client that proved nothing. The state of
  each exchange waits for its client-final-message in a bounded in-memory
  store under its random `sid` (4096 sessions and 60 s by default), which
  the client-final-message takes out whatever the outcome, so each `sid`
  is used once. When the store is full, the oldest session is dropped,
  which can only make its exchange fail; a client that starts more
  exchanges per lifetime than the store holds makes those of others
  fail. A verified exchange reaches the service with the identity, and
  its response gets `Authentication-Info`; a failed one gets the first
  challenge again, and a malformed message `400`.

With `h1`, `mutual` adds `client::MutualAuthenticator` and
`server::RequireMutual` (RFC 8120, with the KAM3 algorithms of RFC 8121):

- The authenticator works only through the request's session. A 401-INIT of
  its protection space whose validation method is `host` (the TLS methods need
  channel bindings that this phase cannot give) and whose `auth-scope` covers
  the origin gets a req-KEX-C1, built by `mutual::Client` for the request's
  scheme, host and port (the `vh` of `validation=host`), and the 401-KEX-S1 of
  that realm gets the session's req-VFY-C. The response must then carry `vks` in
  `Authentication-Info` for the session's `sid` and the request's nonce number,
  or the request fails with `ErrorKind::Authentication`; so does a response
  other than `401` to a req-KEX-C1 (RFC 8120 §2.2, §10.1). Unlike the RFC's step
  3 to 11, a response without `vks` to a req-VFY-C sent before any challenge
  fails too: accepting it as unauthenticated would let an attacker strip the
  proof, and the client cannot tell the caller which responses were
  authenticated. A request sends one req-KEX-C1 at most; a `401` to a req-VFY-C
  goes to the caller (the server refused the password), but for a 401-STALE to a
  reused session, which gets one new key exchange, and a `401` to a reused
  session's req-VFY-C that holds only 401-INIT of other realms: the request was
  in another realm than the session guessed (§5.1), so the session stays and the
  request answers once as it would without credentials. Responses to requests
  sent without Mutual credentials are not checked, since nothing tells a public
  resource from a stripped challenge. Verified sessions are kept behind a lock
  (at most 8, one per server and realm, for the `time` of the 401-KEX-S1) and
  reused (§2.3, case B): a request to the session's server whose path the `path`
  of the 401-KEX-S1 covers (`mutual::ClientSession::covers`: absolute paths or
  URIs of that server, segment-wise prefixes, nothing for a path with a dot
  segment) or that the session authenticated before (§5.1, the last 16) goes out
  from `initial` with the session's next req-VFY-C, when exactly one session
  matches; a 401-INIT of a kept session's realm to a request without credentials
  gets that session's req-VFY-C (§10.2, steps 7 and 8). Any other `401` to a
  reused session's req-VFY-C, a failed check or exhausted nonce numbers discard
  the session. Over `http` the password is not exposed to eavesdroppers or
  offline guessing, but the verifiers cover neither requests nor responses,
  which an attacker on the path can read and change: the authenticator answers
  an `http` origin only after `allow_insecure_http`, like the other password
  schemes.
- The wrapper drives a `mutual::Server` for one realm at one
  `mutual::Target`, with `validation=host` only. A request without Mutual
  credentials gets 401-INIT; a req-KEX-C1 gets 401-KEX-S1 from the user's stored
  `J(pi)` that the caller's synchronous lookup returns, or from the module's
  fake session for an unknown user, so that a wrong password and an unknown user
  both end in the same 401-INIT with `auth-failed`. Sessions wait in a bounded
  in-memory store under their random `sid` (4096 and the configuration's `time`,
  at least 60 s, by default), each behind its own lock, in two queues: a full
  store drops the oldest session still in its key exchange, and the oldest
  verified one only when there is none, since anyone can start (or replay) key
  exchanges but only users who know their password verify sessions (§17.3). They
  serve each req-VFY-C through the module's `nc` window: an unknown or expired
  `sid` and a repeated or out-of-window `nc` get 401-STALE (the latter ends the
  session), a wrong verifier 401-INIT with `auth-failed` (a session not yet
  verified is then dropped), malformed credentials `400`. A verified request
  reaches the service with the identity of a second lookup, and its response
  gets `Authentication-Info` with `vks`; a user that the lookup no longer knows
  loses the session. A dropped session can only make its requests meet
  401-STALE; a client that starts more key exchanges per lifetime than the store
  holds pushes out the key exchanges of others, so that new logins fail while it
  lasts.

TLS-only rules, such as sending `Bearer` tokens over TLS only, wait for the
TLS integration; until then the opt-in above stands in for them.

## Open design questions

These are decided in the milestones that need them, not in the scaffold:

- the TLS integration for `h2` and HTTPS (ALPN and certificate handling);
- the interface to the QUIC library that `whitetext-h3` will build on;
- whether the high-level client supports other protocol switches
  (`Upgrade`, plain `CONNECT` tunnels) than WebSocket; it refuses them for
  now.
