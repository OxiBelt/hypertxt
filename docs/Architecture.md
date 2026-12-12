# Architecture

hypertxt is an HTTP library with two levels of API:

- **Low level**: one crate per protocol version that implements its wire
  format and connection state machine. These crates are meant to be usable
  on their own by applications, proxies and test tools that drive the I/O
  themselves.
- **High level**: a client and a server in the `hypertxt` crate that
  negotiate the protocol version, manage connections and drive the low-level
  layers.

This document records the structure; the [roadmap](Roadmap.md) tracks
which layers are implemented.

## Crates

| Crate | Level | Contents | Published |
|---|---|---|---|
| `hypertxt-core` | shared | Methods, status codes, versions, header fields, target URI components, request and response heads, field value syntax, dates, media types, entity tags (RFC 9110), data encodings (RFC 4648); optional field syntaxes by feature ([Header fields](#header-fields)); `no_std` with `alloc` | yes |
| `hypertxt-h1` | low | HTTP/1.1 message syntax, body framing, persistent connections, `Upgrade` (RFC 9112) | yes |
| `hypertxt-h2` | low | HTTP/2 framing, HPACK, streams, flow control, settings (RFC 9113, RFC 7541) | yes |
| `hypertxt-h3` | low | Placeholder for HTTP/3 (RFC 9114) | no |
| `hypertxt-security` | low | HTTP authentication schemes, message signatures, digests and encrypted content coding, behind a cryptography provider interface | yes |
| `hypertxt` | high | Client and server API; re-exports the low-level crates by feature | yes |
| `hypertxt-e2e` | test tool | HTTP peer of the [Docker end-to-end tests](../tests/e2e/README.md) | no |

The cargo-fuzz project in `fuzz/` is not a workspace member: it depends on
`hypertxt-core`, `hypertxt-h1` and `hypertxt-h2` by path and fuzzes their
untrusted-input surfaces ([Fuzz targets](../fuzz/README.md)).

The dependency graph points one way: `hypertxt` depends on the protocol
crates and re-exports `hypertxt-core` at its root, and each protocol crate
depends on `hypertxt-core` once it has items. No protocol crate depends on
another, and the shared types do not depend on any protocol.
Of the workspace crates, `hypertxt-security` depends on `hypertxt-core`
only; it is re-exported as `hypertxt::security` by the `security`
feature. Dependencies
are declared when the first item that uses them lands (Cargo warns about
unused ones).

## Protocols

| Protocol | Transport | How it is selected | Crate | Status |
|---|---|---|---|---|
| HTTP/1.1 | TCP or TLS | Default; ALPN `http/1.1` over TLS | `hypertxt-h1` | Implemented over TCP; TLS planned |
| HTTP/2 (`h2`) | TLS | ALPN `h2` | `hypertxt-h2` | Planned |
| HTTP/2 (`h2c`) | TCP | Prior knowledge of HTTP/2 support; HTTP/1.1 `Upgrade: h2c` | `hypertxt-h2` | Implemented; the client uses prior knowledge only |
| HTTP/3 | QUIC | ALPN `h3`, `Alt-Svc` / HTTPS records | `hypertxt-h3` | Waits for the QUIC library |

`h2c` means prior knowledge first. RFC 9113 deprecates the HTTP/1.1
`Upgrade: h2c` mechanism of RFC 7540, but older peers such as
`curl --http2` still use it, so `hypertxt-h2` can also start a connection
from an upgrade (see [Upgrade](#upgrade-from-http11)).

## I/O model

The low-level crates are sans-I/O state machines, like the connections of
`browntls-core`: the caller feeds them the bytes read from a transport,
takes events out, sends messages in, and writes the bytes they produce.
They never block, spawn or time out on their own, so they work over any
transport and runtime, and they bound what a peer can make them buffer.
`hypertxt-core` is `no_std` with `alloc`; the protocol crates use `std`.

The high-level API of `hypertxt` drives them on Tokio, as `browntls-tokio`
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

HTTP/1.1 is the first protocol of the high-level API; the server and the
client also speak `h2c`, and HTTPS and `h2` come with the TLS
integration.

## HTTP/2 (`hypertxt-h2`)

`hypertxt-h2` is sans-I/O: it never reads or writes a socket. The caller
hands it the bytes it received and sends the bytes it produces, so the same
code serves any transport, runtime or test harness. It is built in layers,
each usable on its own:

| Module | Contents | Status |
|---|---|---|
| `frame` | Frame header, the ten RFC 9113 frame types and unknown ones, decoding with the checks a frame needs on its own, encoding | Done |
| `hpack` | HPACK (RFC 7541): static and dynamic tables, integer, string and Huffman coding, `Encoder` and `Decoder` | Done |
| `conn` | The connection state machine for clients and servers: preface, settings, streams, flow control, field validation, mapping onto `hypertxt-core` heads, abuse limits | Done (no server push) |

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
responses are `hypertxt_core::RequestHead` and `ResponseHead`; bodies are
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
  server sends to stop a request body it does not need (§8.1). Extended
  `CONNECT` (RFC 8441) is not supported. Outgoing heads get their
  pseudo-header fields from the head, and connection-specific fields are
  dropped.
- Limits (`conn::Config`): the field section size (`max_header_list_size`,
  answered with 431 by a server, with the HPACK state kept), the buffered
  field block (`max_field_block_size`, a connection error since the block
  cannot be skipped), streams cancelled beyond those completed
  (`max_cancelled_streams`, against the "rapid reset" attack), resets this
  endpoint sends for the peer's errors (`max_error_resets`), answers to
  pings and settings the peer does not read (`max_control_backlog`), and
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
and other timers (the caller owns time). `HEADERS` on a lower client
stream identifier that was never used is reported as `STREAM_CLOSED`, not
`PROTOCOL_ERROR`, since skipped identifiers are not tracked; both end the
connection.

### Upgrade from HTTP/1.1

The HTTP/1.1 side of an upgrade (RFC 7540 §3.2) belongs to `hypertxt-h1`:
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

## Security (`hypertxt-security`)

`hypertxt-security` holds the HTTP security mechanisms without I/O: it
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
digests are written in, belong to `hypertxt-core`. The high-level API
drives these modules for the client (answering challenges, signing,
encrypting and digesting bodies) and the server (checking credentials,
signatures and digests); TLS-only rules, such as sending `Bearer` tokens
over TLS only, wait for the TLS integration.

## Header fields

Field syntaxes that only some applications need are optional modules of
`hypertxt-core`, each behind a Cargo feature of the same name that the
`hypertxt` crate passes through, as `browntls-core` and `browntls` do with
their features. They are sans-I/O: they parse field values into types and
serialize them back, and the protocol crates and the high-level API build
on them.

| Feature | Module | Contents | Status |
|---|---|---|---|
| `sf` | `sf` | Structured Field Values (RFC 9651): Items, Lists, Dictionaries, every bare item type, canonical serialization | Done |
| `ext-value` | `ext_value` | Extended parameter values (RFC 8187): `charset'language'value-chars`, decoding UTF-8 and ISO-8859-1, encoding UTF-8 | Done |

`sf` parses exactly as RFC 9651 §4.2 says, without recursion and with
allocations proportional to the input, so the field size limits of the
protocol layers bound its cost; a field sent as several lines is parsed
as their combination. Byte Sequences accept missing padding and non-zero
pad bits, which §4.2.7 asks parsers not to refuse. The HTTP working
group's structured-field-tests run in its tests. It is on by default in
`hypertxt`.

## Open design questions

These are decided in the milestones that need them, not in the scaffold:

- the TLS integration for `h2` and HTTPS (ALPN and certificate handling);
- the interface to the QUIC library that `hypertxt-h3` will build on;
- whether the high-level client supports protocol switches (`Upgrade`,
  `CONNECT` tunnels); it refuses them for now.
