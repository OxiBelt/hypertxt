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
| `hypertxt-core` | shared | Methods, status codes, versions, header fields, target URI components, request and response heads (RFC 9110); `no_std` with `alloc` | yes |
| `hypertxt-h1` | low | HTTP/1.1 message syntax, body framing, persistent connections, `Upgrade` (RFC 9112) | yes |
| `hypertxt-h2` | low | HTTP/2 framing, HPACK, streams, flow control, settings (RFC 9113, RFC 7541) | yes |
| `hypertxt-h3` | low | Placeholder for HTTP/3 (RFC 9114) | no |
| `hypertxt` | high | Client and server API; re-exports the low-level crates by feature | yes |
| `hypertxt-e2e` | test tool | HTTP peer of the [Docker end-to-end tests](../tests/e2e/README.md) | no |

The dependency graph points one way: `hypertxt` depends on the protocol
crates and re-exports `hypertxt-core` at its root, and each protocol crate
depends on `hypertxt-core` once it has items. No protocol crate depends on
another, and the shared types do not depend on any protocol. Dependencies
are declared when the first item that uses them lands (Cargo warns about
unused ones).

## Protocols

| Protocol | Transport | How it is selected | Crate | Status |
|---|---|---|---|---|
| HTTP/1.1 | TCP or TLS | Default; ALPN `http/1.1` over TLS | `hypertxt-h1` | Implemented over TCP; TLS planned |
| HTTP/2 (`h2`) | TLS | ALPN `h2` | `hypertxt-h2` | Planned |
| HTTP/2 (`h2c`) | TCP | Prior knowledge of HTTP/2 support | `hypertxt-h2` | Planned |
| HTTP/3 | QUIC | ALPN `h3`, `Alt-Svc` / HTTPS records | `hypertxt-h3` | Waits for the QUIC library |

RFC 9113 deprecates the HTTP/1.1 `Upgrade: h2c` mechanism of RFC 7540, and
`h2c` here means prior knowledge. Whether to also accept the upgrade from
HTTP/1.1, for interoperability with older peers, is an open question of the
HTTP/2 milestone.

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
  once when a pooled connection turns out to be closed;
- `server::Server` accepts connections and answers requests with a
  `server::Service` (an async function from request to response), one
  task per connection, with time limits on idle connections and slow
  request heads; `server::serve_connection` serves one connection over
  any transport, and connections that switch protocols are handed to an
  `on_upgrade` hook;
- `Body` is a body in memory or streamed through a bounded channel, so a
  peer is read only as fast as its body is consumed.

HTTP/1.1 is the first protocol of the high-level API; `h2c` joins it in
the HTTP/2 milestone, and HTTPS and `h2` with the TLS integration.

## HTTP/2 (`hypertxt-h2`)

`hypertxt-h2` is sans-I/O: it never reads or writes a socket. The caller
hands it the bytes it received and sends the bytes it produces, so the same
code serves any transport, runtime or test harness. It is built in layers,
each usable on its own:

| Module | Contents | Status |
|---|---|---|
| `frame` | Frame header, the ten RFC 9113 frame types and unknown ones, decoding with the checks a frame needs on its own, encoding | Done |
| `hpack` | HPACK (RFC 7541): static and dynamic tables, integer, string and Huffman coding, `Encoder` and `Decoder` | Done |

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

## Open design questions

These are decided in the milestones that need them, not in the scaffold:

- the TLS integration for `h2` and HTTPS (ALPN and certificate handling);
- the interface to the QUIC library that `hypertxt-h3` will build on;
- whether the high-level client supports protocol switches (`Upgrade`,
  `CONNECT` tunnels); it refuses them for now.
