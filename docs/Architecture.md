# Architecture

hypertxt is an HTTP library with two levels of API:

- **Low level**: one crate per protocol version that implements its wire
  format and connection state machine. These crates are meant to be usable
  on their own by applications, proxies and test tools that drive the I/O
  themselves.
- **High level**: a client and a server in the `hypertxt` crate that
  negotiate the protocol version, manage connections and drive the low-level
  layers.

This document records the intended structure. No layer is implemented yet;
the [roadmap](Roadmap.md) tracks progress.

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

## Open design questions

These are decided in the milestones that need them, not in the scaffold:

- the TLS integration for `h2` and HTTPS (ALPN and certificate handling);
- the interface to the QUIC library that `hypertxt-h3` will build on;
- whether the high-level client supports protocol switches (`Upgrade`,
  `CONNECT` tunnels); it refuses them for now.
