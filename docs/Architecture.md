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
| HTTP/1.1 | TCP or TLS | Default; ALPN `http/1.1` over TLS | `hypertxt-h1` | Planned |
| HTTP/2 (`h2`) | TLS | ALPN `h2` | `hypertxt-h2` | Planned |
| HTTP/2 (`h2c`) | TCP | Prior knowledge of HTTP/2 support | `hypertxt-h2` | Planned |
| HTTP/3 | QUIC | ALPN `h3`, `Alt-Svc` / HTTPS records | `hypertxt-h3` | Waits for the QUIC library |

RFC 9113 deprecates the HTTP/1.1 `Upgrade: h2c` mechanism of RFC 7540, and
`h2c` here means prior knowledge. Whether to also accept the upgrade from
HTTP/1.1, for interoperability with older peers, is an open question of the
HTTP/2 milestone.

## Open design questions

These are decided in the milestones that need them, not in the scaffold:

- the I/O model of the low-level crates (sans-I/O state machines or
  traits over a byte stream) and whether they support `no_std`;
- the asynchronous runtime of the high-level API and how it is selected;
- the TLS integration for `h2` and HTTPS (ALPN and certificate handling);
- the interface to the QUIC library that `hypertxt-h3` will build on.
