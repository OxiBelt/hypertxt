# Roadmap

| Milestone | Scope | Status |
|---|---|---|
| Foundation | Workspace and crate layout, MSRV, CI, Docker end-to-end matrix, release workflow | In progress |
| Shared types | `hypertxt-core`: RFC 9110 semantics | In progress |
| HTTP/1.1 | `hypertxt-h1`: RFC 9112 low-level layer | Done over TCP, in the Docker end-to-end matrix; TLS waits for browntls |
| HTTP/2 | `hypertxt-h2`: RFC 9113 and RFC 7541, `h2` and `h2c` | `h2c` done, in the Docker end-to-end matrix; `h2` waits for browntls |
| High-level API | `hypertxt`: client and server over the low-level layers | In progress (HTTP/1.1 and `h2c` over TCP) |
| HTTP/3 | `hypertxt-h3`: RFC 9114 and QPACK (RFC 9204) | Blocked on the QUIC library |

## Foundation

The foundation milestone sets up the repository only and implements no
library functionality:

- the Cargo workspace, crate layout and lint policy;
- Rust 1.100.0 as the MSRV, pinned in `rust-toolchain.toml`;
- CI: lint, MSRV check, a unit test matrix over toolchains and hosts,
  packaging and dependency policy;
- the Docker end-to-end matrix, whose hypertxt scenarios are pending until
  the protocols are implemented;
- the crates.io release workflows with Trusted Publishing (OIDC) and a
  checksum-verified bootstrap of the first release;
- repository policies (contribution, security, maintenance).

## Shared types

`hypertxt-core` holds the types that the protocol layers and the
high-level API share: methods, status codes, versions, header fields, the
target URI components and the request and response heads. It is `no_std`
with `alloc` and has no dependencies. Message bodies stay with the layers
that move them: the low-level crates hand out body bytes as they arrive,
and the high-level API defines its own body type.

## HTTP/2

The HTTP/2 milestone covers `h2c` first, over cleartext TCP; `h2` over TLS
waits for the TLS integration. The low-level layers of
[`hypertxt-h2`](Architecture.md#http2-hypertxt-h2) land in this order:

| Step | Scope | Status |
|---|---|---|
| Framing | Frame types, decoding and encoding (RFC 9113 §4, §6) | Done |
| HPACK | Header compression (RFC 7541) | Done |
| Connection | Streams, flow control, settings, field validation (RFC 9113 §5, §8) | Done, without server push |
| Upgrade | Starting from an HTTP/1.1 `Upgrade: h2c` (RFC 7540 §3.2) | Done |
| Server | `h2c` in the high-level server: prior knowledge and `Upgrade` | Done |
| Client | `h2c` in the high-level client, with prior knowledge | Done |
| End-to-end | `h2c` both ways in the Docker matrix, against nginx, Apache httpd and curl | Done |

## HTTP/3

HTTP/3 runs over QUIC. It will be implemented once the project's own QUIC
library exists; until then `hypertxt-h3` is an unpublished placeholder and
the `hypertxt` crate has no `h3` feature.
