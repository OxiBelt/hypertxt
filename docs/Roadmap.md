# Roadmap

| Milestone | Scope | Status |
|---|---|---|
| Foundation | Workspace and crate layout, MSRV, CI, Docker end-to-end matrix, release workflow | In progress |
| Shared types | `hypertxt-core`: RFC 9110 semantics | In progress |
| HTTP/1.1 | `hypertxt-h1`: RFC 9112 low-level layer | Done over TCP, in the Docker end-to-end matrix; TLS waits for browntls |
| HTTP/2 | `hypertxt-h2`: RFC 9113 and RFC 7541, `h2` and `h2c` | `h2c` done, in the Docker end-to-end matrix; `h2` waits for browntls |
| Security mechanisms | `hypertxt-security`: HTTP authentication, message signatures, digests, encrypted content coding | In progress |
| Header fields | Optional field syntaxes of `hypertxt-core`: Structured Fields, links, content disposition, origins and related RFCs | In progress |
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

## Security mechanisms

`hypertxt-security` lands one mechanism at a time, each sans-I/O first and
then in the high-level API
([Architecture](Architecture.md#security-hypertxt-security)):

| Step | Scope | Status |
|---|---|---|
| Crypto provider | `CryptoProvider`, HMAC, HKDF, PBKDF2, the RustCrypto provider | Done |
| PRECIS | RFC 8265 profiles | Done |
| Basic, Bearer | RFC 7617, RFC 6750 (with RFC 9700), sans-I/O | Done |
| Digest | RFC 7616, `Authentication-Info`, sans-I/O | Done |
| SCRAM, HOBA, Mutual | RFC 7804, RFC 7486, RFC 8120 | In progress |
| Encrypted content coding | RFC 8188 | Done |
| Digest Fields | RFC 9530 | Done |
| Message Signatures | RFC 9421 | Done |
| High-level API | Client and server integration | Planned |

## Header fields

Field syntaxes land in `hypertxt-core` as optional modules
([Architecture](Architecture.md#header-fields)), each with its high-level
use in `hypertxt` where one is needed:

| Step | Scope | Status |
|---|---|---|
| Structured Fields | RFC 9651 (`sf`) | Done |
| Extended parameter values | RFC 8187 (`ext-value`) | Done |
| Content disposition | RFC 6266 | Planned |
| Links | RFC 8288 (obsoletes RFC 5988), URI Templates (RFC 6570), `Link-Template` (RFC 9652) | Planned |
| IRIs and origins | RFC 3987, RFC 6454, on the RFC 3986 parser | Planned |
| Client Hints, deprecation and sunset | RFC 8942, RFC 9745, RFC 8594 | Planned |
| Link sets, problem details, API catalogs | RFC 9264, RFC 9457, RFC 9727 | Planned |

## HTTP/3

HTTP/3 runs over QUIC. It will be implemented once the project's own QUIC
library exists; until then `hypertxt-h3` is an unpublished placeholder and
the `hypertxt` crate has no `h3` feature.
