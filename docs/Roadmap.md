# Roadmap

| Milestone | Scope | Status |
|---|---|---|
| Foundation | Workspace and crate layout, MSRV, CI, Docker end-to-end matrix, release workflow | In progress |
| Shared types | `whitetext-core`: RFC 9110 semantics | In progress |
| HTTP/1.1 | `whitetext-h1`: RFC 9112 low-level layer | Done over TCP, in the Docker end-to-end matrix; TLS waits for browntls |
| HTTP/2 | `whitetext-h2`: RFC 9113 and RFC 7541, `h2` and `h2c` | `h2c` done, in the Docker end-to-end matrix; `h2` waits for browntls |
| Security mechanisms | `whitetext-security`: HTTP authentication, message signatures, digests, encrypted content coding | In progress |
| Header fields | Optional field syntaxes of `whitetext-core`: Structured Fields, links, content disposition, origins and related RFCs | In progress |
| High-level API | `whitetext`: client and server over the low-level layers | In progress (HTTP/1.1 and `h2c` over TCP) |
| HTTP extensions | RFC 8441, RFC 9218, RFC 7838, RFC 8336 as cargo features | In progress |
| Caching extensions | RFC 8246, RFC 5861, RFC 9211, RFC 9213, RFC 9875 on the RFC 9111 cache; RFC 8673, RFC 7089 | In progress |
| Internet-Drafts | draft-ietf-httpbis-resumable-upload-16, -unencoded-digest-05, -no-vary-search-11, -pre-denied-01 as cargo features ([Architecture](Architecture.md#internet-drafts)) | In progress |
| WebSocket | `whitetext-ws`: RFC 6455 over HTTP/1.1 and HTTP/2 (RFC 8441), and the `whitetext` API | `ws://` done over HTTP/1.1 and `h2c`, in the Docker end-to-end matrix; `wss://` waits for browntls |
| HTTP/3 | `whitetext-h3`: RFC 9114 and QPACK (RFC 9204) | Blocked on the QUIC library |

## Foundation

The foundation milestone sets up the repository only and implements no
library functionality:

- the Cargo workspace, crate layout and lint policy;
- Rust 1.100.0 as the MSRV, pinned in `rust-toolchain.toml`;
- CI: lint, MSRV check, a unit test matrix over toolchains and hosts,
  packaging and dependency policy;
- the Docker end-to-end matrix, whose whitetext scenarios are pending until
  the protocols are implemented;
- the crates.io release workflows with Trusted Publishing (OIDC) and a
  checksum-verified bootstrap of the first release;
- repository policies (contribution, security, maintenance).

## Shared types

`whitetext-core` holds the types that the protocol layers and the
high-level API share: methods, status codes, versions, header fields, the
target URI components and the request and response heads. It is `no_std`
with `alloc` and has no dependencies. Message bodies stay with the layers
that move them: the low-level crates hand out body bytes as they arrive,
and the high-level API defines its own body type.

## HTTP/2

The HTTP/2 milestone covers `h2c` first, over cleartext TCP; `h2` over TLS
waits for the TLS integration. The low-level layers of
[`whitetext-h2`](Architecture.md#http2-whitetext-h2) land in this order:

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

`whitetext-security` lands one mechanism at a time, each sans-I/O first and
then in the high-level API
([Architecture](Architecture.md#security-whitetext-security)):

| Step | Scope | Status |
|---|---|---|
| Crypto provider | `CryptoProvider`, HMAC, HKDF, PBKDF2, the RustCrypto provider | Done |
| PRECIS | RFC 8265 profiles | Done |
| Basic, Bearer | RFC 7617, RFC 6750 (with RFC 9700), sans-I/O | Done |
| Digest | RFC 7616, `Authentication-Info`, sans-I/O | Done |
| SCRAM, HOBA, Mutual | RFC 7804, RFC 7486, RFC 8120 | Done |
| Encrypted content coding | RFC 8188 | Done |
| Digest Fields | RFC 9530 | Done |
| Message Signatures | RFC 9421 | Done |
| High-level API | Client and server integration: `Basic`, `Bearer`, `Digest`, SCRAM and Mutual authenticators and server wrappers done; the Docker end-to-end matrix runs all five, `Basic` with nginx and httpd and `Digest` with httpd too | In progress |

## Header fields

Field syntaxes land in `whitetext-core` as optional modules
([Architecture](Architecture.md#header-fields)), each with its high-level
use in `whitetext` where one is needed:

| Step | Scope | Status |
|---|---|---|
| Structured Fields | RFC 9651 (`sf`) | Done |
| Extended parameter values | RFC 8187 (`ext-value`) | Done |
| Content disposition | RFC 6266 (`content-disposition`) | Done |
| Links | RFC 8288 (`link`, obsoletes RFC 5988) | Done |
| URI Templates | RFC 6570 (`uri-template`) | Done |
| `Link-Template` | RFC 9652 (`link-template`) | Done |
| IRIs and origins | RFC 3987 (`iri`), RFC 6454 (`origin`), on the RFC 3986 parser; no IDNA | Done |
| Client Hints | RFC 8942 (`client-hints`): `Accept-CH`; the client's opt-in store waits for TLS, since only secure transports may opt in | Done |
| Deprecation and sunset | RFC 9745 (`deprecation`), RFC 8594 (`sunset`) | Done |
| JSON | RFC 8259 (`json`), the base of the next row | Done |
| Problem details | RFC 9457 (`problem-details`), JSON format | Done |
| Link sets | RFC 9264 (`linkset`) | Done |
| API catalogs | RFC 9727 (`api-catalog`); serving the well-known URI waits for TLS | Done |

## HTTP extensions

Each extension is a cargo feature with a sans-I/O part and a Tokio part,
landed in that order ([extensions](Architecture.md#extensions)). Where an
RFC defers to an older one that a newer RFC replaced, the newer one is
followed: RFC 9113 for RFC 7540, and RFC 9110 for RFC 7230 and RFC 7231.

| Extension | Scope | Status |
|---|---|---|
| Extended `CONNECT` (RFC 8441) | `SETTINGS_ENABLE_CONNECT_PROTOCOL`, `:protocol`, tunnels over `h2c` streams | Done (sans-I/O and Tokio), in the Docker end-to-end matrix with WebSockets through Apache httpd |
| Priorities (RFC 9218) | `Priority` field, `PRIORITY_UPDATE`, `SETTINGS_NO_RFC7540_PRIORITIES`, server scheduling | Done (sans-I/O and Tokio `h2c` server) |
| Alternative services (RFC 7838) | `Alt-Svc` and `Alt-Used` fields, `ALTSVC` frame, client cache | Done (sans-I/O and Tokio); using an alternative needs TLS (§2.1) |
| `ORIGIN` frame (RFC 8336) | Frame and origin set | Sans-I/O done; the Tokio part waits for `h2` over TLS, since clients ignore the frame over `h2c` (§2.2) |

## WebSocket

The WebSocket Protocol (RFC 6455) lives in the published `whitetext-ws`
crate without I/O ([WebSocket](Architecture.md#websocket-whitetext-ws)), and
the `whitetext` crate adds the Tokio API on top. It lands in this order:

| Step | Scope | Status |
|---|---|---|
| Handshake and framing | Opening handshake over HTTP/1.1 and HTTP/2, frame headers, masking, close payloads | Done (sans-I/O) |
| Connection | Messages, fragments, control frames, UTF-8 checks, the closing handshake, limits | Done (sans-I/O) |
| URIs | `ws` and `wss` URIs (§3) and their well-known URIs (RFC 8307) | Done (sans-I/O) |
| Extensions | `permessage-deflate` (RFC 7692) | Not planned yet: compression is left out for now; servers decline it, clients do not offer it |
| Tokio API | `ws://` client and server over HTTP/1.1 `Upgrade` and `h2c` extended `CONNECT` (`whitetext::websocket`) | Done; `wss://` waits for browntls |
| End-to-end tests | WebSocket scenarios in the Docker matrix: curl, and nginx and Apache httpd as proxies; subprotocol negotiation, a well-known URI (RFC 8307) and declined `permessage-deflate` offers (RFC 7692 §5) | Done |

## HTTP extensions

| Step | Scope | Status |
|---|---|---|
| Optimistic protocol transitions | RFC 9931: refused `CONNECT` closes, no optimistic switch in the client, `whitetext-h1` and `whitetext` | Done |
| QUERY method | RFC 10008: `Method::QUERY`, `query` module (sans-I/O) | Done |
| QUERY in the high-level API | RFC 10008: `Client::query`, `server::query`, client caching keyed on the content (`cache`), end-to-end scenarios | Done |
| Incremental forwarding | RFC 10036: `Incremental` field and refusals, `incremental` module (sans-I/O) | Done |
| Incremental forwarding in the high-level API | RFC 10036: streaming both ways without buffering, end-to-end scenarios | Done |

## Caching extensions

Extensions of HTTP caching and related RFCs, each a Cargo feature with a
sans-I/O part in `whitetext-core` and the Tokio part in `whitetext`
([Caching extensions](Architecture.md#caching-extensions)):

| Step | Scope | Status |
|---|---|---|
| Immutable responses | RFC 8246: `immutable` in the cache policy | Sans-I/O done |
| Immutable responses in the client | RFC 8246: `MemoryCache` on reloads | Done |
| Stale content | RFC 5861: `stale-while-revalidate` and `stale-if-error` in the cache policy | Sans-I/O done |
| Stale content in the client | RFC 5861: background revalidation and stale answers on errors in `MemoryCache` | Done |
| Cache status | RFC 9211: the `Cache-Status` field, `cache_status` module | Sans-I/O done |
| Cache status in the client | RFC 9211: a member for each response of `MemoryCache` | Planned |

## Proxies and tunnels

The RFCs that intermediaries and tunnels use, each a cargo feature with a
sans-I/O module in `whitetext-core` and the Tokio part in `whitetext`
([proxies and tunnels](Architecture.md#proxies-and-tunnels)). Parts that
need TLS wait for browntls.

| Step | Scope | Status |
|---|---|---|
| `Forwarded` field | RFC 7239: elements, node identifiers, `forwarded` module (sans-I/O) | Done |
| `Forwarded` in the server | RFC 7239: `server::Builder::forwarded` adds an element for each connection, parameters configured one by one | Done |
| `Proxy-Status` field | RFC 9209 and RFC 9532: members, parameters, error types, `next-hop-aliases`, `proxy_status` module (sans-I/O) | Done |
| `Proxy-Status` for gateways | RFC 9209: client errors mapped to proxy error types, error responses | Done |
| `CDN-Loop` field | RFC 8586: entries, identifiers, counting, `cdn_loop` module (sans-I/O) | Done |
| `CDN-Loop` in the server | RFC 8586: `server::DetectCdnLoop` refuses loops and adds the entry | Done |
| Well-known URIs | RFC 8615: names, paths, URIs, `well_known` module (sans-I/O) | Done |
| Well-known URIs in the client and server | RFC 8615: `server::WellKnownRoutes`, `Client::well_known` | Done |
| Capsule Protocol | RFC 9297: capsules, `DATAGRAM`, `Capsule-Protocol`, `capsule` module (sans-I/O); HTTP/3 datagrams wait for HTTP/3 | Done |
| Capsule Protocol tunnels | RFC 9297: `capsule::Tunnel` over HTTP/1.1 `Upgrade` and `h2c` extended `CONNECT`, `capsule::Accept`, `Client::open_tunnel` | Done |
| UDP proxying | RFC 9298: URI templates, targets, request and response rules, UDP payloads in HTTP Datagrams, `connect_udp` module (sans-I/O) | Done |
| UDP proxying in the client and server | RFC 9298: `Client::connect_udp`, `connect_udp::UdpTunnel`, `server::UdpProxy`; setting the IPv4 don't-fragment bit explicitly needs a socket option outside Tokio | Done |
| IP proxying | RFC 9484: URI templates, scopes, address and route capsules, IP packet checks, `connect_ip` module (sans-I/O) | Done |
| IP proxying in the client and server | RFC 9484 requires TLS or QUIC (§4), and an IP proxy needs a TUN device or raw sockets | Waits for browntls |
| TCP proxying (CONNECT-TCP) | draft-ietf-httpbis-connect-tcp-18: URI templates, targets, request and response rules, `DATA` and `FINAL_DATA` capsules, clean and abrupt ends, refusals of classic `CONNECT`, `connect_tcp` module (sans-I/O) | Done |
| TCP proxying in the client and server | draft-ietf-httpbis-connect-tcp-18: `Client::connect_tcp`, `connect_tcp::TcpTunnel` with `relay`, `server::TcpProxy` (Happy Eyeballs, 100 (Continue), `Proxy-Status`), clean and abrupt closures as `FINAL_DATA`, TCP RST and `CONNECT_ERROR`; TLS early data and `https` proxies wait for browntls | Done |
| Binary HTTP messages | RFC 9292: known- and indeterminate-length encoding, strict decoding, `bhttp` module (sans-I/O) | Done |
| Binary HTTP messages in the client and server | RFC 9292: conversions from and to requests and responses with trailers and interim responses, `Client::send_binary`; Oblivious HTTP (RFC 9458) needs HPKE and is not planned here | Done |
| Building protocols with HTTP | RFC 9205 (BCP 56): a review of the library and its extensions against the guidance, with gaps, in [Building on HTTP](BuildingOnHttp.md) | Done |

## WebDAV extensions

The extensions of WebDAV (RFC 4918), each a Cargo feature with a sans-I/O
module in `whitetext-core` and the Tokio part in `whitetext`
([WebDAV extensions](Architecture.md#webdav-extensions)). CalDAV, CardDAV
and collection synchronization build on them in their own stack. Where RFCs
disagree, the newest one is followed (RFC 7237 for the safety and
idempotence of the methods).

| Step | Scope | Status |
|---|---|---|
| Methods and field names | RFC 3253, 3744, 3648, 4437, 5323, 7240 | Done |
| Reports | RFC 3253 §3.6, §3.8: `REPORT`, `DAV:supported-report-set`, `DAV:expand-property` (`webdav::report`) | Sans-I/O done |
| Preferences | RFC 7240 and RFC 8144: `prefer`, `webdav_prefer` | Sans-I/O done |
| Extended `MKCOL` | RFC 5689 | Sans-I/O done |
| `POST` to collections | RFC 5995 | Sans-I/O done |
| Quotas | RFC 4331 | Sans-I/O done |
| Ordered collections | RFC 3648 | Sans-I/O done |
| Redirect references | RFC 4437 | Sans-I/O done |
| `SEARCH` | RFC 5323 | Sans-I/O done |
| Access control | RFC 3744 | Sans-I/O done |
| Versioning | RFC 3253 | Sans-I/O basic packages done |
| Client and server | `webdav::DavClient` and `webdav::FileSystem` for the extensions | Planned |
| Fuzzing and end-to-end tests | Fuzz targets for the new bodies and fields, Docker scenarios | Planned |

## Cookies

HTTP state management after draft-ietf-httpbis-rfc6265bis-22, which
obsoletes RFC 6265, RFC 2965 and RFC 2109
([Cookies](Architecture.md#cookies)):

| Step | Scope | Status |
|---|---|---|
| Cookie fields | RFC 6265bis: `Set-Cookie` parsing and serialization, `cookie-date`, the `Cookie` field, `cookie` module (sans-I/O) | Sans-I/O done |
| Cookie store | RFC 6265bis: the storage and retrieval models, `cookie::Jar` (sans-I/O) | Sans-I/O done |
| Cookies in the client | RFC 6265bis: `client::CookieJar` and `Builder::cookie_jar` store and send cookies over HTTP/1.1, `h2c` and WebSocket handshakes; servers use the sans-I/O `SetCookie` and `request_cookies` | Done |
| Legacy cookies | RFC 2965 (`Set-Cookie2`, `Cookie2`) and RFC 2109 are obsolete: not supported | Done |

## HTTP/3

HTTP/3 runs over QUIC. It will be implemented once the project's own QUIC
library exists; until then `whitetext-h3` is an unpublished placeholder and
the `whitetext` crate has no `h3` feature.
