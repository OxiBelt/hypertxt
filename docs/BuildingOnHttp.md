# Building protocols with HTTP (RFC 9205)

[RFC 9205](https://www.rfc-editor.org/rfc/rfc9205) (BCP 56) is guidance for
specifications that use HTTP, not a protocol: there is nothing in it to
implement. whitetext is the HTTP layer such applications run on, so this
review asks two questions for each section:

- **Library**: does whitetext let an application follow the advice, and
  does it avoid baking in what the BCP warns against?
- **Extensions**: do the HTTP extensions whitetext implements on its own
  initiative (the proxy and tunnel modules in particular) follow the same
  advice in their APIs?

It covers whitetext as of the proxy and tunnel work (RFC 7239, 9209, 9532,
8586, 8615, 9297, 9298, 9484, 9292). Status words: **Follows** (nothing to
do), **Partial** (followed with a gap that is listed) and **Gap** (not
followed yet, with the reason). Gaps that wait for TLS or for compression
are out of scope for the first milestone ([Roadmap](Roadmap.md)).

## Summary

| RFC 9205 | Topic | Status |
|---|---|---|
| §3.1, §4.1 | Generic semantics, version independence | Follows |
| §4.2 | Server behaviour: media types, fields, link relations | Follows |
| §4.3 | Client behaviour: redirects, cookies, certificates, negotiation | Partial |
| §4.4.1 | Discovering URLs: well-known URIs, URI Templates | Follows |
| §4.4.2, §4.4.3 | URI schemes and ports | Partial |
| §4.5 | Methods: `GET` safety, `OPTIONS` | Follows |
| §4.6, §4.6.1 | Status codes, redirection | Follows |
| §4.7 | Header fields: Structured Fields, registration | Follows |
| §4.8 | Message content and media types | Follows |
| §4.9 | Caching: freshness, stale responses, `Vary` | Follows |
| §4.10, §4.11 | Application state, multiple requests | Follows |
| §4.12 | Client authentication | Follows |
| §4.13, §4.14 | Coexisting with browsers, application boundaries | Partial |
| §4.15 | Server push | Follows |
| §4.16 | Versioning and evolution | Follows |
| §6 | Security and privacy considerations | Partial |

## Generic semantics and versions (§3.1, §4.1)

Applications "MUST NOT specify a maximum version" of HTTP and should rely
on the version-independent semantics of RFC 9110.

- **Library**: requests and responses are the version-independent
  `whitetext_core::{RequestHead, ResponseHead}` for HTTP/1.1, `h2c` and
  (later) HTTP/3; the version is chosen by the connection, not by the
  application's types. Interim responses, trailers and protocol upgrades
  are available on every version that has them.
- **Extensions**: `capsule::Tunnel`, `connect_udp::UdpTunnel` and
  `Client::open_tunnel` work over HTTP/1.1 `Upgrade` and HTTP/2 extended
  `CONNECT` with the same API (RFC 9297 §3.2). Binary messages (RFC 9292)
  carry no version, and `bhttp::into_request` produces version-free heads.

## Server and client behaviour (§4.2, §4.3)

§4.2 asks applications to define media types, header fields and link
relations. whitetext has the building blocks: `media_type`, `link` and
`link_template` (RFC 8288, RFC 9652), `linkset` and `api_catalog`
(RFC 9264, RFC 9727), `problem_details` (RFC 9457) and `sf` (RFC 9651).

§4.3 lists client behaviours applications should pin down:

- **Redirects**: not followed unless `Builder::follow_redirects` (feature
  `redirect`) says so; `client::RedirectPolicy` lets an application decide
  per redirect, and credentials, cookies and `Host` are not carried to
  another origin (§4.6.1 asks applications to say what happens; whitetext
  leaves the choice to them). **Follows.**
- **Cookies** (RFC 6265): whitetext has no cookie store; applications that
  need cookies handle the fields themselves. **Gap**, recorded here so
  that applications do not assume one.
- **Certificates**: HTTPS waits for the TLS integration (browntls); the
  certificate checks of RFC 9110 §4.3.4 come with it. **Gap (TLS).**
- **Negotiated features**: content codings are not implemented (no
  compression in this milestone), and the client does not advertise any,
  so it never receives a coding it cannot read; `negotiation` (RFC 9110
  §12) lets applications negotiate media types and languages. **Follows**
  for what exists.

## URLs, schemes and ports (§4.4)

§4.4.1 rules out fixed path prefixes and points to well-known URIs and URI
Templates.

- **Library**: `well_known` and `server::WellKnownRoutes`/
  `Client::well_known` (RFC 8615), `uri_template` (RFC 6570) and
  `link_template` (RFC 9652) let applications publish entry points without
  owning the server's namespace. `WellKnownRoutes` passes everything
  outside its names to the application's service.
- **Extensions**: UDP and IP proxying take the proxy's URI Template from
  the application (`connect_udp::Template`, `connect_ip::Template`), with
  `default_for` producing the registered well-known template only as a
  default (RFC 9298 §3, RFC 9484 §3). `UdpProxy` matches requests by path
  and query, so the template's authority can name any deployment.
  **Follows.**

§4.4.2 recommends `https`; §4.4.3 recommends the default ports.

- `http` with port 80 by default is all the client speaks today; `https`
  waits for TLS. **Partial (TLS).** The extensions accept `https` in
  templates and well-known URIs (and `ws`/`wss`, RFC 8307), so no API
  change is needed when TLS lands.

## Methods (§4.5)

- `GET` stays safe: the client never adds content to `GET` and sends no
  framing fields for an empty body of `GET`, `HEAD`, `DELETE`, `OPTIONS`,
  `TRACE` or `CONNECT` (RFC 9110 §8.6). Applications that need a safe
  request with content get `QUERY` (RFC 10008, feature `query`), which is
  what §4.5.1 asks for instead of `GET` with content.
- `OPTIONS` is an ordinary method for the application to answer; the
  WebDAV server answers it itself.
- The extensions use the methods their RFCs prescribe: `GET` with
  `Upgrade` or extended `CONNECT` for tunnels, and `GET` and `HEAD`
  only for well-known documents (`WellKnownRoutes` answers other methods
  with 405 and `Allow: GET, HEAD`). **Follows.**

## Status codes and redirection (§4.6)

- Status codes are not restricted to the registered ones: `StatusCode`
  takes any three-digit code, and applications decide what a code means
  for them rather than whitetext mapping codes onto application errors.
- The extensions report failures with generic status codes and put the
  detail in fields, as §4.6 recommends: tunnels refused with 400 or 404
  (`connect_udp::RequestError::status`), loops with 502 and
  `Proxy-Status: …; error=proxy_loop_detected` (RFC 8586, RFC 9209),
  forwarding failures with the status RFC 9209 recommends for the error
  type (502 otherwise) and a `Proxy-Status` error type
  (`proxy_status::error_response`). **Follows.**

## Header fields (§4.7)

§4.7 recommends Structured Fields (RFC 9651) for new fields and warns
against fields whose meaning depends on other fields or on the version.

- **Library**: `sf` parses and serializes Items, Lists and Dictionaries,
  and the newer fields whitetext implements use it (`Proxy-Status`,
  `Capsule-Protocol`, `Incremental`, `Accept-Query`, `Priority`).
- **Extensions**: older fields keep their own grammar where their RFC
  defines one (`Forwarded`, `CDN-Loop`), and whitetext writes values that
  read back to the same thing (checked by the `proxy_fields` fuzz target).
  Connection-specific fields are removed when messages are forwarded or
  turned into binary messages (`bhttp::remove_connection_fields`, RFC
  9110 §7.6.1). **Follows.**

## Content (§4.8)

Content is bytes with a media type the application chooses; the library
does not assume JSON or any format. `bhttp::MEDIA_TYPE` and
`capsule` use the media type or the upgrade token of their RFC. **Follows.**

## Caching (§4.9)

- **Library**: `cache` (RFC 9111) implements freshness, heuristic
  freshness, stale responses only where the request allows them
  (`max-stale`) and `Vary`, and the client's `MemoryCache` honours what
  the server says rather than application-specific rules, as §4.9.3 asks.
  The `Cache-Control` extensions of RFC 5861 (§4.9.2's
  `stale-while-revalidate` and `stale-if-error`) come with the caching
  work, outside this review.
- **Extensions**: tunnels are not cacheable (2xx to extended `CONNECT`,
  101); the gateway in the E2E peer and `Client::send_binary` go through
  the client's cache settings like any other request. **Follows.**

## Application state and multiple requests (§4.10, §4.11)

The client pools connections per origin and the server is stateless
between requests unless the application keeps state; nothing ties
application state to a connection (HTTP/2 multiplexes requests, and
HTTP/1.1 retries a request on a stale pooled connection only when it can
replay its body). Tunnels are the exception the RFCs define: a
`capsule::Tunnel` lives on its own stream or connection. **Follows.**

## Client authentication (§4.12)

Authentication uses the generic `WWW-Authenticate`/`Authorization`
framework (`auth`, `security`), with schemes as features (Basic, Bearer,
Digest, SCRAM, HOBA, Mutual, signatures). Credentials go only to their
protection space and over `http` only by explicit opt-in. **Follows.**

## Browsers and application boundaries (§4.13, §4.14)

§4.13 asks applications to consider that browsers can reach their
resources (CORS, content sniffing, `X-Content-Type-Options`, framing);
§4.14 to respect the origin as the security boundary.

- whitetext does not add browser-defence fields itself: that is the
  application's or the deployment's policy. The origin boundary is kept
  where whitetext acts on its own: redirects across origins drop
  credentials, authenticators send credentials only to their protection
  space, and HTTP/2 coalescing (RFC 8336 `ORIGIN`) waits for TLS.
- The E2E proxy peer allows UDP tunnels only to its own loopback echo;
  `server::UdpProxy` refuses unspecified, broadcast and multicast
  destinations always, loopback and link-local ones by default (checking
  IPv4-mapped IPv6 addresses as IPv4), and leaves the rest to the
  application's `allow` filter, so a deployment decides which networks a
  proxy reaches.
  **Partial**: nothing in the library helps applications set browser
  defences (for example a helper for `X-Content-Type-Options`).

## Server push (§4.15)

§4.15 advises against relying on server push. whitetext's HTTP/2 client
disables push in its settings and refuses `PUSH_PROMISE`, and its server
never pushes; 103 (Early Hints, RFC 8297) is supported instead.
**Follows.**

## Versioning and evolution (§4.16)

Unknown fields, link relations, status codes, `Proxy-Status` parameters,
`Forwarded` extension parameters, capsule types and HTTP Datagram context
IDs are kept or skipped, not refused, so peers can extend them: unknown
capsules are passed on (`capsule::Event`) and unknown datagram contexts
dropped (RFC 9298 §4), as their RFCs require. **Follows.**

## Security and privacy (§6)

- `Forwarded` discloses client addresses: `server::Builder::forwarded`
  chooses per parameter whether to send real addresses, obfuscated
  identifiers or nothing (RFC 7239 §8); the default sends `for` as an
  obfuscated identifier and no `by`.
- `proxy_status::error_response` reports only the error type, never the
  error's message (RFC 9209 §4).
- The capsule decoder bounds what it buffers and skips longer capsules;
  binary messages are decoded strictly and bounded by the caller's limit
  (`Client::send_binary`, `bhttp::read_request`).
- HTTPS-only protections (certificate checks, `Secure` cookies, HSTS) wait
  for TLS. **Partial (TLS).**

## Follow-up

- Cookies (RFC 6265bis) if an application needs a client cookie store.
- TLS (browntls): `https`, certificate checks, IP proxying (RFC 9484
  requires TLS or QUIC), HTTP/2 coalescing.
- Optional helpers for browser-facing deployments (§4.13).
