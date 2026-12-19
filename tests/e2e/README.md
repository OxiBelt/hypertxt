# Docker end-to-end tests

The end-to-end matrix runs HTTP clients and servers in separate containers on
a Docker network created for each run. `e2e.py` defines the matrix, the
suites, the scenarios and the checks; the
[Docker E2E workflow](../../.github/workflows/e2e.yml) runs one suite on one
architecture per job.

## Matrix

| Architecture | Runner | Rust target |
|---|---|---|
| `amd64` | `ubuntu-26.04` | `x86_64-unknown-linux-musl` |
| `arm64` | `ubuntu-26.04-arm` | `aarch64-unknown-linux-musl` |

The matrix runs on Linux runners only. Windows and macOS have no Docker E2E
jobs; their CI coverage is the unit test matrix of the
[Rust workflow](../../.github/workflows/rust.yml).

| Suite | Server | Protocols |
|---|---|---|
| `nginx` | nginx 1.31 | `http1`, `h2c`, `http1-tls`, `h2`, `ws` |
| `httpd` | Apache httpd 2.4 | `http1`, `h2c`, `h2c-upgrade`, `http1-tls`, `h2`, `ws`, `ws-h2c` |

The protocols are HTTP/1.1 over TCP (`http1`), h2c with prior knowledge
(`h2c`), h2c by the HTTP/1.1 `Upgrade` of RFC 7540 (`h2c-upgrade`, deprecated
by RFC 9113 and run as a peer baseline only), and HTTP/1.1 and h2 over TLS
selected with ALPN (`http1-tls`, `h2`). The WebSocket protocols are RFC
6455 over HTTP/1.1 (`ws`) and over `h2c` by the extended `CONNECT` of RFC
8441 (`ws-h2c`). curl 8.24 is the reference client of every suite; it has
no WebSocket over HTTP/2. The peer images are the official images, pinned
by digest in `tests/e2e/peer/` and updated by Dependabot.

## Scenarios

- **Baseline**: curl against the suite's server, for each protocol that
  the server answers itself (not the WebSocket ones below). These check
  the matrix itself (images, network, test PKI, ports) and that the
  expected protocol version was negotiated.
- **whitetext**: the `whitetext-e2e` peer (`crates/whitetext-e2e`) as the client
  against the suite's server (`whitetext -> nginx`), and as the server for
  curl (`curl -> whitetext`). Both check the body and the HTTP version, as
  the baseline does. They run for the protocols that
  `whitetext-e2e capabilities` reports and are pending for the others; the
  run fails if the binary reports a name no protocol of the harness has.
- **Header fields**: `GET /fields` from curl against the suite's server for
  every protocol but `ws` and `ws-h2c` (`curl -> nginx (h2, fields)`), and
  the two whitetext directions for the protocols whitetext reports
  (`whitetext -> nginx (http1, fields)`). The suites' servers and the
  `whitetext-e2e` server answer it with fixed `Link`, `Link-Template`,
  `Content-Disposition`, `Accept-CH`, `Deprecation` and `Sunset` fields
  (`FIELDS` in `e2e.py`). The whitetext client parses them and prints one line
  per field, which the harness compares with `FIELDS_SUMMARY` before it checks
  the body and the version; curl reports what it received with
  `%{header_json}`, which must match `FIELDS`.
- **Semantics** (`semantics.py`): HTTP semantics and caching for the
  cleartext protocols whitetext has. `whitetext-e2e semantics-client` checks
  conditional requests (`If-None-Match` and `If-Modified-Since`, matching
  and not), a range, a redirect (unfollowed, then followed) and a hit of
  the client cache against the suite's server and against the whitetext
  semantics server (`semantics-server`, reachable as
  `semantics-<protocol>` on port 8090), with a line per check. curl then
  checks the semantics server: 304, 412, 206 with one or more ranges,
  `If-Range` with a tag and a date, 416, a redirect, content negotiation
  with 406, and an HTTP/1.0 request. The suites' servers serve `/e2e.txt`
  as a static file and redirect `/redirect` to it.
- **Cookies** (`cookies.py`, draft-ietf-httpbis-rfc6265bis-22): for the
  cleartext protocols whitetext has. The suites' servers
  (`peer/nginx-cookies.conf`, `peer/httpd.conf`) and the whitetext cookie
  server (`cookie-server`, reachable as `cookies-<protocol>` on port 8091)
  set `a`, `b` (`HttpOnly`), `s` (`Secure`) and `__Host-h` on
  `/cookies/set`, remove `a` on `/cookies/clear`, and echo the request's
  `Cookie` value in `x-echo-cookie` on `/cookies/echo`. curl's cookie
  engine gets `/cookies/set` then `/cookies/echo` from both servers and
  must send `a` and `b` only, since the connection is not secure;
  `whitetext-e2e cookie-client` does the same with a `client::CookieJar`
  and checks the removal. curl's own `Cookie` field with a `$Version`
  item, a quoted value and a nameless cookie must come back parsed by the
  whitetext server (`x-cookie-names`).
- **WebSocket**: neither nginx nor httpd is a WebSocket server, so the
  suite's server is a proxy on port 8082 to the `whitetext-e2e` server of
  `ws`, reachable as `whitetext-ws`: nginx and httpd over HTTP/1.1, and
  httpd also takes RFC 8441 from the client (`H2WebSockets`) and turns it
  into an HTTP/1.1 `Upgrade`. The scenarios of `ws` are curl and the
  `whitetext-e2e` client through the proxy (`whitetext -> httpd ->
  whitetext`), and curl against the `whitetext-e2e` server. curl cannot
  speak `ws-h2c`, so its scenarios are the `whitetext-e2e` client through
  httpd, and that client against a `whitetext-e2e` server of `ws-h2c`
  (`whitetext-ws-h2c`). The
  whitetext server sends the body as a text message first. On `/greeting`
  it then closes with no status code, for curl, which cannot send and
  writes the payload of every frame it receives, close frames included,
  to its output. On any other path it echoes messages; the whitetext
  client uses the well-known URI `/.well-known/whitetext-e2e` (RFC 8307),
  which it parses as a WebSocket URI (RFC 6455 §3), sends a message of
  its own, expects the greeting and the echo, closes normally and prints
  the greeting. The client
  sends first because httpd 2.4.72 may hold the server's first message of
  an RFC 8441 tunnel until the client sends (seen with a plain Python
  backend too). The version checked is the one of the handshake's
  response: `1.1` for the 101 of `ws`, `2` for the 200 of `ws-h2c`.
  Subprotocols: the whitetext client offers `whitetext-e2e-unknown`, then
  `whitetext-e2e`, and fails unless the server, through the proxies too,
  chose `whitetext-e2e`. Extensions: curl offers `permessage-deflate`
  (RFC 7692), which whitetext leaves out with all compression for now;
  curl writes the response head (`--dump-header -`), and the scenario
  fails if it names any extension (RFC 7692 §5: a server declines by
  naming none).

- **QUERY** (RFC 10008): for each protocol whitetext runs, curl and the
  `whitetext-e2e` client send `QUERY` with `BODY` as `text/plain` content
  to the `whitetext-e2e` server, which answers with that content
  (`curl -> whitetext (http1, QUERY)`, `whitetext -> whitetext (http1,
  QUERY)`). The check is the same as for `GET`. The suites' servers serve
  static files and are not sent `QUERY`.
- **Incremental POST** (RFC 10036): curl and the `whitetext-e2e` client
  send a `POST` marked `Incremental: ?1` with `BODY` as content to the
  `whitetext-e2e` server, which echoes each piece as it arrives. The
  whitetext client sends `BODY` in two pieces and the second only after the
  first came back, so it fails unless both directions move content while
  the request is open (`whitetext -> whitetext (http1, incremental POST)`).

The capability names are `http/1.1` (`http1`), `h2c` (`h2c`),
`http/1.1-tls` (`http1-tls`), `h2` (`h2`), `ws` (`ws`) and `ws-h2c`
(`ws-h2c`); `h2c-upgrade` is a peer baseline only. whitetext reports
`http/1.1`, `h2c`, `ws` and `ws-h2c`, both ways: the `h2c` client uses
prior knowledge, and the `h2c` server also accepts `Upgrade: h2c`, which
the harness does not run against it. TLS, and with it `wss://`, waits for
the TLS integration.

The peer's commands are `client <capability> <url>`, which prints the body,
a newline and the HTTP version as the harness runs curl,
`query <capability> <url>` and `incremental <capability> <url>`, which do
the same for a `QUERY` request and an incremental `POST`, and
`server <capability> <port>`, which answers `GET` and `HEAD` for any path
with the same body as the suites' servers (and, for `ws` and `ws-h2c`,
WebSocket handshakes as above), `QUERY` with its content, an incremental
`POST` with an echo, and adds the
header fields for `/fields`. `fields <capability> <url>` fetches like
`client` and prints the parsed fields before what `client` prints. The
harness starts one `whitetext-e2e` server per protocol, reachable as
`whitetext-<protocol>` on port 8080, when the first scenario needs it.
`semantics-client <capability> <base>` and `semantics-server <capability>
<port>` run the semantics scenarios. When a protocol lands, add it to
`CAPABILITIES` and to these commands in the same change, and to
`semantics.CLEARTEXT` if it should run the semantics scenarios; the
harness unit tests check that every capability runs both ways in some
suite, and QUERY and the incremental POST from curl and from whitetext.

## Authentication scenarios

[`security.py`](security.py) defines the scenarios of HTTP authentication,
which run after the plain and semantics ones, for the cleartext protocols
whitetext has (`http1`, `h2c`):

- **Peer servers**: curl and `whitetext-e2e auth-client` against the
  schemes the suite's server has on `/auth/<scheme>`: `Basic` (RFC 7617)
  on nginx ([nginx-auth.conf](peer/nginx-auth.conf)) and httpd
  ([httpd.conf](peer/httpd.conf)), with the test user of
  [htpasswd](peer/htpasswd), and `Digest` (RFC 7616) on httpd, whose
  `mod_auth_digest` has only `MD5` (the user of [htdigest](peer/htdigest)).
- **whitetext server**: curl and the whitetext client against
  `whitetext-e2e auth-server`, reachable as `auth-<protocol>` on port 8091,
  for `Basic`, `Bearer` (RFC 6750), `Digest` with `SHA-256`,
  `SCRAM-SHA-256` (RFC 7804) and `Mutual` (RFC 8120, `validation=host`,
  bound to the name `auth-<protocol>`). curl has neither SCRAM nor Mutual:
  for those it only checks the scheme of the first challenge, and the
  whitetext client runs the exchanges.

The whitetext `Digest` client answers `MD5` too, for httpd, and requires
the server's proof of the password (`rspauth` in `Authentication-Info`),
which httpd and the whitetext server both send.

Except for curl's SCRAM and Mutual challenge checks, every scenario runs twice:
with the right secret, where the response must be 200 with the plain scenarios'
body, and with a wrong one, where it must be 401 (curl also checks the scheme of
`WWW-Authenticate`). The whitetext client answers the challenges with its
authenticator, so its requests start without credentials; curl sends `Basic`
and `Bearer` credentials on the first request and answers the `Digest`
challenge. The credentials are test values: `allow_insecure_http` lets the
whitetext client send them over `http` on the run's own network until the TLS
integration.

The peer's commands are `auth-server <protocol> <port> <host>`, where `host`
is the name the clients reach it by (Mutual binds its verifiers to it), and
`auth-client <protocol> <scheme> <url> <secret>`, which prints the final
status, a newline, the HTTP version, a newline and the body, and exits with
1 only when no response came or the authenticator refused the response.

## Extension scenarios

[`extensions.py`](extensions.py) defines scenarios of HTTP extensions. As
with the plain ones, those with whitetext on a side run for the protocols
whitetext reports and stay pending for the others, and curl runs them
against the suite's server for every protocol, which checks the peer's
configuration:

- **WebDAV** (RFC 4918): a client runs a fixed sequence of requests in a new
  collection and checks each answer: `MKCOL`, `PUT`, `GET`, `PROPFIND`,
  `PROPPATCH` of a dead property, `COPY`, `MOVE`, `LOCK`, a `PUT` without
  the lock token (423) and with it, `UNLOCK` and `DELETE`. curl sends them
  one at a time and checks exact statuses; `whitetext-e2e dav-client` sends
  them with the whitetext WebDAV client, which accepts every success status
  RFC 4918 allows for a method (200 or 204 for `UNLOCK`, for example).
  The servers are the suite's (`curl -> nginx`, `whitetext -> nginx`)
  and `whitetext-e2e dav-server`, the whitetext file system server
  (`curl -> whitetext`, `whitetext -> whitetext`). nginx's
  WebDAV module has no properties or locks, so the nginx suite runs the
  `basic` profile without them, and accepts its 204 (No Content) for a new
  `COPY` or `MOVE` destination where RFC 4918 asks for 201 (Created). The
  peers serve WebDAV under `/dav/` ([nginx](peer/nginx-dav.conf),
  [httpd](peer/httpd.conf)).
- **Early Hints** (RFC 8297): `GET /hints` from a server that sends 103
  (Early Hints) with a `Link` field first: the `whitetext-e2e` server, and
  httpd on HTTP/2 (`H2EarlyHint`). curl and `whitetext-e2e hints` both
  check the interim and the final response. nginx sends Early Hints only
  from a proxied backend and httpd none on HTTP/1.1, so those have no
  hints scenarios.

## Proxy and tunnel scenarios

[`proxy.py`](proxy.py) defines the scenarios of intermediaries, for the
cleartext protocols whitetext has (`http1`, `h2c`). Their server is
`whitetext-e2e proxy-server` (`crates/whitetext-e2e/src/proxy.rs`), which
the harness starts per protocol as `whitetext-proxy-<protocol>`: a CDN-loop
check, well-known routes and UDP and TCP proxies wrapped around a few
routes.

- **Well-known URIs** (RFC 8615): curl and the whitetext client `GET
  /.well-known/whitetext-e2e` and get its document; curl's `POST` there gets
  405.
- **CDN-Loop** (RFC 8586): curl sends `CDN-Loop: other.example,
  whitetext-e2e` and gets 502 with `Proxy-Status: whitetext-e2e;
  error=proxy_loop_detected`.
- **Proxy-Status** (RFC 9209): curl's `GET /unreachable`, which the peer
  forwards to a `.invalid` host, gets 502 with `error=dns_error`.
- **Binary HTTP** (RFC 9292): the harness encodes a binary `GET` of the
  suite's file with its own encoder, curl posts it to `/gateway` as
  `message/bhttp`, the peer sends it to the suite's server with
  `Client::send_binary` and answers with the binary response, which the
  harness decodes: 200 with `BODY`.
- **UDP proxying** (RFC 9298): `whitetext-e2e udp-client` opens a tunnel
  with the default template to the UDP echo on the peer's loopback
  (`127.0.0.1:9000`, the only destination it allows), sends `BODY` and
  expects `echo:` and `BODY` back; over `h2c` with the extended `CONNECT`.
- **TCP proxying** (CONNECT-TCP, draft-ietf-httpbis-connect-tcp-18):
  `whitetext-e2e tcp-client` opens a tunnel with the default template to
  the TCP echo on the peer's loopback (`127.0.0.1:9001`), sends `BODY` in a
  `DATA` capsule and a `FINAL_DATA` (the client's FIN), and reads `echo:`
  and `BODY` until the echo's `FINAL_DATA`. It then asks for
  `127.0.0.1:9`, which the peer prohibits, and expects 403 with
  `Proxy-Status: whitetext-e2e; error=destination_ip_prohibited`.
- **Through the suites' proxies**: nginx and httpd proxy port 8083 to
  `whitetext-proxy-http1` over HTTP/1.1, adding a `Forwarded` element
  (RFC 7239: `for` the client's address, `by` an obfuscated `_nginx` or
  `_httpd`, `proto`) and passing `Upgrade: connect-udp` and `connect-tcp`
  on (nginx with `$http_upgrade`, httpd with `upgrade=connect-udp` and
  `upgrade=connect-tcp` on the templates' paths), as a CONNECT-TCP
  gateway must (§5.3). nginx takes the 100 (Continue) that the peer sends
  before its 101 for the final response and then never passes the upgrade
  on, so it sends CONNECT-TCP requests to `/no-continue` and the
  template's path, where the peer's `TcpProxy` has `send_continue(false)`.
  curl's `GET /forwarded` gets the element as whitetext parsed and
  wrote it, and the whitetext UDP and TCP clients tunnel through them.
  Neither proxy forwards an HTTP/2 extended `CONNECT`, so `h2c` tunnels
  reach the peer directly.

## Internet-Draft scenarios

[`drafts.py`](drafts.py) defines the scenarios of the HTTP Internet-Drafts
whitetext implements, for the cleartext protocols whitetext has (`http1`,
`h2c`). Their server is `whitetext-e2e drafts-server`
(`crates/whitetext-e2e/src/drafts.rs`), which the harness starts per
protocol as `whitetext-drafts-<protocol>` on port 8092.

- **Resumable uploads** (draft-ietf-httpbis-resumable-upload-16): the
  whitetext client uploads 256 KiB to `/files` optimistically and
  carefully; curl's upload with `Upload-Draft-Interop-Version: 11` must
  show the 104 (Upload Resumption Supported) response with the upload
  resource, one without it gets a plain 201, a creation with `Upload-Complete:
  ?0` gets the resource and its offset, `OPTIONS` gets `Upload-Limit` and
  an unknown resource gets 404.
- **419 (Purpose Declined)** (draft-ietf-httpbis-pre-denied-01): a
  prefetch (`Sec-Purpose: prefetch`) gets an empty, uncacheable 419; a
  preview does not.
- **`Unencoded-Digest`** (draft-ietf-httpbis-unencoded-digest-05): the
  server answers `Want-Unencoded-Digest`, and verifies the field the
  whitetext client sends.
- **`No-Vary-Search`** (draft-ietf-httpbis-no-vary-search-11): the
  whitetext client cache serves `/search?q=...&utm=...` for another `utm`
  value, and curl sees the field.
- **Through the suites' proxies**: nginx and httpd proxy port 8084 to
  `whitetext-drafts-http1` over HTTP/1.1 (nginx streams request bodies).
  httpd passes the 104 response on. nginx forwards no 1xx response but 100
  and 103 and takes any other one for the final response, so it removes
  `Upload-Draft-Interop-Version` and the server sends no 104 (Appendix B);
  the whitetext client's uploads and curl's must complete either way.

The peer's commands are `drafts-server <capability> <port>` and
`drafts-client <capability> <base> <all | upload>`, which prints `PASS
<check>` or `FAIL <check>: <why>` per check and fails if any failed.

The httpd suite uses the Debian image of httpd: mod_dav_fs keeps dead
properties in a database of APR's default DBM driver, which the Alpine
image lacks.

The peer's proxy commands are `proxy-server <capability> <port>` and
`udp-client <capability> <template> <target>`, which prints the echo, a
newline and the HTTP version, and `tcp-client <capability> <template>
<target>`, which prints the echo, a newline, the status and
`Proxy-Status` error of the prohibited destination, a newline and the
HTTP version.

The peer's extension commands are `dav-server <capability> <port> <root>`
(the harness starts one per protocol, as `whitetext-dav-<protocol>`, on an
empty tmpfs), `dav-client <capability> <url> <basic | class2>`, which
prints the name of each step that passed, and `hints <capability> <url>`,
which prints each interim response as `<status> <Link fields>` before the
output of `client`.

Every run builds and starts the `whitetext-e2e` image (a static musl binary in
a `scratch` image) and checks its version, so the image pipeline is tested on
each architecture even for protocols whose scenarios are pending.

## Test PKI

`gen-pki.sh` generates a CA and a certificate for the server's network alias
`server` on the host for each run. The harness copies them into a Docker
volume of the run with `docker cp`, which also works with a remote daemon,
and mounts the volume read-only at `/pki`. No key is committed.

## Running locally

Docker, Python 3.11 or newer, OpenSSL and the musl target of the host
architecture are needed. Run from the repository root:

```sh
python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'
rustup target add x86_64-unknown-linux-musl
python3 -B tests/e2e/e2e.py run --arch amd64 --suite nginx
```

`run` builds the images first unless `--skip-build` is given (then build them
with `build --arch` and `build-peer --suite`). `--arch` must match the host;
cross-architecture runs are not supported yet. Every network, volume and
container of a run carries the label `whitetext-e2e.run` with the run's name
and is removed at the end of the run, also when it fails; `--artifact-dir`
keeps the container logs of a failed run.
