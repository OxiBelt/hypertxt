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
| `nginx` | nginx 1.30 | `http1`, `h2c`, `http1-tls`, `h2` |
| `httpd` | Apache httpd 2.4 | `http1`, `h2c`, `h2c-upgrade`, `http1-tls`, `h2` |

The protocols are HTTP/1.1 over TCP (`http1`), h2c with prior knowledge
(`h2c`), h2c by the HTTP/1.1 `Upgrade` of RFC 7540 (`h2c-upgrade`, deprecated
by RFC 9113 and run as a peer baseline only), and HTTP/1.1 and h2 over TLS
selected with ALPN (`http1-tls`, `h2`). curl 8.24 is the reference client of
every suite. The peer images are the official images, pinned by digest in
`tests/e2e/peer/` and updated by Dependabot.

## Scenarios

- **Baseline**: curl against the suite's server, for each protocol. These
  check the matrix itself (images, network, test PKI, ports) and that the
  expected protocol version was negotiated.
- **hypertxt**: the `hypertxt-e2e` peer (`crates/hypertxt-e2e`) as the client
  against the suite's server (`hypertxt -> nginx`), and as the server for
  curl (`curl -> hypertxt`). Both check the body and the HTTP version, as
  the baseline does. They run for the protocols that
  `hypertxt-e2e capabilities` reports and are pending for the others; the
  run fails if the binary reports a name no protocol of the harness has.

The capability names are `http/1.1` (`http1`), `h2c` (`h2c`),
`http/1.1-tls` (`http1-tls`) and `h2` (`h2`); `h2c-upgrade` is a peer
baseline only. hypertxt reports `http/1.1` and `h2c`, both ways: the
`h2c` client uses prior knowledge, and the `h2c` server also accepts
`Upgrade: h2c`, which the harness does not run against it. TLS waits for
the TLS integration.

The peer's commands are `client <capability> <url>`, which prints the body,
a newline and the HTTP version as the harness runs curl, and
`server <capability> <port>`, which answers `GET` and `HEAD` for any path
with the same body as the suites' servers. The harness starts one
`hypertxt-e2e` server per protocol, reachable as `hypertxt-<protocol>` on
port 8080, when the first scenario needs it. When a protocol lands, add it
to `CAPABILITIES` and to both commands in the same change; the harness unit
tests check that every capability runs both ways in some suite.

## Extension scenarios

[`extensions.py`](extensions.py) defines scenarios of HTTP extensions. As
with the plain ones, those with hypertxt on a side run for the protocols
hypertxt reports and stay pending for the others, and curl runs them
against the suite's server for every protocol, which checks the peer's
configuration:

- **WebDAV** (RFC 4918): a client runs a fixed sequence of requests in a new
  collection and checks each answer: `MKCOL`, `PUT`, `GET`, `PROPFIND`,
  `PROPPATCH` of a dead property, `COPY`, `MOVE`, `LOCK`, a `PUT` without
  the lock token (423) and with it, `UNLOCK` and `DELETE`. curl sends them
  one at a time and checks exact statuses; `hypertxt-e2e dav-client` sends
  them with the hypertxt WebDAV client, which accepts every success status
  RFC 4918 allows for a method (200 or 204 for `UNLOCK`, for example).
  The servers are the suite's (`curl -> nginx`, `hypertxt -> nginx`)
  and `hypertxt-e2e dav-server`, the hypertxt file system server
  (`curl -> hypertxt`, `hypertxt -> hypertxt`). nginx's
  WebDAV module has no properties or locks, so the nginx suite runs the
  `basic` profile without them, and accepts its 204 (No Content) for a new
  `COPY` or `MOVE` destination where RFC 4918 asks for 201 (Created). The
  peers serve WebDAV under `/dav/` ([nginx](peer/nginx-dav.conf),
  [httpd](peer/httpd.conf)).
- **Early Hints** (RFC 8297): `GET /hints` from a server that sends 103
  (Early Hints) with a `Link` field first: the `hypertxt-e2e` server, and
  httpd on HTTP/2 (`H2EarlyHint`). curl and `hypertxt-e2e hints` both
  check the interim and the final response. nginx sends Early Hints only
  from a proxied backend and httpd none on HTTP/1.1, so those have no
  hints scenarios.

The httpd suite uses the Debian image of httpd: mod_dav_fs keeps dead
properties in a database of APR's default DBM driver, which the Alpine
image lacks.

The peer's extension commands are `dav-server <capability> <port> <root>`
(the harness starts one per protocol, as `hypertxt-dav-<protocol>`, on an
empty tmpfs), `dav-client <capability> <url> <basic | class2>`, which
prints the name of each step that passed, and `hints <capability> <url>`,
which prints each interim response as `<status> <Link fields>` before the
output of `client`.

Every run builds and starts the `hypertxt-e2e` image (a static musl binary in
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
container of a run carries the label `hypertxt-e2e.run` with the run's name
and is removed at the end of the run, also when it fails; `--artifact-dir`
keeps the container logs of a failed run.
