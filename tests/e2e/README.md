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

- **QUERY** (RFC 10008): for each protocol hypertxt runs, curl and the
  `hypertxt-e2e` client send `QUERY` with `BODY` as `text/plain` content
  to the `hypertxt-e2e` server, which answers with that content
  (`curl -> hypertxt (http1, QUERY)`, `hypertxt -> hypertxt (http1,
  QUERY)`). The check is the same as for `GET`. The suites' servers serve
  static files and are not sent `QUERY`.
- **Incremental POST** (RFC 10036): curl and the `hypertxt-e2e` client
  send a `POST` marked `Incremental: ?1` with `BODY` as content to the
  `hypertxt-e2e` server, which echoes each piece as it arrives. The
  hypertxt client sends `BODY` in two pieces and the second only after the
  first came back, so it fails unless both directions move content while
  the request is open (`hypertxt -> hypertxt (http1, incremental POST)`).

The capability names are `http/1.1` (`http1`), `h2c` (`h2c`),
`http/1.1-tls` (`http1-tls`) and `h2` (`h2`); `h2c-upgrade` is a peer
baseline only. hypertxt reports `http/1.1` and `h2c`, both ways: the
`h2c` client uses prior knowledge, and the `h2c` server also accepts
`Upgrade: h2c`, which the harness does not run against it. TLS waits for
the TLS integration.

The peer's commands are `client <capability> <url>`, which prints the body,
a newline and the HTTP version as the harness runs curl,
`query <capability> <url>` and `incremental <capability> <url>`, which do
the same for a `QUERY` request and an incremental `POST`, and
`server <capability> <port>`, which answers `GET` and `HEAD` for any path
with the same body as the suites' servers, `QUERY` with its content and
an incremental `POST` with an echo.
The harness starts one `hypertxt-e2e` server per protocol, reachable as
`hypertxt-<protocol>` on port 8080, when the first scenario needs it. When
a protocol lands, add it to `CAPABILITIES` and to the commands in the same
change; the harness unit tests check that every capability runs both ways
in some suite, and QUERY and the incremental POST from curl and from
hypertxt.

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
