#!/usr/bin/env python3
"""Docker end-to-end test matrix of whitetext.

Every scenario runs an HTTP client and an HTTP server in separate containers
on a Docker network created for the run. The matrix is the product of the
target architectures (`ARCHES`) and the peer suites (`SUITES`); one CI job
runs one suite on one architecture.

Two kinds of plain scenario exist:

- baseline scenarios run the suite's reference client (curl) against its
  server. They check the matrix itself: images, network, test PKI, ports
  and the negotiated protocol version;
- whitetext scenarios put the `whitetext-e2e` peer on one side: as the
  client against the suite's server, and as the server for curl. They stay
  pending until `whitetext-e2e capabilities` reports their protocol; the run
  fails when the binary reports a protocol the harness does not know.

The scenarios of HTTP semantics and caching (conditional requests, ranges,
redirects, negotiation, HTTP/1.0 and the client cache) run after them;
`semantics.py` defines their checks. The authentication scenarios
(`security.py`) follow, and the groupware scenarios (`groupware.py`:
CalDAV, CardDAV, collection synchronization and scheduling against
Radicale and a Python client) run last, in the jobs of one suite.
Scenarios of HTTP extensions (WebDAV and Early Hints) run the same way
as the plain ones, for the HTTP protocols whitetext has; `extensions.py` defines their requests and checks. The
proxy and tunnel scenarios (Forwarded, Proxy-Status, CDN-Loop, well-known
URIs, UDP proxying, binary HTTP) are `proxy.py`'s. The scenarios of
Internet-Drafts (resumable uploads, 419, `Unencoded-Digest`,
`No-Vary-Search`) are `drafts.py`'s and run after the authentication ones.

The WebSocket protocols have no server among the peers: the suite's server
is a proxy to a `whitetext-e2e` server, so their curl scenario through the
proxy needs whitetext too. curl cannot speak WebSocket over HTTP/2, so a
`whitetext-e2e` client checks the server of `ws-h2c`.

Commands (tests/e2e/README.md describes them):

    e2e.py matrix
    e2e.py build --arch amd64
    e2e.py build-peer --suite nginx
    e2e.py run --arch amd64 --suite nginx [--skip-build] [--artifact-dir DIR]
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import drafts
import extensions
import groupware
import proxy
import security
import semantics

ROOT = Path(__file__).resolve().parents[2]
E2E_DIR = ROOT / "tests" / "e2e"
PEER_DIR = E2E_DIR / "peer"

# The body every peer server returns, and its path on each server.
BODY = "whitetext-e2e\n"

# The header-field scenarios: every server (the suites' and whitetext's)
# answers `GET FIELDS_PATH` with `FIELDS`, which the suites' servers send
# as configured (peer/nginx-fields.conf, peer/httpd.conf) and the
# whitetext server writes with its serializers. `FIELDS_SUMMARY` is what
# the whitetext parsers read from them (`whitetext-e2e fields`).
FIELDS_PATH = "/fields"
FIELDS = {
    "link": '</chapter2>; rel="next"; title*=UTF-8\'de\'n%C3%A4chstes%20Kapitel, '
            '<https://example.com/api>; rel="service-desc"; type="application/openapi+json"',
    "link-template": '"/users/{username}";rel="https://example.org/rel/user"',
    "content-disposition": 'attachment; filename="_ rates.txt"; '
                           "filename*=UTF-8''%E2%82%AC%20rates.txt",
    "accept-ch": "sec-ch-ua-platform, sec-ch-ua-model",
    "deprecation": "@1688169599",
    "sunset": "Mon, 31 Dec 2018 23:59:59 GMT",
}
FIELDS_SUMMARY = (
    'link next </chapter2>; title="n\u00e4chstes Kapitel" (de)\n'
    'link service-desc <https://example.com/api>; type="application/openapi+json"\n'
    "link-template https://example.org/rel/user /users/{username} -> </users/alice>\n"
    'content-disposition attachment filename="\u20ac rates.txt" safe="\u20ac rates.txt"\n'
    "accept-ch sec-ch-ua-platform sec-ch-ua-model\n"
    "deprecation 1688169599\n"
    "sunset Mon, 31 Dec 2018 23:59:59 GMT\n"
)
LABEL = "whitetext-e2e.run"


@dataclass(frozen=True)
class Arch:
    runner: str
    rust_target: str
    platform: str
    # `uname -m` of a host that runs the architecture natively.
    machine: str


ARCHES: dict[str, Arch] = {
    "amd64": Arch("ubuntu-26.04", "x86_64-unknown-linux-musl", "linux/amd64", "x86_64"),
    "arm64": Arch("ubuntu-26.04-arm", "aarch64-unknown-linux-musl", "linux/arm64", "aarch64"),
}


@dataclass(frozen=True)
class Protocol:
    """How the reference client reaches a server with one protocol."""

    description: str
    scheme: str
    # None when curl cannot speak the protocol.
    curl_flags: tuple[str, ...] | None
    # `%{http_version}` as curl reports it (of the handshake's response for
    # a WebSocket).
    version: str
    # The `whitetext-e2e capabilities` name that enables the whitetext
    # scenarios of this protocol, or None when whitetext has none.
    capability: str | None
    # A WebSocket: the clients use `WS_ECHO_PATH`, or `WS_GREETING_PATH`
    # for curl, which cannot send messages.
    websocket: bool = False
    # The protocol of the `whitetext-e2e` server that the suite's server
    # proxies to, as `whitetext-<backend>`, or None when it answers itself.
    backend: str | None = None
    # The protocol whose curl request shows that a server is ready, when
    # it is not this one.
    probe: str | None = None


PROTOCOLS: dict[str, Protocol] = {
    "http1": Protocol("HTTP/1.1 over TCP", "http", ("--http1.1",), "1.1", "http/1.1"),
    "h2c": Protocol(
        "h2c with prior knowledge", "http", ("--http2-prior-knowledge",), "2", "h2c"
    ),
    # RFC 7540's HTTP/1.1 `Upgrade: h2c`, deprecated by RFC 9113
    # (docs/Architecture.md); a peer baseline only.
    "h2c-upgrade": Protocol("h2c by HTTP/1.1 Upgrade", "http", ("--http2",), "2", None),
    "http1-tls": Protocol(
        "HTTP/1.1 over TLS (ALPN http/1.1)", "https", ("--http1.1",), "1.1",
        "http/1.1-tls",
    ),
    "h2": Protocol("h2 over TLS (ALPN h2)", "https", ("--http2",), "2", "h2"),
    "ws": Protocol(
        "WebSocket over HTTP/1.1 (RFC 6455)", "ws", (), "1.1", "ws",
        websocket=True, backend="ws", probe="http1",
    ),
    "ws-h2c": Protocol(
        "WebSocket over h2c (RFC 8441)", "ws", None, "2", "ws-h2c",
        websocket=True, backend="ws", probe="h2c",
    ),
}

# The paths of the `whitetext-e2e` WebSocket server: it greets with `BODY`
# and then echoes messages, or closes right after the greeting. The echo
# path is a well-known URI (RFC 8307), which the whitetext client parses
# as one; the server answers any path.
WS_ECHO_PATH = "/.well-known/whitetext-e2e"
WS_GREETING_PATH = "/greeting"
# The extension offer of curl's WebSocket handshakes: compression (RFC
# 7692), which the whitetext server declines by naming no extension in its
# response (RFC 7692 §5). curl writes the response head first
# (`--dump-header -`, since `%header{}` is empty for WebSocket transfers),
# which must have no `Sec-WebSocket-Extensions`.
WS_EXTENSION_OFFER = "permessage-deflate; client_max_window_bits"


@dataclass(frozen=True)
class Suite:
    description: str
    dockerfile: str
    path: str
    # Protocol name -> server port.
    ports: dict[str, int]


SUITES: dict[str, Suite] = {
    "nginx": Suite(
        "nginx 1.31",
        "nginx.Dockerfile",
        "/",
        {"http1": 8080, "h2c": 8081, "http1-tls": 8443, "h2": 8443, "ws": 8082},
    ),
    "httpd": Suite(
        "Apache httpd 2.4",
        "httpd.Dockerfile",
        "/e2e.txt",
        {
            "http1": 8080, "h2c": 8080, "h2c-upgrade": 8080,
            "http1-tls": 8443, "h2": 8443, "ws": 8082, "ws-h2c": 8082,
        },
    ),
}

# The port and path of the `whitetext-e2e` server; it answers any path.
WHITETEXT_PORT = 8080
WHITETEXT_PATH = "/"

CLIENT_DOCKERFILE = "curl.Dockerfile"
CLIENT_IMAGE = "whitetext-e2e-peer:curl"


# The request methods of the scenarios: `GET` of the suite's body; the
# QUERY method of RFC 10008, whose `text/plain` content is `BODY` and which
# the whitetext server answers with the content it received; and a `POST`
# marked `Incremental: ?1` (RFC 10036), whose content the whitetext server
# echoes piece by piece while the request is still open. The whitetext
# client sends `BODY` in two pieces and waits for the first echo before it
# sends the second.
METHODS = ("GET", "QUERY", "POST")

# The scenario label and `whitetext-e2e` client command of each method.
METHOD_LABELS = {"GET": "", "QUERY": ", QUERY", "POST": ", incremental POST"}
METHOD_COMMANDS = {"GET": "client", "QUERY": "query", "POST": "incremental"}


@dataclass(frozen=True)
class Scenario:
    name: str
    protocol: str
    # "curl" or "whitetext".
    client: str
    # "peer" or "whitetext".
    server: str
    # A header-field scenario: `GET FIELDS_PATH`, checked against `FIELDS`
    # (curl) or `FIELDS_SUMMARY` (whitetext).
    fields: bool = False
    # The extension the scenario tests (`extensions.EXTENSIONS`), or None
    # for a plain `GET`.
    extension: str | None = None
    # The WebDAV profile of the server (`extensions.PROFILES`).
    profile: str = ""
    # One of METHODS; QUERY and POST scenarios run between whitetext and
    # curl or whitetext only, since the suites' servers serve static files.
    method: str = "GET"

    @property
    def capabilities(self) -> set[str]:
        """The `whitetext-e2e` capabilities the scenario needs."""
        spec = PROTOCOLS[self.protocol]
        needed = set()
        if "whitetext" in (self.client, self.server) and spec.capability:
            needed.add(spec.capability)
        if self.extension in proxy.PROXY_EXTENSIONS and spec.capability:
            # The suite's proxy forwards to the whitetext peer.
            needed.add(spec.capability)
        if self.server == "peer" and spec.backend is not None:
            backend = PROTOCOLS[spec.backend].capability
            if backend:
                needed.add(backend)
        return needed

    @property
    def needs_whitetext(self) -> bool:
        return bool(self.capabilities)


def scenarios(suite: str) -> list[Scenario]:
    """The scenarios of a suite: curl against its server first, then the
    whitetext client against it and curl (or, for a protocol curl cannot
    speak, the whitetext client) against the whitetext server."""
    def peer(name: str) -> str:
        return f"{suite} -> whitetext" if PROTOCOLS[name].backend else suite

    ports = SUITES[suite].ports
    result = [
        Scenario(f"curl -> {peer(name)} ({name})", name, "curl", "peer")
        for name in ports
        if PROTOCOLS[name].curl_flags is not None
    ]
    for name in ports:
        spec = PROTOCOLS[name]
        if spec.capability is None:
            continue
        result.append(Scenario(f"whitetext -> {peer(name)} ({name})", name, "whitetext", "peer"))
        client = "curl" if spec.curl_flags is not None else "whitetext"
        result.append(Scenario(f"{client} -> whitetext ({name})", name, client, "whitetext"))
    # The header-field scenarios (`FIELDS_PATH`) of the protocols that are
    # not WebSockets: curl against the suite's server, then both whitetext
    # directions.
    fields = [name for name in ports if not PROTOCOLS[name].websocket]
    result += [
        Scenario(f"curl -> {suite} ({name}, fields)", name, "curl", "peer", True)
        for name in fields
        if PROTOCOLS[name].curl_flags is not None
    ]
    for name in fields:
        if PROTOCOLS[name].capability is None:
            continue
        result.append(Scenario(
            f"whitetext -> {suite} ({name}, fields)", name, "whitetext", "peer", True
        ))
        result.append(Scenario(
            f"curl -> whitetext ({name}, fields)", name, "curl", "whitetext", True
        ))
    # The QUERY and incremental POST scenarios of the protocols that are not
    # WebSockets, against the whitetext server.
    for name in fields:
        if PROTOCOLS[name].capability is None:
            continue
        for method in METHODS[1:]:
            for client in ("curl", "whitetext"):
                result.append(Scenario(
                    f"{client} -> whitetext ({name}{METHOD_LABELS[method]})",
                    name, client, "whitetext", method=method,
                ))
    return result + extension_scenarios(suite)


def extension_scenarios(suite: str) -> list[Scenario]:
    """The WebDAV and Early Hints scenarios of a suite, for the HTTP
    protocols whitetext has or will have (not the WebSocket ones). curl also
    runs them against the suite's server, which checks its configuration;
    these baselines run for every such protocol."""
    peer_profile = extensions.SUITE_PROFILES[suite]
    dav = extensions.WHITETEXT_PROFILE
    result = []
    for name in SUITES[suite].ports:
        spec = PROTOCOLS[name]
        if spec.capability is None or spec.websocket:
            continue
        for client, server, profile in (
            ("curl", "peer", peer_profile),
            ("whitetext", "peer", peer_profile),
            ("curl", "whitetext", dav),
            ("whitetext", "whitetext", dav),
        ):
            target = suite if server == "peer" else "whitetext"
            result.append(Scenario(
                f"{client} -> {target} ({name}, webdav)", name, client, server,
                extension="webdav", profile=profile,
            ))
        hints = [("curl", "whitetext"), ("whitetext", "whitetext")]
        if spec.version in extensions.SUITE_HINTS[suite]:
            hints = [("curl", "peer"), ("whitetext", "peer"), *hints]
        for client, server in hints:
            target = suite if server == "peer" else "whitetext"
            result.append(Scenario(
                f"{client} -> {target} ({name}, hints)", name, client, server,
                extension="hints",
            ))
    protocols = [
        name for name in SUITES[suite].ports
        if PROTOCOLS[name].capability is not None and not PROTOCOLS[name].websocket
    ]
    for name, protocol, client, server, extension in proxy.scenarios(suite, protocols):
        result.append(Scenario(name, protocol, client, server, extension=extension))
    return result


def matrix() -> dict[str, list[dict[str, str]]]:
    include = []
    for arch_name, arch in ARCHES.items():
        for suite_name, suite in SUITES.items():
            include.append(
                {
                    "arch": arch_name,
                    "runner": arch.runner,
                    "rust_target": arch.rust_target,
                    "suite": suite_name,
                    "description": suite.description,
                }
            )
    return {"include": include}


def whitetext_image(arch: str) -> str:
    return f"whitetext-e2e:{arch}"


def peer_image(suite: str) -> str:
    return f"whitetext-e2e-peer:{suite}"


def log(message: str) -> None:
    print(message, flush=True)


def docker(*args: str, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args],
        check=check,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def build(arch_name: str) -> None:
    """Build the static `whitetext-e2e` binary and its scratch image."""
    arch = ARCHES[arch_name]
    subprocess.run(
        [
            "cargo", "build", "--release", "--locked",
            "-p", "whitetext-e2e", "--target", arch.rust_target,
        ],
        check=True,
        cwd=ROOT,
    )
    binary = ROOT / "target" / arch.rust_target / "release" / "whitetext-e2e"
    with tempfile.TemporaryDirectory(prefix="whitetext-e2e-image.") as context:
        shutil.copy2(binary, Path(context) / "whitetext-e2e")
        shutil.copy2(E2E_DIR / "Dockerfile", Path(context) / "Dockerfile")
        docker(
            "build", "--platform", arch.platform,
            "--tag", whitetext_image(arch_name), context,
        )


def peer_images(suite: str) -> list[tuple[str, str]]:
    """The tags and Dockerfiles of the peer images a suite's run needs:
    its server, the reference client and, for `groupware.SUITE`, the
    groupware image."""
    images = [(peer_image(suite), SUITES[suite].dockerfile), (CLIENT_IMAGE, CLIENT_DOCKERFILE)]
    if suite == groupware.SUITE:
        images.append((groupware.IMAGE, groupware.DOCKERFILE))
    return images


def build_peer(suite: str) -> None:
    """Build the peer images of a suite (`peer_images`)."""
    for tag, dockerfile in peer_images(suite):
        docker("build", "--tag", tag, "--file", str(PEER_DIR / dockerfile), str(PEER_DIR))


class Run:
    """The Docker resources of one run, labelled and removed afterwards."""

    def __init__(self, arch: str, suite: str) -> None:
        self.arch = arch
        self.suite = suite
        self.id = f"whitetext-e2e-{suite}-{arch}-{secrets.token_hex(4)}"
        self.network = self.id
        self.volume = f"{self.id}-pki"
        self.containers: list[str] = []

    def __enter__(self) -> Run:
        docker("network", "create", "--label", f"{LABEL}={self.id}", self.network,
               capture=True)
        docker("volume", "create", "--label", f"{LABEL}={self.id}", self.volume,
               capture=True)
        return self

    def __exit__(self, *exc: object) -> None:
        for name in self.containers:
            docker("rm", "--force", "--volumes", name, check=False, capture=True)
        docker("network", "rm", self.network, check=False, capture=True)
        docker("volume", "rm", "--force", self.volume, check=False, capture=True)

    def install_pki(self) -> None:
        """Generate the test PKI on the host and copy it into the volume.

        `docker cp` into a stopped container works with a remote daemon,
        where a bind mount of a host directory would not.
        """
        with tempfile.TemporaryDirectory(prefix="whitetext-e2e-pki.") as pki:
            subprocess.run(["sh", str(E2E_DIR / "gen-pki.sh"), pki], check=True)
            name = f"{self.id}-pki"
            self.containers.append(name)
            docker("create", "--name", name, "--volume", f"{self.volume}:/pki",
                   CLIENT_IMAGE, capture=True)
            docker("cp", f"{pki}/.", f"{name}:/pki", capture=True)
            docker("rm", name, capture=True)
            self.containers.remove(name)

    def start_server(
        self, image: str, alias: str = "server", *args: str,
        options: tuple[str, ...] = (),
    ) -> str:
        """Start a server reachable as `alias` on the run's network, with
        `options` for `docker run`."""
        name = f"{self.id}-{alias}"
        self.containers.append(name)
        docker(
            "run", "--detach", "--name", name,
            "--network", self.network, "--network-alias", alias,
            "--volume", f"{self.volume}:/pki:ro", *options,
            image, *args, capture=True,
        )
        return name

    def client(self, image: str, *args: str) -> tuple[int, str, str]:
        """Run a client container; return its exit status, output and errors."""
        result = docker(
            "run", "--rm", "--network", self.network,
            "--volume", f"{self.volume}:/pki:ro",
            image, *args, check=False, capture=True,
        )
        return result.returncode, result.stdout, result.stderr

    def curl_with(
        self, protocol: str, *args: str
    ) -> tuple[int, str, str]:
        """Run the reference client with `args` after the protocol's."""
        flags = PROTOCOLS[protocol].curl_flags
        assert flags is not None
        return self.client(
            CLIENT_IMAGE, "--silent", "--show-error", "--max-time", "10",
            "--cacert", "/pki/ca.crt", *flags, *args,
        )

    def start_whitetext_proxy_server(self, protocol: str) -> str:
        """Start the `whitetext-e2e` proxy server of `protocol`; return its
        host."""
        spec = PROTOCOLS[protocol]
        assert spec.capability is not None
        alias = proxy.host(protocol)
        self.start_server(
            whitetext_image(self.arch), alias,
            "proxy-server", spec.capability, str(proxy.WHITETEXT_PORT),
        )
        wait_ready(self, protocol, proxy.WHITETEXT_PORT, proxy.WELL_KNOWN_PATH, alias)
        return alias

    def start_whitetext_dav_server(self, protocol: str) -> str:
        """Start the `whitetext-e2e` WebDAV server of `protocol` on an empty
        tmpfs; return its host."""
        spec = PROTOCOLS[protocol]
        assert spec.capability is not None
        alias = f"whitetext-dav-{protocol}"
        self.start_server(
            whitetext_image(self.arch), alias,
            "dav-server", spec.capability, str(extensions.WHITETEXT_DAV_PORT),
            extensions.WHITETEXT_DAV_ROOT,
            options=("--tmpfs", extensions.WHITETEXT_DAV_TMPFS),
        )
        wait_ready(self, protocol, extensions.WHITETEXT_DAV_PORT, "/", alias)
        return alias

    def curl(
        self, protocol: str, port: int, path: str, host: str = "server",
        method: str = "GET",
    ) -> tuple[int, str, str]:
        """Run the reference client; return its exit status, output and errors."""
        spec = PROTOCOLS[protocol]
        assert spec.curl_flags is not None
        url = f"{spec.scheme}://{host}:{port}{path}"
        request: tuple[str, ...] = ()
        if method == "QUERY":
            request = (
                "--request", "QUERY", "--header", "Content-Type: text/plain",
                "--data-binary", BODY,
            )
        elif method == "POST":
            request = ("--header", "Incremental: ?1", "--data-binary", BODY)
        if spec.websocket:
            assert method == "GET", "WebSocket handshakes are GET requests"
            request = (
                "--header", f"Sec-WebSocket-Extensions: {WS_EXTENSION_OFFER}",
                "--dump-header", "-",
            )
        result = docker(
            "run", "--rm", "--network", self.network,
            "--volume", f"{self.volume}:/pki:ro",
            CLIENT_IMAGE,
            "--silent", "--show-error", "--fail", "--max-time", "10",
            "--cacert", "/pki/ca.crt", *spec.curl_flags, *request,
            "--write-out", "\n%{http_version}", url,
            check=False, capture=True,
        )
        return result.returncode, result.stdout, result.stderr

    def curl_fields(self, protocol: str, port: int, host: str) -> tuple[int, str, str]:
        """Run the reference client for `FIELDS_PATH`; its output is the
        body, a newline, the HTTP version, a newline and the response
        fields as curl's `%{header_json}`."""
        spec = PROTOCOLS[protocol]
        url = f"{spec.scheme}://{host}:{port}{FIELDS_PATH}"
        result = docker(
            "run", "--rm", "--network", self.network,
            "--volume", f"{self.volume}:/pki:ro",
            CLIENT_IMAGE,
            "--silent", "--show-error", "--fail", "--max-time", "10",
            "--cacert", "/pki/ca.crt", *spec.curl_flags,
            "--write-out", "\n%{http_version}\n%{header_json}", url,
            check=False, capture=True,
        )
        return result.returncode, result.stdout, result.stderr

    def whitetext_fields(self, protocol: str, port: int) -> tuple[int, str, str]:
        """Run `whitetext-e2e fields` against the suite's server."""
        spec = PROTOCOLS[protocol]
        assert spec.capability is not None
        url = f"{spec.scheme}://server:{port}{FIELDS_PATH}"
        result = docker(
            "run", "--rm", "--network", self.network,
            "--volume", f"{self.volume}:/pki:ro",
            whitetext_image(self.arch), "fields", spec.capability, url,
            check=False, capture=True,
        )
        return result.returncode, result.stdout, result.stderr

    def whitetext_client(
        self, protocol: str, port: int, path: str, host: str = "server",
        method: str = "GET",
    ) -> tuple[int, str, str]:
        """Run the `whitetext-e2e` client.

        Its output has the shape of `curl()`'s: the body (the echo, for a
        WebSocket), a newline and the HTTP version. `QUERY` sends `BODY` as
        `text/plain` content, and `POST` sends it incrementally (see
        METHODS).
        """
        spec = PROTOCOLS[protocol]
        assert spec.capability is not None
        url = f"{spec.scheme}://{host}:{port}{path}"
        command = METHOD_COMMANDS[method]
        result = docker(
            "run", "--rm", "--network", self.network,
            "--volume", f"{self.volume}:/pki:ro",
            whitetext_image(self.arch), command, spec.capability, url,
            check=False, capture=True,
        )
        return result.returncode, result.stdout, result.stderr

    def start_whitetext_server(self, protocol: str) -> str:
        """Start the `whitetext-e2e` server of `protocol`; return its host."""
        spec = PROTOCOLS[protocol]
        assert spec.capability is not None
        alias = f"whitetext-{protocol}"
        self.start_server(
            whitetext_image(self.arch), alias,
            "server", spec.capability, str(WHITETEXT_PORT),
        )
        wait_ready(self, spec.probe or protocol, WHITETEXT_PORT, WHITETEXT_PATH, alias)
        return alias

    def save_logs(self, artifact_dir: Path | None) -> None:
        for name in self.containers:
            logs = docker("logs", name, check=False, capture=True)
            if artifact_dir is None:
                log(f"--- logs of {name} ---\n{logs.stdout}{logs.stderr}")
                continue
            artifact_dir.mkdir(parents=True, exist_ok=True)
            (artifact_dir / f"{name}.log").write_text(logs.stdout + logs.stderr)


def wait_ready(
    run: Run, protocol: str, port: int, path: str, host: str = "server",
    timeout: float = 60.0,
) -> None:
    """Wait until curl gets an answer from a server."""
    deadline = time.monotonic() + timeout
    while True:
        status, _, errors = run.curl(protocol, port, path, host)
        if status == 0:
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"the server did not answer within {timeout:.0f} s: {errors}")
        time.sleep(1)


def whitetext_capabilities(arch: str) -> set[str]:
    result = docker("run", "--rm", whitetext_image(arch), "capabilities", capture=True)
    return {line.strip() for line in result.stdout.splitlines() if line.strip()}


def unknown_capabilities(capabilities: set[str]) -> set[str]:
    """The capabilities that neither a protocol of the harness nor an
    extension of `groupware.FEATURES` enables."""
    known = {p.capability for p in PROTOCOLS.values() if p.capability}
    return capabilities - known - set(groupware.FEATURES)


def check_output(
    scenario: Scenario, status: int, output: str, errors: str
) -> str | None:
    """Check a client's result; return the failure, or None on success."""
    if scenario.fields:
        return check_fields_output(scenario, status, output, errors)
    spec = PROTOCOLS[scenario.protocol]
    if scenario.extension == "webdav":
        return extensions.check_webdav(
            scenario.client, scenario.profile, status, output, errors
        )
    if scenario.extension == "hints":
        return extensions.check_hints(scenario.client, spec.version, status, output, errors)
    if scenario.extension in proxy.PROXY_EXTENSIONS:
        return check_proxy(scenario, status, output, errors)
    if spec.websocket and scenario.client == "curl" and status == 0:
        # `docker()` reads text, which turns CRLF into LF.
        head, _, output = output.replace("\r\n", "\n").partition("\n\n")
        named = [
            line for line in head.split("\n")
            if line.lower().startswith("sec-websocket-extensions:")
        ]
        if named:
            return (f"{named[0]!r} answered to {WS_EXTENSION_OFFER!r}, "
                    f"expected no extension")
    body, _, negotiated = output.rpartition("\n")
    if status != 0:
        return f"{scenario.client} exited with {status}: {errors.strip()}"
    if negotiated != spec.version or body != BODY:
        return (f"HTTP/{negotiated} {body!r}, "
                f"expected HTTP/{spec.version} {BODY!r}")
    return None


def check_proxy(scenario: Scenario, status: int, output: str, errors: str) -> str | None:
    """Check the result of a proxy scenario (`proxy.py`)."""
    version = PROTOCOLS[scenario.protocol].version
    extension = scenario.extension
    if extension == "well-known":
        return proxy.check_well_known(scenario.client, version, status, output, errors)
    if extension in ("cdn-loop", "proxy-status"):
        return proxy.check_status_fields(extension, version, status, output, errors)
    if extension == "bhttp":
        return proxy.check_bhttp(version, status, output, errors, BODY)
    if extension == "connect-udp":
        return proxy.check_udp(version, status, output, errors, BODY)
    suite = scenario.name.split(" -> ")[1]
    return proxy.check_forwarded(suite, status, output, errors)


def check_fields_output(
    scenario: Scenario, status: int, output: str, errors: str
) -> str | None:
    """Check the result of a header-field scenario."""
    if status != 0:
        return f"{scenario.client} exited with {status}: {errors.strip()}"
    spec = PROTOCOLS[scenario.protocol]
    if scenario.client == "whitetext":
        # The summary, then the body and the version as `client` prints.
        summary = output[:len(FIELDS_SUMMARY)]
        if summary != FIELDS_SUMMARY:
            return f"read {output!r}, expected {FIELDS_SUMMARY!r} first"
        rest, header_json = output[len(FIELDS_SUMMARY):], None
    else:
        # curl writes `%{header_json}` over several lines, from a `{`.
        rest, brace, header_json = output.partition("\n{")
        header_json = brace[1:] + header_json
    body, _, negotiated = rest.rpartition("\n")
    if negotiated != spec.version or body != BODY:
        return f"HTTP/{negotiated} {body!r}, expected HTTP/{spec.version} {BODY!r}"
    if header_json is None:
        return None
    try:
        headers = json.loads(header_json)
    except json.JSONDecodeError as error:
        return f"curl wrote no header JSON ({error}): {header_json!r}"
    for name, value in FIELDS.items():
        if headers.get(name) != [value]:
            return f"{name}: {headers.get(name)!r}, expected {[value]!r}"
    return None


def run_scenario(
    current: Run, suite: Suite, scenario: Scenario, servers: dict[str, str | None]
) -> tuple[int, str, str]:
    """Run one scenario's client; return its status, output and errors.

    `servers` maps the protocols whose whitetext server was started to its
    host, or to None when it did not start, and gains the servers this
    call starts: the scenario's own, or the one the suite's server proxies
    to. Raises RuntimeError when that server is not running.
    """
    protocol = scenario.protocol
    spec = PROTOCOLS[protocol]
    if scenario.extension is not None:
        return run_extension(current, suite, scenario, servers)
    if scenario.server == "whitetext":
        host = whitetext_server(current, protocol, servers)
        port, path = WHITETEXT_PORT, WHITETEXT_PATH
    else:
        if spec.backend is not None:
            whitetext_server(current, spec.backend, servers)
        host, port, path = "server", suite.ports[protocol], suite.path
    if spec.websocket:
        path = WS_GREETING_PATH if scenario.client == "curl" else WS_ECHO_PATH
    if scenario.fields and scenario.client == "whitetext":
        return current.whitetext_fields(protocol, port)
    if scenario.fields:
        return current.curl_fields(protocol, port, host)
    if scenario.method != "GET":
        if scenario.client == "whitetext":
            return current.whitetext_client(protocol, port, path, host, method=scenario.method)
        return current.curl(protocol, port, path, host, method=scenario.method)
    if scenario.client == "whitetext":
        return current.whitetext_client(protocol, port, path, host)
    return current.curl(protocol, port, path, host)


def whitetext_server(
    current: Run, protocol: str, servers: dict[str, str | None], dav: bool = False,
    proxy_server: bool = False,
) -> str:
    """The host of the whitetext server (or WebDAV or proxy server) of
    `protocol`, started at the first call; see `run_scenario`."""
    key = f"dav:{protocol}" if dav else f"proxy:{protocol}" if proxy_server else protocol
    if key not in servers:
        servers[key] = None
        start = (
            current.start_whitetext_dav_server if dav
            else current.start_whitetext_proxy_server if proxy_server
            else current.start_whitetext_server
        )
        try:
            servers[key] = start(protocol)
        except subprocess.CalledProcessError as error:
            raise RuntimeError(f"the whitetext server did not start: {error}") from error
    host = servers[key]
    if host is None:
        raise RuntimeError(f"the whitetext server of {key} did not start")
    return host


def run_extension(
    current: Run, suite: Suite, scenario: Scenario, servers: dict[str, str | None]
) -> tuple[int, str, str]:
    """Run an extension scenario's client, as `run_scenario` does."""
    protocol = scenario.protocol
    spec = PROTOCOLS[protocol]
    capability = spec.capability or ""
    if scenario.extension in proxy.PROXY_EXTENSIONS:
        return run_proxy(current, suite, scenario, servers)
    if scenario.extension == "hints":
        if scenario.server == "whitetext":
            host, port = whitetext_server(current, protocol, servers), WHITETEXT_PORT
        else:
            host, port = "server", suite.ports[protocol]
        url = f"{spec.scheme}://{host}:{port}{extensions.HINTS_PATH}"
        if scenario.client == "whitetext":
            return current.client(whitetext_image(current.arch), "hints", capability, url)
        return current.curl_with(protocol, *extensions.curl_hints_arguments(), url)
    if scenario.server == "whitetext":
        host = whitetext_server(current, protocol, servers, dav=True)
        port, path = extensions.WHITETEXT_DAV_PORT, extensions.WHITETEXT_DAV_PATH
    else:
        host, port, path = "server", suite.ports[protocol], extensions.PEER_DAV_PATH
    collection = extensions.collection(path, scenario.client, protocol)
    base = f"{spec.scheme}://{host}:{port}{collection}"
    if scenario.client == "whitetext":
        return current.client(
            whitetext_image(current.arch), "dav-client", capability, base, scenario.profile
        )
    session = extensions.CurlSession(base, scenario.profile, spec.version)
    for step in extensions.steps(scenario.profile):
        status, output, errors = current.curl_with(protocol, *session.arguments(step))
        failure = session.check(step, status, output, errors)
        if failure is not None:
            return 1, "\n".join(session.passed), f"step {step.name} failed: {failure}"
    return 0, "\n".join(session.passed), ""


def run_proxy(
    current: Run, suite: Suite, scenario: Scenario, servers: dict[str, str | None]
) -> tuple[int, str, str]:
    """Run a proxy scenario's client (`proxy.py`), as `run_scenario` does."""
    protocol = scenario.protocol
    spec = PROTOCOLS[protocol]
    capability = spec.capability or ""
    host = whitetext_server(current, protocol, servers, proxy_server=True)
    if scenario.server == "peer":
        base = f"http://server:{proxy.SUITE_PROXY_PORT}"
    else:
        base = f"http://{host}:{proxy.WHITETEXT_PORT}"
    image = whitetext_image(current.arch)
    extension = scenario.extension
    if extension == "connect-udp":
        return current.client(
            image, "udp-client", capability, base + proxy.TEMPLATE_PATH, proxy.UDP_TARGET
        )
    if extension == "well-known":
        url = base + proxy.WELL_KNOWN_PATH
        if scenario.client == "whitetext":
            return current.client(image, "client", capability, url)
        status, output, errors = current.curl_with(
            protocol, "--fail", "--write-out", "\n%{http_version}", url
        )
        if status != 0:
            return status, output, errors
        post, posted, post_errors = current.curl_with(
            protocol, "--request", "POST", "--output", "/dev/null",
            "--write-out", "%{http_code}", url,
        )
        return post, f"{output}\n{posted}", post_errors
    if extension == "forwarded":
        return current.curl_with(
            protocol, "--fail", "--write-out", "\n%{http_version}", base + "/forwarded"
        )
    if extension == "bhttp":
        target = f"server:{suite.ports['http1']}"
        request = proxy.encode_request(
            "GET", "http", target, suite.path, [("user-agent", "whitetext-e2e harness")]
        )
        flags = spec.curl_flags or ()
        status, raw, errors = proxy.curl_bytes(
            current.network, current.volume, CLIENT_IMAGE, flags,
            ("--header", "Content-Type: message/bhttp", "--data-binary", "@-",
             "--write-out", "\n%{http_code} %{http_version}", base + "/gateway"),
            request,
        )
        if status != 0:
            return status, "", errors
        return proxy.summarize_bhttp(raw)
    path = "/unreachable" if extension == "proxy-status" else "/"
    return current.curl_with(protocol, *proxy.curl_arguments(extension, base + path))


def check_host(arch_name: str) -> None:
    machine = platform.machine()
    if machine != ARCHES[arch_name].machine:
        raise SystemExit(
            f"--arch {arch_name} needs an {ARCHES[arch_name].machine} host, this is {machine}"
        )


def run(arch: str, suite_name: str, skip_build: bool, artifact_dir: Path | None) -> int:
    check_host(arch)
    suite = SUITES[suite_name]
    if not skip_build:
        build(arch)
        build_peer(suite_name)

    failures = 0
    with Run(arch, suite_name) as current:
        try:
            version = docker("run", "--rm", whitetext_image(arch), "version", capture=True)
            log(f"image: {version.stdout.strip()} ({ARCHES[arch].platform})")
            capabilities = whitetext_capabilities(arch)
            log(f"whitetext capabilities: {', '.join(sorted(capabilities)) or 'none'}")

            for name in sorted(unknown_capabilities(capabilities)):
                log(f"FAIL whitetext-e2e reports `{name}`, which no protocol "
                    "or extension of the harness has; add its scenarios to "
                    "tests/e2e/e2e.py")
                failures += 1

            current.install_pki()
            current.start_server(peer_image(suite_name))
            protocol, port = next(iter(suite.ports.items()))
            wait_ready(current, protocol, port, suite.path)

            servers: dict[str, str | None] = {}
            for scenario in scenarios(suite_name):
                spec = PROTOCOLS[scenario.protocol]
                missing = scenario.capabilities - capabilities
                if missing:
                    names = ", ".join(sorted(
                        p.description for p in PROTOCOLS.values() if p.capability in missing
                    ))
                    log(f"PENDING {scenario.name}: whitetext does not implement "
                        f"{names} yet")
                    continue
                try:
                    status, output, errors = run_scenario(
                        current, suite, scenario, servers
                    )
                except RuntimeError as error:
                    status, output, errors = -1, "", str(error)
                failure = check_output(scenario, status, output, errors)
                if failure is None:
                    log(f"PASS {scenario.name}: HTTP/{spec.version}")
                else:
                    log(f"FAIL {scenario.name}: {failure}")
                    failures += 1

            failures += semantics.run(
                current, suite_name, suite.ports, capabilities, PROTOCOLS,
                whitetext_image(arch), CLIENT_IMAGE, log,
            )
            failures += security.run(
                current, suite_name, suite.ports, capabilities, PROTOCOLS,
                whitetext_image(arch), log,
            )
            failures += drafts.run(
                current, suite_name, suite.ports, capabilities, PROTOCOLS,
                whitetext_image(arch), CLIENT_IMAGE, log,
            )
            failures += groupware.run(
                current, suite_name, suite.ports, capabilities, PROTOCOLS,
                whitetext_image(arch), log,
            )
        except (subprocess.CalledProcessError, RuntimeError) as error:
            log(f"ERROR {error}")
            failures += 1
        if failures:
            current.save_logs(artifact_dir)
    log(f"{failures} failure(s)")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="whitetext Docker end-to-end tests")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("matrix", help="print the CI job matrix as JSON")
    build_parser = commands.add_parser("build", help="build the whitetext-e2e image")
    build_parser.add_argument("--arch", choices=ARCHES, required=True)
    peer_parser = commands.add_parser("build-peer", help="build a suite's peer images")
    peer_parser.add_argument("--suite", choices=SUITES, required=True)
    run_parser = commands.add_parser("run", help="run a suite on one architecture")
    run_parser.add_argument("--arch", choices=ARCHES, required=True)
    run_parser.add_argument("--suite", choices=SUITES, required=True)
    run_parser.add_argument("--skip-build", action="store_true",
                            help="use the images built by `build` and `build-peer`")
    run_parser.add_argument("--artifact-dir", type=Path,
                            help="write container logs here when a scenario fails")
    args = parser.parse_args(argv)

    if args.command == "matrix":
        print(json.dumps(matrix(), separators=(",", ":")))
        return 0
    if args.command == "build":
        check_host(args.arch)
        build(args.arch)
        return 0
    if args.command == "build-peer":
        build_peer(args.suite)
        return 0
    return run(args.arch, args.suite, args.skip_build, args.artifact_dir)


if __name__ == "__main__":
    os.chdir(ROOT)
    sys.exit(main())
