#!/usr/bin/env python3
"""Docker end-to-end test matrix of hypertxt.

Every scenario runs an HTTP client and an HTTP server in separate containers
on a Docker network created for the run. The matrix is the product of the
target architectures (`ARCHES`) and the peer suites (`SUITES`); one CI job
runs one suite on one architecture.

Two kinds of plain scenario exist:

- baseline scenarios run the suite's reference client (curl) against its
  server. They check the matrix itself: images, network, test PKI, ports
  and the negotiated protocol version;
- hypertxt scenarios put the `hypertxt-e2e` peer on one side: as the
  client against the suite's server, and as the server for curl. They stay
  pending until `hypertxt-e2e capabilities` reports their protocol; the run
  fails when the binary reports a protocol the harness does not know.

Scenarios of HTTP extensions (WebDAV and Early Hints) run the same way for
the protocols hypertxt has; `extensions.py` defines their requests and
checks.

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

import extensions

ROOT = Path(__file__).resolve().parents[2]
E2E_DIR = ROOT / "tests" / "e2e"
PEER_DIR = E2E_DIR / "peer"

# The body every peer server returns, and its path on each server.
BODY = "hypertxt-e2e\n"
LABEL = "hypertxt-e2e.run"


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
    curl_flags: tuple[str, ...]
    # `%{http_version}` as curl reports it.
    version: str
    # The `hypertxt-e2e capabilities` name that enables the hypertxt
    # scenarios of this protocol, or None when hypertxt has none.
    capability: str | None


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
}


@dataclass(frozen=True)
class Suite:
    description: str
    dockerfile: str
    path: str
    # Protocol name -> server port.
    ports: dict[str, int]


SUITES: dict[str, Suite] = {
    "nginx": Suite(
        "nginx 1.30",
        "nginx.Dockerfile",
        "/",
        {"http1": 8080, "h2c": 8081, "http1-tls": 8443, "h2": 8443},
    ),
    "httpd": Suite(
        "Apache httpd 2.4",
        "httpd.Dockerfile",
        "/e2e.txt",
        {"http1": 8080, "h2c": 8080, "h2c-upgrade": 8080, "http1-tls": 8443, "h2": 8443},
    ),
}

# The port and path of the `hypertxt-e2e` server; it answers any path.
HYPERTXT_PORT = 8080
HYPERTXT_PATH = "/"

CLIENT_DOCKERFILE = "curl.Dockerfile"
CLIENT_IMAGE = "hypertxt-e2e-peer:curl"


@dataclass(frozen=True)
class Scenario:
    name: str
    protocol: str
    # "curl" or "hypertxt".
    client: str
    # "peer" or "hypertxt".
    server: str
    # The extension the scenario tests (`extensions.EXTENSIONS`), or None
    # for a plain `GET`.
    extension: str | None = None
    # The WebDAV profile of the server (`extensions.PROFILES`).
    profile: str = ""

    @property
    def needs_hypertxt(self) -> bool:
        return "hypertxt" in (self.client, self.server)


def scenarios(suite: str) -> list[Scenario]:
    """The scenarios of a suite: baselines first, then hypertxt ones."""
    result = [
        Scenario(f"curl -> {suite} ({name})", name, "curl", "peer")
        for name in SUITES[suite].ports
    ]
    for name in SUITES[suite].ports:
        if PROTOCOLS[name].capability is None:
            continue
        result.append(Scenario(f"hypertxt -> {suite} ({name})", name, "hypertxt", "peer"))
        result.append(Scenario(f"curl -> hypertxt ({name})", name, "curl", "hypertxt"))
    return result + extension_scenarios(suite)


def extension_scenarios(suite: str) -> list[Scenario]:
    """The WebDAV and Early Hints scenarios of a suite, for the protocols
    hypertxt has or will have. curl also runs the WebDAV steps against the
    suite's server, which checks its configuration."""
    peer_profile = extensions.SUITE_PROFILES[suite]
    dav = extensions.HYPERTXT_PROFILE
    result = []
    for name in SUITES[suite].ports:
        if PROTOCOLS[name].capability is None:
            continue
        for client, server, profile in (
            ("curl", "peer", peer_profile),
            ("hypertxt", "peer", peer_profile),
            ("curl", "hypertxt", dav),
            ("hypertxt", "hypertxt", dav),
        ):
            target = suite if server == "peer" else "hypertxt"
            result.append(Scenario(
                f"{client} -> {target} ({name}, webdav)", name, client, server,
                "webdav", profile,
            ))
        for client in ("curl", "hypertxt"):
            result.append(Scenario(
                f"{client} -> hypertxt ({name}, hints)", name, client, "hypertxt",
                "hints",
            ))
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


def hypertxt_image(arch: str) -> str:
    return f"hypertxt-e2e:{arch}"


def peer_image(suite: str) -> str:
    return f"hypertxt-e2e-peer:{suite}"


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
    """Build the static `hypertxt-e2e` binary and its scratch image."""
    arch = ARCHES[arch_name]
    subprocess.run(
        [
            "cargo", "build", "--release", "--locked",
            "-p", "hypertxt-e2e", "--target", arch.rust_target,
        ],
        check=True,
        cwd=ROOT,
    )
    binary = ROOT / "target" / arch.rust_target / "release" / "hypertxt-e2e"
    with tempfile.TemporaryDirectory(prefix="hypertxt-e2e-image.") as context:
        shutil.copy2(binary, Path(context) / "hypertxt-e2e")
        shutil.copy2(E2E_DIR / "Dockerfile", Path(context) / "Dockerfile")
        docker(
            "build", "--platform", arch.platform,
            "--tag", hypertxt_image(arch_name), context,
        )


def build_peer(suite: str) -> None:
    """Build the suite's server image and the reference client image."""
    for tag, dockerfile in (
        (peer_image(suite), SUITES[suite].dockerfile),
        (CLIENT_IMAGE, CLIENT_DOCKERFILE),
    ):
        docker("build", "--tag", tag, "--file", str(PEER_DIR / dockerfile), str(PEER_DIR))


class Run:
    """The Docker resources of one run, labelled and removed afterwards."""

    def __init__(self, arch: str, suite: str) -> None:
        self.arch = arch
        self.suite = suite
        self.id = f"hypertxt-e2e-{suite}-{arch}-{secrets.token_hex(4)}"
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
        with tempfile.TemporaryDirectory(prefix="hypertxt-e2e-pki.") as pki:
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
        return self.client(
            CLIENT_IMAGE, "--silent", "--show-error", "--max-time", "10",
            "--cacert", "/pki/ca.crt", *PROTOCOLS[protocol].curl_flags, *args,
        )

    def start_hypertxt_dav_server(self, protocol: str) -> str:
        """Start the `hypertxt-e2e` WebDAV server of `protocol` on an empty
        tmpfs; return its host."""
        spec = PROTOCOLS[protocol]
        assert spec.capability is not None
        alias = f"hypertxt-dav-{protocol}"
        self.start_server(
            hypertxt_image(self.arch), alias,
            "dav-server", spec.capability, str(extensions.HYPERTXT_DAV_PORT),
            extensions.HYPERTXT_DAV_ROOT,
            options=("--tmpfs", extensions.HYPERTXT_DAV_TMPFS),
        )
        wait_ready(self, protocol, extensions.HYPERTXT_DAV_PORT, "/", alias)
        return alias

    def curl(
        self, protocol: str, port: int, path: str, host: str = "server"
    ) -> tuple[int, str, str]:
        """Run the reference client; return its exit status, output and errors."""
        spec = PROTOCOLS[protocol]
        url = f"{spec.scheme}://{host}:{port}{path}"
        result = docker(
            "run", "--rm", "--network", self.network,
            "--volume", f"{self.volume}:/pki:ro",
            CLIENT_IMAGE,
            "--silent", "--show-error", "--fail", "--max-time", "10",
            "--cacert", "/pki/ca.crt", *spec.curl_flags,
            "--write-out", "\n%{http_version}", url,
            check=False, capture=True,
        )
        return result.returncode, result.stdout, result.stderr

    def hypertxt_client(
        self, protocol: str, port: int, path: str
    ) -> tuple[int, str, str]:
        """Run the `hypertxt-e2e` client against the suite's server.

        Its output has the shape of `curl()`'s: the body, a newline and
        the HTTP version.
        """
        spec = PROTOCOLS[protocol]
        assert spec.capability is not None
        url = f"{spec.scheme}://server:{port}{path}"
        result = docker(
            "run", "--rm", "--network", self.network,
            "--volume", f"{self.volume}:/pki:ro",
            hypertxt_image(self.arch), "client", spec.capability, url,
            check=False, capture=True,
        )
        return result.returncode, result.stdout, result.stderr

    def start_hypertxt_server(self, protocol: str) -> str:
        """Start the `hypertxt-e2e` server of `protocol`; return its host."""
        spec = PROTOCOLS[protocol]
        assert spec.capability is not None
        alias = f"hypertxt-{protocol}"
        self.start_server(
            hypertxt_image(self.arch), alias,
            "server", spec.capability, str(HYPERTXT_PORT),
        )
        wait_ready(self, protocol, HYPERTXT_PORT, HYPERTXT_PATH, alias)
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


def hypertxt_capabilities(arch: str) -> set[str]:
    result = docker("run", "--rm", hypertxt_image(arch), "capabilities", capture=True)
    return {line.strip() for line in result.stdout.splitlines() if line.strip()}


def unknown_capabilities(capabilities: set[str]) -> set[str]:
    """The capabilities no protocol of the harness enables."""
    known = {p.capability for p in PROTOCOLS.values() if p.capability}
    return capabilities - known


def check_output(
    scenario: Scenario, status: int, output: str, errors: str
) -> str | None:
    """Check a client's result; return the failure, or None on success."""
    spec = PROTOCOLS[scenario.protocol]
    if scenario.extension == "webdav":
        return extensions.check_webdav(
            scenario.client, scenario.profile, status, output, errors
        )
    if scenario.extension == "hints":
        return extensions.check_hints(scenario.client, spec.version, status, output, errors)
    body, _, negotiated = output.rpartition("\n")
    if status != 0:
        return f"{scenario.client} exited with {status}: {errors.strip()}"
    if negotiated != spec.version or body != BODY:
        return (f"HTTP/{negotiated} {body!r}, "
                f"expected HTTP/{spec.version} {BODY!r}")
    return None


def run_scenario(
    current: Run, suite: Suite, scenario: Scenario, servers: dict[str, str | None]
) -> tuple[int, str, str]:
    """Run one scenario's client; return its status, output and errors.

    `servers` maps the protocols whose hypertxt server was started to its
    host, or to None when it did not start, and gains the servers this
    call starts. Raises RuntimeError when the server is not running.
    """
    protocol = scenario.protocol
    if scenario.extension is not None:
        return run_extension(current, suite, scenario, servers)
    if scenario.client == "hypertxt":
        return current.hypertxt_client(protocol, suite.ports[protocol], suite.path)
    if scenario.server == "hypertxt":
        host = hypertxt_server(current, protocol, servers)
        return current.curl(protocol, HYPERTXT_PORT, HYPERTXT_PATH, host)
    return current.curl(protocol, suite.ports[protocol], suite.path)


def hypertxt_server(
    current: Run, protocol: str, servers: dict[str, str | None], dav: bool = False
) -> str:
    """The host of the hypertxt server (or WebDAV server) of `protocol`,
    started at the first call; see `run_scenario`."""
    key = f"dav:{protocol}" if dav else protocol
    if key not in servers:
        servers[key] = None
        start = current.start_hypertxt_dav_server if dav else current.start_hypertxt_server
        try:
            servers[key] = start(protocol)
        except subprocess.CalledProcessError as error:
            raise RuntimeError(f"the hypertxt server did not start: {error}") from error
    host = servers[key]
    if host is None:
        raise RuntimeError(f"the hypertxt server of {key} did not start")
    return host


def run_extension(
    current: Run, suite: Suite, scenario: Scenario, servers: dict[str, str | None]
) -> tuple[int, str, str]:
    """Run an extension scenario's client, as `run_scenario` does."""
    protocol = scenario.protocol
    spec = PROTOCOLS[protocol]
    capability = spec.capability or ""
    if scenario.extension == "hints":
        host = hypertxt_server(current, protocol, servers)
        url = f"{spec.scheme}://{host}:{HYPERTXT_PORT}{extensions.HINTS_PATH}"
        if scenario.client == "hypertxt":
            return current.client(hypertxt_image(current.arch), "hints", capability, url)
        return current.curl_with(protocol, *extensions.curl_hints_arguments(), url)
    if scenario.server == "hypertxt":
        host = hypertxt_server(current, protocol, servers, dav=True)
        port, path = extensions.HYPERTXT_DAV_PORT, extensions.HYPERTXT_DAV_PATH
    else:
        host, port, path = "server", suite.ports[protocol], extensions.PEER_DAV_PATH
    collection = extensions.collection(path, scenario.client, protocol)
    base = f"{spec.scheme}://{host}:{port}{collection}"
    if scenario.client == "hypertxt":
        return current.client(
            hypertxt_image(current.arch), "dav-client", capability, base, scenario.profile
        )
    session = extensions.CurlSession(base, scenario.profile, spec.version)
    for step in extensions.steps(scenario.profile):
        status, output, errors = current.curl_with(protocol, *session.arguments(step))
        failure = session.check(step, status, output, errors)
        if failure is not None:
            return 1, "\n".join(session.passed), f"step {step.name} failed: {failure}"
    return 0, "\n".join(session.passed), ""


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
            version = docker("run", "--rm", hypertxt_image(arch), "version", capture=True)
            log(f"image: {version.stdout.strip()} ({ARCHES[arch].platform})")
            capabilities = hypertxt_capabilities(arch)
            log(f"hypertxt capabilities: {', '.join(sorted(capabilities)) or 'none'}")

            for name in sorted(unknown_capabilities(capabilities)):
                log(f"FAIL hypertxt-e2e reports `{name}`, which no protocol "
                    "of the harness has; add its scenarios to tests/e2e/e2e.py")
                failures += 1

            current.install_pki()
            current.start_server(peer_image(suite_name))
            protocol, port = next(iter(suite.ports.items()))
            wait_ready(current, protocol, port, suite.path)

            servers: dict[str, str | None] = {}
            for scenario in scenarios(suite_name):
                spec = PROTOCOLS[scenario.protocol]
                if scenario.needs_hypertxt and spec.capability not in capabilities:
                    log(f"PENDING {scenario.name}: hypertxt does not implement "
                        f"{spec.description} yet")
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
        except (subprocess.CalledProcessError, RuntimeError) as error:
            log(f"ERROR {error}")
            failures += 1
        if failures:
            current.save_logs(artifact_dir)
    log(f"{failures} failure(s)")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="hypertxt Docker end-to-end tests")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("matrix", help="print the CI job matrix as JSON")
    build_parser = commands.add_parser("build", help="build the hypertxt-e2e image")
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
