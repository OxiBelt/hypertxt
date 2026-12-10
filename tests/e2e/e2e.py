#!/usr/bin/env python3
"""Docker end-to-end test matrix of hypertxt.

Every scenario runs an HTTP client and an HTTP server in separate containers
on a Docker network created for the run. The matrix is the product of the
target architectures (`ARCHES`) and the peer suites (`SUITES`); one CI job
runs one suite on one architecture.

Two kinds of scenario exist:

- baseline scenarios run the suite's reference client (curl) against its
  server. They check the matrix itself: images, network, test PKI, ports
  and the negotiated protocol version;
- hypertxt scenarios put the `hypertxt-e2e` peer on one side. They stay
  pending until `hypertxt-e2e capabilities` reports their protocol; the run
  fails when the binary reports a protocol the harness has no scenarios for.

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
        "HTTP/1.1 over TLS (ALPN http/1.1)", "https", ("--http1.1",), "1.1", "http/1.1"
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

    def start_server(self, image: str) -> str:
        name = f"{self.id}-server"
        self.containers.append(name)
        docker(
            "run", "--detach", "--name", name,
            "--network", self.network, "--network-alias", "server",
            "--volume", f"{self.volume}:/pki:ro",
            image, capture=True,
        )
        return name

    def curl(self, protocol: str, port: int, path: str) -> tuple[int, str, str]:
        """Run the reference client; return its exit status, output and errors."""
        spec = PROTOCOLS[protocol]
        url = f"{spec.scheme}://server:{port}{path}"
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

    def save_logs(self, artifact_dir: Path | None) -> None:
        for name in self.containers:
            logs = docker("logs", name, check=False, capture=True)
            if artifact_dir is None:
                log(f"--- logs of {name} ---\n{logs.stdout}{logs.stderr}")
                continue
            artifact_dir.mkdir(parents=True, exist_ok=True)
            (artifact_dir / f"{name}.log").write_text(logs.stdout + logs.stderr)


def wait_ready(run: Run, suite: Suite, timeout: float = 60.0) -> None:
    protocol, port = next(iter(suite.ports.items()))
    deadline = time.monotonic() + timeout
    while True:
        status, _, errors = run.curl(protocol, port, suite.path)
        if status == 0:
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"the server did not answer within {timeout:.0f} s: {errors}")
        time.sleep(1)


def hypertxt_capabilities(arch: str) -> set[str]:
    result = docker("run", "--rm", hypertxt_image(arch), "capabilities", capture=True)
    return {line.strip() for line in result.stdout.splitlines() if line.strip()}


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

            current.install_pki()
            current.start_server(peer_image(suite_name))
            wait_ready(current, suite)

            for scenario in scenarios(suite_name):
                spec = PROTOCOLS[scenario.protocol]
                if scenario.needs_hypertxt:
                    if spec.capability in capabilities:
                        log(f"FAIL {scenario.name}: hypertxt-e2e reports "
                            f"`{spec.capability}` but the harness cannot run "
                            "hypertxt scenarios yet; add them to tests/e2e/e2e.py")
                        failures += 1
                    else:
                        log(f"PENDING {scenario.name}: hypertxt does not implement "
                            f"{spec.description} yet")
                    continue
                port = suite.ports[scenario.protocol]
                status, output, errors = current.curl(scenario.protocol, port, suite.path)
                body, _, negotiated = output.rpartition("\n")
                if status != 0:
                    log(f"FAIL {scenario.name}: curl exited with {status}: {errors.strip()}")
                    failures += 1
                elif negotiated != spec.version or body != BODY:
                    log(f"FAIL {scenario.name}: HTTP/{negotiated} {body!r}, "
                        f"expected HTTP/{spec.version} {BODY!r}")
                    failures += 1
                else:
                    log(f"PASS {scenario.name}: HTTP/{negotiated}")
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
