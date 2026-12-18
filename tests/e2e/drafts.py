"""Internet-Draft scenarios of the Docker end-to-end matrix: resumable
uploads (draft-ietf-httpbis-resumable-upload-16), `Unencoded-Digest`
(draft-ietf-httpbis-unencoded-digest-05), `No-Vary-Search`
(draft-ietf-httpbis-no-vary-search-11) and 419 (Purpose Declined,
draft-ietf-httpbis-pre-denied-01), for the cleartext protocols whitetext
has:

- `whitetext -> whitetext`: `whitetext-e2e drafts-client ... all` against
  `whitetext-e2e drafts-server` (`crates/whitetext-e2e/src/drafts.rs`),
  reachable as `whitetext-drafts-<protocol>` on `PORT`: optimistic and careful
  uploads of 256 KiB, a prefetch declined with 419, `Unencoded-Digest` in
  both directions, and a cache serving an equivalent URI;
- `curl -> whitetext`: curl requests to the same server, one scenario per
  entry of `CURL_CHECKS`; the upload creation must show the 104 (Upload
  Resumption Supported) response with the upload resource;
- `whitetext -> <suite> -> whitetext` and `curl -> <suite> -> whitetext`
  (HTTP/1.1): the same uploads through the suite's reverse proxy on
  `SUITE_PROXY_PORT` (`peer/nginx.conf`, `peer/httpd.conf`): httpd passes
  the 104 response on, nginx hides the interop version so that none is
  sent (`PROXY_INTERIM`); the uploads must complete either way.

`e2e.py run` calls `run()` after the authentication scenarios.
"""

from __future__ import annotations

import base64
import hashlib
import subprocess
import time
from typing import Any, Callable

from semantics import WRITE_OUT, CurlCheck, check_curl, parse_curl

# The body of the plain resources, the same as the other scenarios'.
BODY = "whitetext-e2e\n"
# The drafts server's port, and the suites' reverse proxy to the HTTP/1.1
# one.
PORT = 8092
SUITE_PROXY_PORT = 8084
# Protocols over TLS wait for the TLS integration.
CLEARTEXT = ("http1", "h2c")
# How long the drafts server may take to answer, in seconds.
READY_TIMEOUT = 60


def host(protocol: str) -> str:
    """The network alias of the drafts server of `protocol`."""
    return f"whitetext-drafts-{protocol}"


def checksum(data: bytes) -> int:
    """The checksum of `/files` (`drafts.rs`): the byte sum modulo 2^32."""
    return sum(data) % (1 << 32)


def files_answer(data: str) -> str:
    raw = data.encode()
    return f"{len(raw)} bytes {checksum(raw)}\n"


def sha256(data: str) -> str:
    """A Structured Field Byte Sequence of the SHA-256 of `data`."""
    return ":" + base64.b64encode(hashlib.sha256(data.encode()).digest()).decode() + ":"


UPLOAD_FIELDS = (
    "--header", "Upload-Complete: ?1", "--header", "Upload-Draft-Interop-Version: 11",
    "--data-binary", BODY,
)

# Each curl check with the texts its whole output (interim responses
# included, lowercase) must contain.
CURL_CHECKS: tuple[tuple[CurlCheck, tuple[str, ...]], ...] = (
    (CurlCheck(
        "upload", "/files", UPLOAD_FIELDS, 201, files_answer(BODY),
        (("upload-complete", "?1"),),
    ), (" 104", "location: /uploads/", "upload-draft-interop-version: 11")),
    (CurlCheck(
        "upload without interop version", "/files",
        ("--header", "Upload-Complete: ?1", "--data-binary", BODY), 201, files_answer(BODY),
        absent=("upload-complete",),
    ), ()),
    (CurlCheck(
        "upload creation", "/files",
        ("--header", "Upload-Complete: ?0", "--header", "Upload-Length: 14",
         "--data-binary", BODY[:4]),
        201, "", (("upload-complete", "?0"), ("location", "/uploads/"), ("upload-offset", "4")),
    ), ()),
    (CurlCheck(
        "upload limits", "/files", ("--request", "OPTIONS"), 204, "",
        (("upload-limit", "max-size="),),
    ), ()),
    (CurlCheck(
        "upload resource unknown", "/uploads/" + "0" * 32, ("--head",), 404,
        fields=(("cache-control", "no-store"),),
    ), ()),
    (CurlCheck(
        "prefetch", "/", ("--header", "Sec-Purpose: prefetch;prerender"), 419, "",
        (("cache-control", "no-store"),),
    ), ()),
    (CurlCheck("not a prefetch", "/", ("--header", "Sec-Purpose: preview"), 200, BODY), ()),
    (CurlCheck(
        "unencoded-digest", "/digest", ("--header", "Want-Unencoded-Digest: sha-256=5"),
        200, BODY, (("unencoded-digest", f"sha-256={sha256(BODY)}"),),
    ), ()),
    (CurlCheck(
        "no-vary-search", "/search?q=e2e&utm=x", (), 200, None,
        (("no-vary-search", 'params=("utm")'), ("cache-control", "max-age=60")),
    ), ()),
)

# The checks through the suites' reverse proxy.
PROXY_CURL_CHECKS: tuple[CurlCheck, ...] = (
    CurlCheck("upload", "/files", UPLOAD_FIELDS, 201, files_answer(BODY)),
)
# The texts each suite's proxy passes on from the 104 response: httpd
# forwards interim responses; nginx forwards none but 100 and 103, so it
# hides the interop version and the server sends no 104 (`peer/nginx.conf`).
PROXY_INTERIM: dict[str, tuple[str, ...]] = {
    "nginx": (),
    "httpd": (" 104", "location: /uploads/", "upload-draft-interop-version: 11"),
}


def check_interim(output: str, texts: tuple[str, ...]) -> str | None:
    """Whether curl's whole output has each of `texts`; the failure, or
    None."""
    lowered = output.lower()
    for text in texts:
        if text not in lowered:
            return f"the output lacks {text!r}"
    return None


def scenario_names(suite: str, protocols: list[str]) -> list[str]:
    """The names of the scenarios that `run()` runs, in order."""
    names = []
    for protocol in protocols:
        if protocol not in CLEARTEXT:
            continue
        names.append(f"whitetext -> whitetext ({protocol}, drafts)")
        names.extend(
            f"curl -> whitetext ({protocol}, {check.name})" for check, _ in CURL_CHECKS
        )
        if protocol == "http1":
            names.append(f"whitetext -> {suite} -> whitetext (http1, upload)")
            names.extend(
                f"curl -> {suite} -> whitetext (http1, {check.name})"
                for check in PROXY_CURL_CHECKS
            )
    return names


def docker(*args: str) -> subprocess.CompletedProcess:
    """Run docker; its output as text with CRLF kept."""
    done = subprocess.run(["docker", *args], check=False, capture_output=True)
    done.stdout = done.stdout.decode("utf-8", "replace")
    done.stderr = done.stderr.decode("utf-8", "replace")
    return done


def client_failure(done: subprocess.CompletedProcess) -> str | None:
    if done.returncode == 0:
        return None
    return f"{done.stdout.strip()} {done.stderr.strip()}".strip()


def run(
    current: Any,
    suite: str,
    ports: dict[str, int],
    capabilities: set[str],
    protocols: dict[str, Any],
    image: str,
    client_image: str,
    log: Callable[[str], None],
) -> int:
    """Run the Internet-Draft scenarios of a suite; return the failures.

    `current` is the run (`e2e.Run`), `ports` the suite's ports, `protocols`
    the harness's protocol table and `image` the `whitetext-e2e` image.
    """
    failures = 0

    def result(name: str, failure: str | None) -> None:
        nonlocal failures
        if failure is None:
            log(f"PASS {name}")
        else:
            log(f"FAIL {name}: {failure}")
            failures += 1

    def curl(spec: Any, base: str, path: str, *args: str) -> subprocess.CompletedProcess:
        return docker(
            "run", "--rm", "--network", current.network, client_image,
            "--silent", "--show-error", "--max-time", "20", *spec.curl_flags,
            "--include", "--write-out", WRITE_OUT, *args, f"{base}{path}",
        )

    def curl_check(
        spec: Any, base: str, name: str, check: CurlCheck, interim: tuple[str, ...]
    ) -> None:
        done = curl(spec, base, check.path, *check.args)
        if done.returncode != 0:
            result(name, f"curl exited with {done.returncode}: {done.stderr.strip()}")
            return
        result(name, check_curl(check, parse_curl(done.stdout))
               or check_interim(done.stdout, interim))

    for protocol in ports:
        spec = protocols[protocol]
        if protocol not in CLEARTEXT:
            continue
        names = iter(scenario_names(suite, [protocol]))
        if spec.capability not in capabilities:
            for name in names:
                log(f"PENDING {name}: whitetext does not implement {spec.description} yet")
            continue
        alias = host(protocol)
        base = f"{spec.scheme}://{alias}:{PORT}"
        failure = start(current, image, alias, spec, base, curl)
        if failure is not None:
            for name in names:
                result(name, failure)
            continue
        client = docker(
            "run", "--rm", "--network", current.network, image,
            "drafts-client", spec.capability, base, "all",
        )
        result(next(names), client_failure(client))
        for check, interim in CURL_CHECKS:
            curl_check(spec, base, next(names), check, interim)
        if protocol != "http1":
            continue
        # Through the suite's reverse proxy, which speaks HTTP/1.1 to this
        # server.
        proxied = f"http://server:{SUITE_PROXY_PORT}"
        client = docker(
            "run", "--rm", "--network", current.network, image,
            "drafts-client", spec.capability, proxied, "upload",
        )
        result(next(names), client_failure(client))
        for check in PROXY_CURL_CHECKS:
            curl_check(spec, proxied, next(names), check, PROXY_INTERIM[suite])
    return failures


def start(
    current: Any, image: str, alias: str, spec: Any, base: str,
    curl: Callable[..., subprocess.CompletedProcess],
) -> str | None:
    """Start the drafts server as `alias` and wait until it answers; the
    failure, or None."""
    try:
        current.start_server(image, alias, "drafts-server", spec.capability, str(PORT))
    except subprocess.CalledProcessError as error:
        return f"the drafts server did not start: {error}"
    deadline = time.monotonic() + READY_TIMEOUT
    ready = curl(spec, base, "/")
    while ready.returncode != 0 and time.monotonic() < deadline:
        time.sleep(1)
        ready = curl(spec, base, "/")
    if ready.returncode != 0:
        return (f"the drafts server did not answer within {READY_TIMEOUT} s: "
                f"{ready.stderr.strip()}")
    return None
