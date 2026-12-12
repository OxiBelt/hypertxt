"""HTTP semantics and caching scenarios of the Docker end-to-end matrix.

They cover conditional requests, ranges, redirects, content negotiation,
HTTP/1.0 requests and the client cache (RFC 9110, RFC 9111, RFC 1945), for
the cleartext protocols hypertxt has:

- `hypertxt -> <suite>` and `hypertxt -> hypertxt`: the `hypertxt-e2e
  semantics-client` checks against the suite's server and against the
  hypertxt semantics server. Both serve `/e2e.txt` with validators and
  ranges and redirect `/redirect` to it;
- `curl -> hypertxt`: curl requests to the hypertxt semantics server, one
  scenario per entry of `CURL_CHECKS`.

`e2e.py run` calls `run()` after the plain scenarios.
"""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable

# The body of `/e2e.txt`, the same as the plain scenarios'.
BODY = "hypertxt-e2e\n"
# The semantics server's port and its entity tag and modification time of
# `/e2e.txt` (crates/hypertxt-e2e/src/semantics.rs).
PORT = 8090
ETAG = '"e2e-1"'
LAST_MODIFIED = "Thu, 01 Jan 2026 00:00:00 GMT"
# Protocols over TLS wait for the TLS integration.
CLEARTEXT = ("http1", "h2c")


@dataclass(frozen=True)
class CurlCheck:
    """A curl request to the semantics server and what must come back."""

    name: str
    path: str
    args: tuple[str, ...]
    status: int
    # The exact body, or None to not check it.
    body: str | None = None
    # Fields (lowercase name, value prefix) the response must have.
    fields: tuple[tuple[str, str], ...] = ()
    # The protocols it runs for; all cleartext ones when empty.
    protocols: tuple[str, ...] = field(default=())


CURL_CHECKS: tuple[CurlCheck, ...] = (
    CurlCheck("if-none-match", "/e2e.txt", ("--header", f"If-None-Match: {ETAG}"), 304, ""),
    CurlCheck(
        "if-modified-since", "/e2e.txt",
        ("--header", f"If-Modified-Since: {LAST_MODIFIED}"), 304, "",
    ),
    CurlCheck("if-match", "/e2e.txt", ("--header", 'If-Match: "other"'), 412),
    CurlCheck(
        "range", "/e2e.txt", ("--range", "0-3"), 206, BODY[:4],
        (("content-range", f"bytes 0-3/{len(BODY)}"),),
    ),
    CurlCheck(
        "ranges", "/e2e.txt", ("--range", "0-1,4-5"), 206, None,
        (("content-type", "multipart/byteranges; boundary="),),
    ),
    CurlCheck(
        "if-range", "/e2e.txt", ("--range", "0-3", "--header", 'If-Range: "old"'), 200,
        BODY,
    ),
    CurlCheck(
        "unsatisfiable", "/e2e.txt", ("--range", "100-200"), 416, None,
        (("content-range", f"bytes */{len(BODY)}"),),
    ),
    CurlCheck("redirect", "/redirect", ("--location",), 200, BODY),
    CurlCheck(
        "accept-json", "/negotiate", ("--header", "Accept: application/json"), 200, None,
        (("content-type", "application/json"), ("vary", "accept")),
    ),
    CurlCheck(
        "accept-text", "/negotiate",
        ("--header", "Accept: application/json;q=0.1, text/plain;q=0.5"), 200, "e2e",
        (("content-type", "text/plain"),),
    ),
    CurlCheck("not-acceptable", "/negotiate", ("--header", "Accept: image/png"), 406),
    # RFC 1945: a 1.0 request without keep-alive gets its answer and the
    # connection closes.
    CurlCheck(
        "http/1.0", "/e2e.txt", ("--http1.0",), 200, BODY,
        (("connection", "close"),), ("http1",),
    ),
)


@dataclass(frozen=True)
class Response:
    status: int
    fields: dict[str, list[str]]
    body: str


def parse_curl(output: str) -> Response | None:
    """The response of `curl --include --write-out '\\n%{http_code}'`, or
    None when the output has another shape."""
    head, separator, rest = output.partition("\r\n\r\n")
    # With `--location`, the heads of the redirects come first.
    while separator and rest.startswith("HTTP/"):
        head, separator, rest = rest.partition("\r\n\r\n")
    if not separator:
        return None
    body, _, code = rest.rpartition("\n")
    if not code.isdigit():
        return None
    fields: dict[str, list[str]] = {}
    for line in head.split("\r\n")[1:]:
        name, colon, value = line.partition(":")
        if colon:
            fields.setdefault(name.strip().lower(), []).append(value.strip())
    return Response(int(code), fields, body)


def check_curl(check: CurlCheck, response: Response | None) -> str | None:
    """Check a response against `check`; the failure, or None."""
    if response is None:
        return "curl printed no HTTP response"
    if response.status != check.status:
        return f"status {response.status}, expected {check.status}"
    if check.body is not None and response.body != check.body:
        return f"body {response.body!r}, expected {check.body!r}"
    for name, prefix in check.fields:
        values = response.fields.get(name, [])
        if not any(value.lower().startswith(prefix.lower()) for value in values):
            return f"{name}: {values}, expected {prefix!r}"
    return None


def protocols_of(check: CurlCheck) -> tuple[str, ...]:
    return check.protocols or CLEARTEXT


def scenario_names(suite: str, protocols: list[str]) -> list[str]:
    """The names of the scenarios that `run()` runs, in order."""
    names = []
    for protocol in protocols:
        if protocol not in CLEARTEXT:
            continue
        names.append(f"hypertxt -> {suite} ({protocol}, semantics)")
        names.append(f"hypertxt -> hypertxt ({protocol}, semantics)")
        for check in CURL_CHECKS:
            if protocol in protocols_of(check):
                names.append(f"curl -> hypertxt ({protocol}, semantics {check.name})")
    return names


def docker(*args: str) -> subprocess.CompletedProcess:
    """Run docker; its output as text with CRLF kept (text mode would turn
    the CRLFs of curl's `--include` into LFs)."""
    done = subprocess.run(["docker", *args], check=False, capture_output=True)
    done.stdout = done.stdout.decode("utf-8", "replace")
    done.stderr = done.stderr.decode("utf-8", "replace")
    return done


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
    """Run the semantics scenarios of a suite; return the failures.

    `current` is the run (`e2e.Run`), `ports` the suite's ports, `protocols`
    the harness's protocol table and `image` the `hypertxt-e2e` image.
    """
    failures = 0

    def result(name: str, failure: str | None) -> None:
        nonlocal failures
        if failure is None:
            log(f"PASS {name}")
        else:
            log(f"FAIL {name}: {failure}")
            failures += 1

    def curl(spec: Any, host: str, path: str, *args: str) -> subprocess.CompletedProcess:
        return docker(
            "run", "--rm", "--network", current.network, client_image,
            "--silent", "--show-error", "--max-time", "10", *spec.curl_flags,
            "--include", "--write-out", "\n%{http_code}", *args,
            f"{spec.scheme}://{host}:{PORT}{path}",
        )

    for protocol in ports:
        spec = protocols[protocol]
        if protocol not in CLEARTEXT:
            continue
        names = scenario_names(suite, [protocol])
        if spec.capability not in capabilities:
            for name in names:
                log(f"PENDING {name}: hypertxt does not implement {spec.description} yet")
            continue

        # hypertxt against the suite's server.
        client = docker(
            "run", "--rm", "--network", current.network, image,
            "semantics-client", spec.capability,
            f"{spec.scheme}://server:{ports[protocol]}",
        )
        result(names[0], None if client.returncode == 0 else
               f"{client.stdout.strip()} {client.stderr.strip()}".strip())

        # The hypertxt semantics server, for hypertxt and for curl.
        host = f"semantics-{protocol}"
        try:
            current.start_server(image, host, "semantics-server", spec.capability, str(PORT))
        except subprocess.CalledProcessError as error:
            for name in names[1:]:
                result(name, f"the semantics server did not start: {error}")
            continue
        deadline = time.monotonic() + 60
        while curl(spec, host, "/e2e.txt").returncode != 0:
            if time.monotonic() > deadline:
                break
            time.sleep(1)
        client = docker(
            "run", "--rm", "--network", current.network, image,
            "semantics-client", spec.capability, f"{spec.scheme}://{host}:{PORT}",
        )
        result(names[1], None if client.returncode == 0 else
               f"{client.stdout.strip()} {client.stderr.strip()}".strip())
        checks = [check for check in CURL_CHECKS if protocol in protocols_of(check)]
        for name, check in zip(names[2:], checks):
            done = curl(spec, host, check.path, *check.args)
            if done.returncode != 0:
                result(name, f"curl exited with {done.returncode}: {done.stderr.strip()}")
                continue
            result(name, check_curl(check, parse_curl(done.stdout)))
    return failures
