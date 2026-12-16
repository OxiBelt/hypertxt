"""HTTP semantics and caching scenarios of the Docker end-to-end matrix.

They cover conditional requests, ranges, redirects, content negotiation,
HTTP/1.0 requests and the client cache (RFC 9110, RFC 9111, RFC 1945), for
the cleartext protocols whitetext has:

- `whitetext -> <suite>` and `whitetext -> whitetext`: the `whitetext-e2e
  semantics-client` checks against the suite's server and against the
  whitetext semantics server. Both serve `/e2e.txt` with validators and
  ranges and redirect `/redirect` to it;
- `whitetext -> whitetext (caching)`: the `whitetext-e2e caching-client`
  checks of the caching extensions (RFC 8246, 5861, 9211, 9213, 9875, RFC
  9111 §4.3.5), live content (RFC 8673) and Memento (RFC 7089) against the
  routes under `/caching/` of the whitetext semantics server;
- `curl -> whitetext`: curl requests to the whitetext semantics server, one
  scenario per entry of `CURL_CHECKS`.

`e2e.py run` calls `run()` after the plain scenarios.
"""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable

# The body of `/e2e.txt`, the same as the plain scenarios'.
BODY = "whitetext-e2e\n"
# The semantics server's port and its entity tag and modification time of
# `/e2e.txt` (crates/whitetext-e2e/src/semantics.rs).
PORT = 8090
ETAG = '"e2e-1"'
LAST_MODIFIED = "Thu, 01 Jan 2026 00:00:00 GMT"
# Protocols over TLS wait for the TLS integration.
CLEARTEXT = ("http1", "h2c")
# How long the semantics server may take to answer, in seconds.
READY_TIMEOUT = 60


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
    # List fields (lowercase name, token) that must hold the token.
    tokens: tuple[tuple[str, str], ...] = ()
    # Fields (lowercase names) the response must not have.
    absent: tuple[str, ...] = ()
    # Text the body must contain.
    contains: tuple[str, ...] = ()
    # The redirects curl followed.
    redirects: int = 0
    # The protocols it runs for; all cleartext ones when empty.
    protocols: tuple[str, ...] = field(default=())


CURL_CHECKS: tuple[CurlCheck, ...] = (
    CurlCheck("if-none-match", "/e2e.txt", ("--header", f"If-None-Match: {ETAG}"), 304, ""),
    CurlCheck(
        "if-none-match-other", "/e2e.txt", ("--header", 'If-None-Match: "other"'), 200, BODY,
    ),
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
        contains=(
            f"content-range: bytes 0-1/{len(BODY)}\r\n\r\n{BODY[0:2]}",
            f"content-range: bytes 4-5/{len(BODY)}\r\n\r\n{BODY[4:6]}",
        ),
    ),
    CurlCheck(
        "if-range", "/e2e.txt", ("--range", "0-3", "--header", f"If-Range: {ETAG}"), 206,
        BODY[:4],
    ),
    CurlCheck(
        "if-range-date", "/e2e.txt",
        ("--range", "0-3", "--header", f"If-Range: {LAST_MODIFIED}"), 206, BODY[:4],
    ),
    CurlCheck(
        "if-range-stale", "/e2e.txt",
        ("--range", "0-3", "--header", 'If-Range: "old"'), 200, BODY,
    ),
    CurlCheck(
        "unsatisfiable", "/e2e.txt", ("--range", "100-200"), 416, None,
        (("content-range", f"bytes */{len(BODY)}"),),
    ),
    CurlCheck(
        "redirect", "/redirect", (), 301, None, (("location", "/e2e.txt"),),
    ),
    CurlCheck("redirect-followed", "/redirect", ("--location",), 200, BODY, redirects=1),
    CurlCheck(
        "accept-json", "/negotiate", ("--header", "Accept: application/json"), 200,
        '{"e2e":true}', (("content-type", "application/json"),), (("vary", "accept"),),
    ),
    CurlCheck(
        "accept-text", "/negotiate",
        ("--header", "Accept: application/json;q=0.1, text/plain;q=0.5"), 200, "e2e",
        (("content-type", "text/plain"),),
    ),
    CurlCheck("not-acceptable", "/negotiate", ("--header", "Accept: image/png"), 406),
    # Caching extensions and Memento (crates/whitetext-e2e/src/caching.rs).
    CurlCheck(
        "immutable", "/caching/immutable", (), 200, "cached\n",
        tokens=(("cache-control", "immutable"),),
    ),
    CurlCheck(
        "live-range", "/caching/live", ("--range", "0-5"), 206, "......",
        (("content-range", "bytes 0-5/*"),),
    ),
    CurlCheck(
        "memento-timegate", "/caching/timegate",
        ("--header", "Accept-Datetime: Thu, 31 May 2007 20:35:00 GMT"), 302, "",
        (("location", "/caching/web/2"),), (("vary", "accept-datetime"),),
    ),
    CurlCheck(
        "memento-timegate-invalid", "/caching/timegate",
        ("--header", "Accept-Datetime: 2007-05-31"), 400,
    ),
    CurlCheck(
        "memento-followed", "/caching/timegate",
        ("--location", "--header", "Accept-Datetime: Wed, 21 Jun 2000 01:17:40 GMT"), 200,
        "state 1\n", (("memento-datetime", "Wed, 21 Jun 2000 01:17:31 GMT"),), redirects=1,
    ),
    CurlCheck(
        "memento-timemap", "/caching/timemap", (), 200, None,
        (("content-type", "application/link-format"),),
        contains=('</caching/web/0>; rel="first memento"', '</caching/timegate>; rel="timegate"'),
    ),
    # RFC 1945 and RFC 9112 §9.3: a 1.0 request without keep-alive gets
    # a response delimited without the chunked coding of HTTP/1.1
    # (§6.1), and the server says it closes the connection.
    CurlCheck(
        "http/1.0", "/e2e.txt", ("--http1.0",), 200, BODY,
        (("content-length", str(len(BODY))),), (("connection", "close"),),
        absent=("transfer-encoding",), protocols=("http1",),
    ),
)


@dataclass(frozen=True)
class Response:
    status: int
    fields: dict[str, list[str]]
    body: str
    redirects: int = 0


# What curl writes after the response: its status and the redirects it
# followed.
WRITE_OUT = "\n%{http_code} %{num_redirects}"


def parse_curl(output: str) -> Response | None:
    """The last response of `curl --include --write-out WRITE_OUT`, or
    None when the output has another shape."""
    head, separator, rest = output.partition("\r\n\r\n")
    # With `--location`, the heads of the redirects come first.
    while separator and rest.startswith("HTTP/"):
        head, separator, rest = rest.partition("\r\n\r\n")
    if not separator:
        return None
    body, _, written = rest.rpartition("\n")
    code, _, redirects = written.partition(" ")
    if not code.isdigit() or not redirects.isdigit():
        return None
    fields: dict[str, list[str]] = {}
    for line in head.split("\r\n")[1:]:
        name, colon, value = line.partition(":")
        if colon:
            fields.setdefault(name.strip().lower(), []).append(value.strip())
    return Response(int(code), fields, body, int(redirects))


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
    for name, token in check.tokens:
        values = response.fields.get(name, [])
        tokens = {t.strip().lower() for value in values for t in value.split(",")}
        if token.lower() not in tokens:
            return f"{name}: {values}, expected the token {token!r}"
    for name in check.absent:
        if name in response.fields:
            return f"unexpected {name}: {response.fields[name]}"
    for text in check.contains:
        if text not in response.body:
            return f"the body lacks {text!r}"
    if response.redirects != check.redirects:
        return f"{response.redirects} redirect(s) followed, expected {check.redirects}"
    return None


def protocols_of(check: CurlCheck) -> tuple[str, ...]:
    return check.protocols or CLEARTEXT


def curl_checks(protocol: str) -> list[tuple[str, CurlCheck]]:
    """The curl checks of a protocol, with their scenario names."""
    return [
        (f"curl -> whitetext ({protocol}, semantics {check.name})", check)
        for check in CURL_CHECKS
        if protocol in protocols_of(check)
    ]


def scenario_names(suite: str, protocols: list[str]) -> list[str]:
    """The names of the scenarios that `run()` runs, in order."""
    names = []
    for protocol in protocols:
        if protocol not in CLEARTEXT:
            continue
        names.append(f"whitetext -> {suite} ({protocol}, semantics)")
        names.append(f"whitetext -> whitetext ({protocol}, semantics)")
        names.append(f"whitetext -> whitetext ({protocol}, caching)")
        names.extend(name for name, _ in curl_checks(protocol))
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

    def curl(spec: Any, host: str, path: str, *args: str) -> subprocess.CompletedProcess:
        return docker(
            "run", "--rm", "--network", current.network, client_image,
            "--silent", "--show-error", "--max-time", "10", *spec.curl_flags,
            "--include", "--write-out", WRITE_OUT, *args,
            f"{spec.scheme}://{host}:{PORT}{path}",
        )

    for protocol in ports:
        spec = protocols[protocol]
        if protocol not in CLEARTEXT:
            continue
        names = scenario_names(suite, [protocol])
        if spec.capability not in capabilities:
            for name in names:
                log(f"PENDING {name}: whitetext does not implement {spec.description} yet")
            continue

        # whitetext against the suite's server.
        client = docker(
            "run", "--rm", "--network", current.network, image,
            "semantics-client", spec.capability,
            f"{spec.scheme}://server:{ports[protocol]}",
        )
        result(names[0], None if client.returncode == 0 else
               f"{client.stdout.strip()} {client.stderr.strip()}".strip())

        # The whitetext semantics server, for whitetext and for curl.
        host = f"semantics-{protocol}"
        try:
            current.start_server(image, host, "semantics-server", spec.capability, str(PORT))
        except subprocess.CalledProcessError as error:
            for name in names[1:]:
                result(name, f"the semantics server did not start: {error}")
            continue
        deadline = time.monotonic() + READY_TIMEOUT
        ready = curl(spec, host, "/e2e.txt")
        while ready.returncode != 0 and time.monotonic() < deadline:
            time.sleep(1)
            ready = curl(spec, host, "/e2e.txt")
        if ready.returncode != 0:
            for name in names[1:]:
                result(name, "the semantics server did not answer within "
                             f"{READY_TIMEOUT} s: {ready.stderr.strip()}")
            continue
        client = docker(
            "run", "--rm", "--network", current.network, image,
            "semantics-client", spec.capability, f"{spec.scheme}://{host}:{PORT}",
        )
        result(names[1], None if client.returncode == 0 else
               f"{client.stdout.strip()} {client.stderr.strip()}".strip())
        client = docker(
            "run", "--rm", "--network", current.network, image,
            "caching-client", spec.capability, f"{spec.scheme}://{host}:{PORT}",
        )
        result(names[2], None if client.returncode == 0 else
               f"{client.stdout.strip()} {client.stderr.strip()}".strip())
        for name, check in curl_checks(protocol):
            done = curl(spec, host, check.path, *check.args)
            if done.returncode != 0:
                result(name, f"curl exited with {done.returncode}: {done.stderr.strip()}")
                continue
            result(name, check_curl(check, parse_curl(done.stdout)))
    return failures
