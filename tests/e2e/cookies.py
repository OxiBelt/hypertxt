"""Cookie scenarios of the Docker end-to-end matrix
(draft-ietf-httpbis-rfc6265bis-22, which obsoletes RFC 6265, RFC 2965
and RFC 2109), for the cleartext protocols whitetext has.

The suites' servers (`peer/nginx-cookies.conf`, `peer/httpd.conf`) and
`whitetext-e2e cookie-server` (`crates/whitetext-e2e/src/cookies.rs`)
serve the same three paths: `/cookies/set` sets `SET_COOKIES`,
`/cookies/clear` removes `a`, and `/cookies/echo` answers with the
request's `Cookie` value in `ECHO_FIELD`. Over a connection that is not
secure, a user agent keeps `a` and `b` of them and sends `AFTER_SET`.

- `curl -> <suite>` and `curl -> whitetext`: curl's cookie engine gets
  `/cookies/set`, then `/cookies/echo` in the same run, which must echo
  the pairs of `AFTER_SET`. On the whitetext server, curl's own `Cookie`
  field (`CURL_COOKIE`) must also come back parsed into `CURL_NAMES`.
- `whitetext -> <suite>` and `whitetext -> whitetext`: `whitetext-e2e
  cookie-client` stores, sends and removes the cookies with a
  `client::CookieJar`.

`e2e.py run` calls `run()` after the semantics scenarios.
"""

from __future__ import annotations

import re
import subprocess
import time
from typing import Any, Callable

PORT = 8091
CLEARTEXT = ("http1", "h2c")
READY_TIMEOUT = 60

SET = "/cookies/set"
ECHO = "/cookies/echo"
ECHO_FIELD = "x-echo-cookie"
NAMES_FIELD = "x-cookie-names"
SET_COOKIES = (
    "a=1; Path=/cookies",
    "b=2; Path=/cookies/echo; HttpOnly",
    "s=3; Path=/; Secure",
    "__Host-h=4; Path=/; Secure",
)
# The pairs a user agent sends to /cookies/echo after /cookies/set over
# a connection that is not secure: `s` and `__Host-h` need a secure one.
AFTER_SET = "b=2; a=1"
# A `Cookie` field with an RFC 2109 `$Version` item, a quoted value and a
# nameless cookie, and the names the whitetext server reads in it.
CURL_COOKIE = '$Version=1; x="q"; bare; y=2'
CURL_NAMES = "$Version,x,,y"


def pairs(value: str) -> set[str]:
    """The cookie pairs of a `Cookie` value, as a set: the order is only
    a recommendation (§5.8.3)."""
    return {piece.strip() for piece in value.split(";") if piece.strip()}


def field_values(output: str, name: str) -> list[str]:
    """The values of the field `name` in the response heads of curl's
    `--include` output, in order."""
    pattern = re.compile(
        rf"^{re.escape(name)}:[ \t]*(.*?)[ \t]*\r?$", re.IGNORECASE | re.MULTILINE,
    )
    return pattern.findall(output)


def check_engine(output: str) -> str | None:
    """Check curl's output for `/cookies/set` then `/cookies/echo`."""
    statuses = re.findall(r"^HTTP/[0-9.]+ (\d{3})", output, re.MULTILINE)
    if statuses != ["200", "200"]:
        return f"statuses {statuses}, expected two 200"
    set_cookies = field_values(output, "set-cookie")
    if set_cookies != list(SET_COOKIES):
        return f"set-cookie {set_cookies}, expected {list(SET_COOKIES)}"
    echoed = field_values(output, ECHO_FIELD)
    if len(echoed) != 1 or pairs(echoed[0]) != pairs(AFTER_SET):
        return f"{ECHO_FIELD}: {echoed}, expected the pairs of {AFTER_SET!r}"
    return None


def check_names(output: str) -> str | None:
    """Check the whitetext server's answer to `CURL_COOKIE`."""
    echoed = field_values(output, ECHO_FIELD)
    if echoed != [CURL_COOKIE]:
        return f"{ECHO_FIELD}: {echoed}, expected {CURL_COOKIE!r}"
    names = field_values(output, NAMES_FIELD)
    if names != [CURL_NAMES]:
        return f"{NAMES_FIELD}: {names}, expected {CURL_NAMES!r}"
    return None


def scenario_names(suite: str, protocols: list[str]) -> list[str]:
    """The names of the scenarios that `run()` runs, in order."""
    names = []
    for protocol in protocols:
        if protocol not in CLEARTEXT:
            continue
        names += [
            f"curl -> {suite} ({protocol}, cookies)",
            f"whitetext -> {suite} ({protocol}, cookies)",
            f"whitetext -> whitetext ({protocol}, cookies)",
            f"curl -> whitetext ({protocol}, cookies)",
            f"curl -> whitetext ({protocol}, cookie parsing)",
        ]
    return names


def docker(*args: str) -> subprocess.CompletedProcess:
    """Run docker; its output as text with CRLF kept."""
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
    """Run the cookie scenarios of a suite; return the failures.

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

    def curl(spec: Any, base: str, *args: str) -> subprocess.CompletedProcess:
        return docker(
            "run", "--rm", "--network", current.network, client_image,
            "--silent", "--show-error", "--max-time", "10", *spec.curl_flags,
            "--include", "--output", "-", *args,
        )

    def engine(spec: Any, base: str) -> str | None:
        # An empty `--cookie` turns curl's cookie engine on; the second
        # URL of the run gets the cookies of the first.
        done = curl(spec, base, "--cookie", "", f"{base}{SET}", f"{base}{ECHO}")
        if done.returncode != 0:
            return f"curl exited with {done.returncode}: {done.stderr.strip()}"
        return check_engine(done.stdout)

    def client(base: str, spec: Any) -> str | None:
        done = docker(
            "run", "--rm", "--network", current.network, image,
            "cookie-client", spec.capability, base,
        )
        if done.returncode == 0:
            return None
        return f"{done.stdout.strip()} {done.stderr.strip()}".strip()

    for protocol in ports:
        if protocol not in CLEARTEXT:
            continue
        spec = protocols[protocol]
        names = scenario_names(suite, [protocol])
        suite_base = f"{spec.scheme}://server:{ports[protocol]}"
        result(names[0], engine(spec, suite_base))
        if spec.capability not in capabilities:
            for name in names[1:]:
                log(f"PENDING {name}: whitetext does not implement {spec.description} yet")
            continue
        result(names[1], client(suite_base, spec))

        host = f"cookies-{protocol}"
        try:
            current.start_server(image, host, "cookie-server", spec.capability, str(PORT))
        except subprocess.CalledProcessError as error:
            for name in names[2:]:
                result(name, f"the cookie server did not start: {error}")
            continue
        base = f"{spec.scheme}://{host}:{PORT}"
        deadline = time.monotonic() + READY_TIMEOUT
        ready = curl(spec, base, f"{base}{ECHO}")
        while ready.returncode != 0 and time.monotonic() < deadline:
            time.sleep(1)
            ready = curl(spec, base, f"{base}{ECHO}")
        if ready.returncode != 0:
            for name in names[2:]:
                result(name, "the cookie server did not answer within "
                             f"{READY_TIMEOUT} s: {ready.stderr.strip()}")
            continue
        result(names[2], client(base, spec))
        result(names[3], engine(spec, base))
        done = curl(spec, base, "--cookie", CURL_COOKIE, f"{base}{ECHO}")
        if done.returncode != 0:
            result(names[4], f"curl exited with {done.returncode}: {done.stderr.strip()}")
        else:
            result(names[4], check_names(done.stdout))
    return failures
