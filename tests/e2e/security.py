"""HTTP authentication scenarios of the Docker end-to-end matrix.

They run the authentication schemes of `whitetext-security` through the
Tokio client and server, for the cleartext protocols whitetext has:

- `curl -> <suite>` and `whitetext -> <suite>`: the schemes the suite's
  server has (`SUITE_SCHEMES`), on `PATHS` (`peer/nginx-auth.conf`,
  `peer/httpd.conf`). curl's runs check the peer's configuration. Apache
  httpd's `Digest` has only `MD5`, which the whitetext client answers
  there only (the whitetext server offers `SHA-256`); both servers send
  `rspauth`, which the whitetext client requires;
- `curl -> whitetext` and `whitetext -> whitetext`: every scheme of `SCHEMES`
  against `whitetext-e2e auth-server`, reachable as `auth-<protocol>` on
  `PORT`. curl has no SCRAM or Mutual: for those, it only checks the
  first challenge of a request without credentials.

Each runs with the right secret, which must get `BODY` with 200, and with
a wrong one, which must get 401 (with the scheme's challenge, which curl
prints). The whitetext client is `whitetext-e2e auth-client`, whose
authenticator answers the challenges itself: a request that it cannot
authenticate ends with the server's 401, not an error. The credentials
are test values on a Docker network of the run; `allow_insecure_http`
lets the client send them over `http`, which TLS will replace.

`e2e.py run` calls `run()` after the semantics scenarios.
"""

from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from typing import Any, Callable

# The body of a protected resource, the same as the plain scenarios'.
BODY = "whitetext-e2e\n"
# The realm, user, password and token of every server
# (crates/whitetext-e2e/src/auth.rs, peer/htpasswd, peer/htdigest).
REALM = "whitetext-e2e"
USER = "e2e-user"
PASSWORD = "e2e-pencil"
TOKEN = "e2e-token"
# The secret of the refused requests: a password or a token.
WRONG = "e2e-wrong"
# The port of the whitetext authentication server.
PORT = 8091
# Protocols over TLS wait for the TLS integration.
CLEARTEXT = ("http1", "h2c")
# How long the whitetext server may take to answer, in seconds.
READY_TIMEOUT = 60

SCHEMES = ("basic", "bearer", "digest", "scram", "mutual")
# The schemes curl can answer.
CURL_SCHEMES = ("basic", "bearer", "digest")
# The schemes each suite's server has.
SUITE_SCHEMES: dict[str, tuple[str, ...]] = {
    "nginx": ("basic",), "httpd": ("basic", "digest"),
}
# The path each scheme protects, on every server.
PATHS = {scheme: f"/auth/{scheme}" for scheme in SCHEMES}
# The auth-scheme of each scheme's challenge.
CHALLENGES = {
    "basic": "Basic", "bearer": "Bearer", "digest": "Digest",
    "scram": "SCRAM-SHA-256", "mutual": "Mutual",
}


@dataclass(frozen=True)
class Scenario:
    """One request of a client to a protected resource."""

    name: str
    protocol: str
    # "curl" or "whitetext".
    client: str
    # "peer" or "whitetext".
    server: str
    scheme: str
    # Whether the client has a wrong secret, or none, and must get 401.
    wrong: bool = False

    @property
    def status(self) -> int:
        return 401 if self.wrong else 200

    @property
    def secret(self) -> str:
        if self.wrong:
            return WRONG
        return TOKEN if self.scheme == "bearer" else PASSWORD


def scenarios(suite: str, protocols: list[str]) -> list[Scenario]:
    """The scenarios of a suite, in the order `run()` runs them: by
    protocol, the suite's server first."""
    result = []
    for protocol in protocols:
        if protocol not in CLEARTEXT:
            continue
        for server in ("peer", "whitetext"):
            schemes = SUITE_SCHEMES[suite] if server == "peer" else SCHEMES
            target = suite if server == "peer" else "whitetext"
            for scheme in schemes:
                for client in ("curl", "whitetext"):
                    for wrong in (False, True):
                        label = f"{scheme}, wrong secret" if wrong else scheme
                        if client == "curl" and scheme not in CURL_SCHEMES:
                            if not wrong:
                                continue
                            label = f"{scheme}, challenge"
                        result.append(Scenario(
                            f"{client} -> {target} ({protocol}, {label})",
                            protocol, client, server, scheme, wrong,
                        ))
    return result


def curl_arguments(scenario: Scenario) -> list[str]:
    """curl's arguments for a scenario, before the URL: the credentials,
    then the status, version and challenge after the body."""
    if scenario.scheme == "basic":
        credentials = ["--basic", "--user", f"{USER}:{scenario.secret}"]
    elif scenario.scheme == "bearer":
        credentials = ["--oauth2-bearer", scenario.secret]
    elif scenario.scheme == "digest":
        credentials = ["--digest", "--user", f"{USER}:{scenario.secret}"]
    elif scenario.scheme in SCHEMES and scenario.wrong:
        # No credentials: the first challenge only.
        credentials = []
    else:
        raise ValueError(f"curl has no scheme {scenario.scheme!r}")
    return [
        *credentials,
        "--write-out", "\n%{http_code}\n%{http_version}\n%header{www-authenticate}",
    ]


@dataclass(frozen=True)
class Outcome:
    status: int
    version: str
    body: str
    # The `WWW-Authenticate` field, as curl prints it; None for whitetext.
    challenge: str | None = None


def parse_output(client: str, output: str) -> Outcome | None:
    """The outcome of a client's output: curl's body, status, version and
    challenge (`curl_arguments`), or the status, version and body of
    `whitetext-e2e auth-client`; None if it has another shape."""
    if client == "curl":
        parts = output.rsplit("\n", 3)
        if len(parts) != 4:
            return None
        body, code, version, challenge = parts
    else:
        parts = output.split("\n", 2)
        if len(parts) != 3:
            return None
        code, version, body = parts
        challenge = None
    try:
        status = int(code)
    except ValueError:
        return None
    return Outcome(status, version, body, challenge)


def check(
    scenario: Scenario, version: str, status: int, output: str, errors: str
) -> str | None:
    """Check a client's result; the failure, or None."""
    if status != 0:
        return f"{scenario.client} exited with {status}: {errors.strip()}"
    outcome = parse_output(scenario.client, output)
    if outcome is None:
        return f"unexpected output {output!r}"
    if outcome.version != version:
        return f"HTTP/{outcome.version}, expected HTTP/{version}"
    if outcome.status != scenario.status:
        return f"status {outcome.status}, expected {scenario.status}: {outcome.body!r}"
    if not scenario.wrong and outcome.body != BODY:
        return f"body {outcome.body!r}, expected {BODY!r}"
    if scenario.wrong and outcome.challenge is not None:
        scheme = outcome.challenge.split(" ", 1)[0]
        if scheme.lower() != CHALLENGES[scenario.scheme].lower():
            return (f"WWW-Authenticate: {outcome.challenge!r}, expected a "
                    f"{CHALLENGES[scenario.scheme]} challenge")
    return None


def run(
    current: Any,
    suite: str,
    ports: dict[str, int],
    capabilities: set[str],
    protocols: dict[str, Any],
    image: str,
    log: Callable[[str], None],
) -> int:
    """Run the authentication scenarios of a suite; return the failures.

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

    for protocol in ports:
        if protocol not in CLEARTEXT:
            continue
        spec = protocols[protocol]
        own = scenarios(suite, [protocol])
        if spec.capability not in capabilities:
            for scenario in own:
                log(f"PENDING {scenario.name}: whitetext does not implement "
                    f"{spec.description} yet")
            continue
        host = f"auth-{protocol}"
        started = start(current, image, host, protocol, spec)
        for scenario in own:
            if scenario.server == "peer":
                base = f"{spec.scheme}://server:{ports[protocol]}"
            elif started is None:
                base = f"{spec.scheme}://{host}:{PORT}"
            else:
                result(scenario.name, started)
                continue
            url = base + PATHS[scenario.scheme]
            if scenario.client == "curl":
                done = current.curl_with(protocol, *curl_arguments(scenario), url)
            else:
                done = current.client(
                    image, "auth-client", spec.capability, scenario.scheme, url,
                    scenario.secret,
                )
            result(scenario.name, check(scenario, spec.version, *done))
    return failures


def start(current: Any, image: str, host: str, protocol: str, spec: Any) -> str | None:
    """Start the whitetext authentication server of `protocol` as `host`
    and wait until it answers; the failure, or None."""
    try:
        current.start_server(
            image, host, "auth-server", spec.capability, str(PORT), host,
        )
    except subprocess.CalledProcessError as error:
        return f"the authentication server did not start: {error}"
    url = f"{spec.scheme}://{host}:{PORT}{PATHS['basic']}"
    deadline = time.monotonic() + READY_TIMEOUT
    while True:
        status, _, errors = current.curl_with(protocol, url)
        if status == 0:
            return None
        if time.monotonic() > deadline:
            return (f"the authentication server did not answer within "
                    f"{READY_TIMEOUT} s: {errors.strip()}")
        time.sleep(1)
