"""Groupware scenarios of the Docker end-to-end matrix: CalDAV (RFC 4791)
with scheduling (RFC 6638), CardDAV (RFC 6352) and collection
synchronization (RFC 6578).

Their peers are the groupware image (`peer/groupware.Dockerfile`): the
Python client `peer/groupware_client.py`, which uses the `caldav` library
(python-caldav), and Radicale, a CalDAV and CardDAV server. They are the
same on every suite, so they run in the jobs of one suite (`SUITE`), once
per architecture:

- `python -> radicale`: the Python client against Radicale, which checks
  the image and the client's steps (a baseline, like curl against the
  suites' servers);
- `python -> whitetext`: the Python client against `whitetext-e2e
  caldav-server`, which serves `FileSystem` with every groupware
  extension on and two calendar users (one of them the principal);
- `whitetext -> radicale`: `whitetext-e2e caldav-client` and
  `carddav-client`, the `DavClient` of whitetext, against Radicale, with
  `Basic` authentication;
- `whitetext -> whitetext`: those clients and `schedule-client` against
  `whitetext-e2e caldav-server`, over each cleartext protocol.

Every client runs the steps of `STEPS` for its kind (`caldav`, `carddav`
or `scheduling`) and prints the name of each that passed; a scenario
passes when all of them did, in order. The Python client and Radicale
speak HTTP/1.1 only (Radicale's h2c server fails, see
`peer/radicale.conf`), so only `whitetext -> whitetext` runs over `h2c`.
Radicale has no scheduling: those scenarios are skipped (`SKIPPED`).

`e2e.py run` calls `run()` after the authentication scenarios.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable

# The suite whose jobs run the groupware scenarios.
SUITE = "nginx"
# The image of the Python client and of Radicale.
DOCKERFILE = "groupware.Dockerfile"
IMAGE = "whitetext-e2e-peer:groupware"
# Where the image keeps the client script and Radicale's configuration.
CLIENT_SCRIPT = "/opt/whitetext-e2e/groupware_client.py"
RADICALE_CONFIG = "/opt/whitetext-e2e/radicale.conf"
RADICALE_HOST = "radicale"
RADICALE_PORT = 5232
# Radicale's user (peer/radicale.htpasswd): the test user and password
# of the authentication scenarios (security.py).
RADICALE_USER = "e2e-user"
RADICALE_PASSWORD = "e2e-pencil"
# The whitetext groupware server: its port and the tmpfs it serves.
PORT = 8092
ROOT = "/srv"
TMPFS = f"{ROOT}:uid=65532,gid=65532,mode=0700,size=16m"
# Protocols over TLS wait for the TLS integration; the Python client and
# Radicale speak HTTP/1.1 only.
CLEARTEXT = ("http1", "h2c")
THIRD_PARTY = ("http1",)
# How long a server may take to answer, in seconds.
READY_TIMEOUT = 60

# The extensions `whitetext-e2e capabilities` names after its protocols.
FEATURES = ("caldav", "carddav", "webdav-sync", "caldav-scheduling")
# The kinds of scenario and the features each needs on the whitetext side.
KINDS: dict[str, tuple[str, ...]] = {
    "caldav": ("caldav", "webdav-sync"),
    "carddav": ("carddav", "webdav-sync"),
    "scheduling": ("caldav", "caldav-scheduling"),
}
# The steps of each kind, in order, the same for every client
# (crates/whitetext-e2e/src/{caldav,carddav,schedule}.rs,
# peer/groupware_client.py).
STEPS: dict[str, tuple[str, ...]] = {
    "caldav": (
        "principal", "home", "mkcalendar", "put", "put-exists", "sync-initial", "get",
        "put-match", "put-stale", "calendar-query", "expand", "multiget", "free-busy",
        "delete-stale", "delete", "sync-incremental", "delete-calendar",
    ),
    "carddav": (
        "principal", "home", "mkcol", "put", "put-exists", "sync-initial", "get",
        "put-match", "put-stale", "addressbook-query", "multiget", "delete",
        "sync-incremental", "delete-addressbook",
    ),
    "scheduling": (
        "principal", "schedule-urls", "mkcalendar", "invite", "inbox", "attendee-copy",
        "reply", "reply-stale", "organizer-updated", "free-busy", "cancel",
    ),
}
# The `whitetext-e2e` client command of each kind.
COMMANDS = {
    "caldav": "caldav-client", "carddav": "carddav-client",
    "scheduling": "schedule-client",
}
# Scenarios that cannot run, with the reason, logged as SKIP.
SKIPPED: dict[str, str] = {
    "whitetext -> radicale (http1, scheduling)":
        "Radicale has no CalDAV scheduling (RFC 6638)",
    "python -> radicale (http1, scheduling)":
        "Radicale has no CalDAV scheduling (RFC 6638)",
}


@dataclass(frozen=True)
class Scenario:
    name: str
    protocol: str
    # "python" or "whitetext".
    client: str
    # "radicale" or "whitetext".
    server: str
    # One of KINDS.
    kind: str

    def capabilities(self, protocols: dict[str, Any]) -> set[str]:
        """The `whitetext-e2e` capabilities the scenario needs."""
        if "whitetext" not in (self.client, self.server):
            return set()
        return {protocols[self.protocol].capability, *KINDS[self.kind]}


def scenarios(protocols: list[str]) -> list[Scenario]:
    """The groupware scenarios of the suite's `protocols`, in the order
    `run()` runs them: the third-party pairs over HTTP/1.1 first, then
    `whitetext -> whitetext` over each cleartext protocol."""
    result = []
    for protocol in THIRD_PARTY:
        if protocol not in protocols:
            continue
        for client, server in (
            ("python", "radicale"), ("python", "whitetext"), ("whitetext", "radicale"),
        ):
            for kind in KINDS:
                name = f"{client} -> {server} ({protocol}, {kind})"
                if name not in SKIPPED:
                    result.append(Scenario(name, protocol, client, server, kind))
    for protocol in CLEARTEXT:
        if protocol not in protocols:
            continue
        for kind in KINDS:
            name = f"whitetext -> whitetext ({protocol}, {kind})"
            result.append(Scenario(name, protocol, "whitetext", "whitetext", kind))
    return result


def check(scenario: Scenario, status: int, output: str, errors: str) -> str | None:
    """The failure of a client's result, or None when every step passed."""
    passed = [line.strip() for line in output.splitlines() if line.strip()]
    expected = list(STEPS[scenario.kind])
    if status == 0 and passed == expected:
        return None
    if passed != expected[:len(passed)]:
        return f"steps {passed}, expected {expected}"
    missing = expected[len(passed)] if len(passed) < len(expected) else "none"
    reason = errors.strip().splitlines()[-1] if errors.strip() else f"exit status {status}"
    return f"{scenario.client} exited with {status} before step {missing}: {reason}"


class Servers:
    """The servers of the scenarios, started when the first needs them:
    Radicale, and a whitetext groupware server per client and protocol,
    so that the clients do not see each other's collections."""

    def __init__(self, current: Any, image: str, protocols: dict[str, Any]) -> None:
        self.current = current
        self.image = image
        self.protocols = protocols
        # Host by key, or None for a server that did not start.
        self.hosts: dict[str, str | None] = {}

    def base(self, scenario: Scenario) -> str:
        """The URL of the scenario's server; raises RuntimeError when it
        does not answer."""
        if scenario.server == "radicale":
            key, port = "radicale", RADICALE_PORT
        else:
            key, port = f"groupware-{scenario.client}-{scenario.protocol}", PORT
        if key not in self.hosts:
            self.hosts[key] = None
            self.hosts[key] = self.start(key, scenario.protocol)
        host = self.hosts[key]
        if host is None:
            raise RuntimeError(f"the server {key} did not start")
        return f"http://{host}:{port}/"

    def start(self, key: str, protocol: str) -> str:
        if key == "radicale":
            self.current.start_server(
                IMAGE, RADICALE_HOST, "python", "-m", "radicale", "--config",
                RADICALE_CONFIG,
            )
            # Any answer will do: Radicale asks for credentials.
            wait(self.current, "http1", f"http://{RADICALE_HOST}:{RADICALE_PORT}/", ())
            return RADICALE_HOST
        capability = self.protocols[protocol].capability
        self.current.start_server(
            self.image, key, "caldav-server", capability, str(PORT), ROOT,
            options=("--tmpfs", TMPFS),
        )
        wait(self.current, protocol, f"http://{key}:{PORT}/", ("--fail",))
        return key


def wait(
    current: Any, protocol: str, url: str, flags: tuple[str, ...],
    timeout: float = READY_TIMEOUT, sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Waits until curl gets an answer from `url`."""
    deadline = time.monotonic() + timeout
    while True:
        status, _, errors = current.curl_with(protocol, *flags, "--output", "/dev/null", url)
        if status == 0:
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"{url} did not answer within {timeout:.0f} s: {errors}")
        sleep(1)


def client_command(scenario: Scenario, base: str, protocols: dict[str, Any]) -> list[str]:
    """The arguments of the client's container, after its image."""
    if scenario.client == "python":
        command = ["python", CLIENT_SCRIPT, scenario.kind, base]
        if scenario.server == "radicale":
            command += [RADICALE_USER, RADICALE_PASSWORD]
        return command
    command = [COMMANDS[scenario.kind], protocols[scenario.protocol].capability, base]
    if scenario.kind != "scheduling":
        command.append(scenario.server)
    return command


def run(
    current: Any,
    suite: str,
    ports: dict[str, int],
    capabilities: set[str],
    protocols: dict[str, Any],
    image: str,
    log: Callable[[str], None],
) -> int:
    """Run the groupware scenarios if `suite` is `SUITE`; return the
    failures.

    `current` is the run (`e2e.Run`), `protocols` the harness's protocol
    table and `image` the `whitetext-e2e` image.
    """
    if suite != SUITE:
        return 0
    failures = 0
    servers = Servers(current, image, protocols)
    for name, reason in SKIPPED.items():
        log(f"SKIP {name}: {reason}")
    for scenario in scenarios(list(ports)):
        missing = scenario.capabilities(protocols) - capabilities
        if missing:
            log(f"PENDING {scenario.name}: whitetext does not implement "
                f"{', '.join(sorted(missing))} yet")
            continue
        try:
            base = servers.base(scenario)
            client = IMAGE if scenario.client == "python" else image
            status, output, errors = current.client(
                client, *client_command(scenario, base, protocols)
            )
        except RuntimeError as error:
            status, output, errors = -1, "", str(error)
        failure = check(scenario, status, output, errors)
        if failure is None:
            log(f"PASS {scenario.name}")
        else:
            log(f"FAIL {scenario.name}: {failure}")
            failures += 1
    return failures
