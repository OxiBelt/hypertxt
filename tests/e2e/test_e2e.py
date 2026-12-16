"""Tests of the end-to-end harness that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import extensions  # noqa: E402


class MatrixTest(unittest.TestCase):
    def test_matrix_covers_every_arch_and_suite(self) -> None:
        include = e2e.matrix()["include"]
        pairs = {(job["arch"], job["suite"]) for job in include}
        self.assertEqual(len(pairs), len(include))
        self.assertEqual(pairs, {(a, s) for a in e2e.ARCHES for s in e2e.SUITES})
        for job in include:
            self.assertEqual(
                set(job), {"arch", "runner", "rust_target", "suite", "description"}
            )

    def test_matrix_command_prints_json(self) -> None:
        output = subprocess.run(
            [sys.executable, "-B", str(e2e.E2E_DIR / "e2e.py"), "matrix"],
            check=True, capture_output=True, text=True,
        ).stdout
        self.assertEqual(json.loads(output), e2e.matrix())

    def test_runners_are_known_to_actionlint(self) -> None:
        config = (e2e.ROOT / ".github" / "actionlint.yaml").read_text()
        for arch in e2e.ARCHES.values():
            if arch.runner.startswith("ubuntu-26.04"):
                self.assertIn(f"- {arch.runner}\n", config)


class SuiteTest(unittest.TestCase):
    def test_suites_use_known_protocols_and_dockerfiles(self) -> None:
        for name, suite in e2e.SUITES.items():
            with self.subTest(suite=name):
                self.assertTrue(set(suite.ports) <= set(e2e.PROTOCOLS))
                self.assertTrue((e2e.PEER_DIR / suite.dockerfile).is_file())
                self.assertTrue(suite.path.startswith("/"))

    def test_peer_base_images_are_pinned_by_digest(self) -> None:
        for dockerfile in e2e.PEER_DIR.glob("*.Dockerfile"):
            with self.subTest(dockerfile=dockerfile.name):
                lines = [
                    line for line in dockerfile.read_text().splitlines()
                    if line.startswith("FROM ")
                ]
                self.assertEqual(len(lines), 1)
                self.assertRegex(lines[0], r"^FROM \S+:\S+@sha256:[0-9a-f]{64}$")

    def test_scenarios(self) -> None:
        for name in e2e.SUITES:
            with self.subTest(suite=name):
                scenarios = e2e.scenarios(name)
                names = [scenario.name for scenario in scenarios]
                self.assertEqual(len(names), len(set(names)))
                baseline = [s for s in scenarios if not s.needs_whitetext]
                self.assertEqual(
                    {s.protocol for s in baseline},
                    {p for p in e2e.SUITES[name].ports if not e2e.PROTOCOLS[p].backend},
                )
                known = {p.capability for p in e2e.PROTOCOLS.values()}
                for scenario in scenarios:
                    self.assertTrue(scenario.capabilities <= known)
                    if scenario.client == "curl":
                        spec = e2e.PROTOCOLS[scenario.protocol]
                        self.assertIsNotNone(spec.curl_flags)

    def test_proxies_reach_their_backend(self) -> None:
        """A suite's server proxies each WebSocket port to its backend."""
        configs = {"nginx": "nginx.conf", "httpd": "httpd.conf"}
        self.assertEqual(set(configs), set(e2e.SUITES))
        for name, suite in e2e.SUITES.items():
            config = (e2e.PEER_DIR / configs[name]).read_text()
            for protocol, port in suite.ports.items():
                spec = e2e.PROTOCOLS[protocol]
                if spec.backend is None:
                    continue
                with self.subTest(suite=name, protocol=protocol):
                    self.assertTrue(spec.websocket)
                    self.assertRegex(config, rf"(?m)^\s*(listen|Listen) {port}\b")
                    self.assertIn(f"whitetext-{spec.backend}:{e2e.WHITETEXT_PORT}", config)

    def test_websocket_scenarios(self) -> None:
        names = {s.name: s for s in e2e.scenarios("httpd")}
        proxied = names["curl -> httpd -> whitetext (ws)"]
        self.assertEqual(proxied.capabilities, {"ws"})
        self.assertEqual(
            names["whitetext -> httpd -> whitetext (ws-h2c)"].capabilities,
            {"ws", "ws-h2c"},
        )
        # curl has no WebSocket over HTTP/2: whitetext checks its own server.
        self.assertIn("whitetext -> whitetext (ws-h2c)", names)
        self.assertNotIn("curl -> whitetext (ws-h2c)", names)


def binary_capabilities() -> set[str]:
    """The names in `CAPABILITIES` of the peer's source."""
    source = (e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "main.rs").read_text()
    match = re.search(r"const CAPABILITIES: &\[&str\] = &\[(.*?)\];", source, re.S)
    assert match is not None, "CAPABILITIES not found"
    return set(re.findall(r'"([^"]+)"', match.group(1)))


class CapabilitiesTest(unittest.TestCase):
    def test_binary_capabilities_are_harness_protocols(self) -> None:
        """`CAPABILITIES` in the peer only names protocols the harness knows."""
        names = binary_capabilities()
        self.assertEqual(e2e.unknown_capabilities(names), set())

    def test_binary_capabilities_have_scenarios(self) -> None:
        """Every capability runs in at least one suite, both ways, plainly
        and for each extension."""
        for name in binary_capabilities():
            with self.subTest(capability=name):
                protocols = [
                    key for key, spec in e2e.PROTOCOLS.items() if spec.capability == name
                ]
                self.assertEqual(len(protocols), 1)
                spec = e2e.PROTOCOLS[protocols[0]]
                kinds = {
                    (scenario.client, scenario.server)
                    for suite in e2e.SUITES
                    for scenario in e2e.scenarios(suite)
                    if scenario.protocol == protocols[0] and scenario.extension is None
                }
                client = "curl" if spec.curl_flags is not None else "whitetext"
                self.assertTrue({("whitetext", "peer"), (client, "whitetext")} <= kinds)
            if spec.websocket:
                continue
            for extension in extensions.EXTENSIONS:
                with self.subTest(capability=name, extension=extension):
                    kinds = {
                        (scenario.client, scenario.server)
                        for suite in e2e.SUITES
                        for scenario in e2e.scenarios(suite)
                        if scenario.needs_whitetext
                        and scenario.extension == extension
                        and e2e.PROTOCOLS[scenario.protocol].capability == name
                    }
                    expected = {
                        "webdav": {
                            ("whitetext", "peer"), ("curl", "whitetext"),
                            ("whitetext", "whitetext"),
                        },
                        "hints": {("curl", "whitetext"), ("whitetext", "whitetext")},
                    }[extension]
                    if extension == "hints" and any(
                        p.capability == name and p.version in versions
                        for versions in extensions.SUITE_HINTS.values()
                        for p in e2e.PROTOCOLS.values()
                    ):
                        expected = expected | {("whitetext", "peer")}
                    self.assertEqual(kinds, expected)

    def test_method_scenarios(self) -> None:
        """Every capability but the WebSocket ones runs QUERY and the
        incremental POST against the whitetext server, from curl and from
        whitetext, and neither goes to a static peer server."""
        self.assertEqual(set(e2e.METHOD_LABELS), set(e2e.METHODS))
        self.assertEqual(set(e2e.METHOD_COMMANDS), set(e2e.METHODS))
        for name in binary_capabilities():
            protocols = [p for p in e2e.PROTOCOLS.values() if p.capability == name]
            if any(p.websocket for p in protocols):
                continue
            for method in e2e.METHODS[1:]:
                with self.subTest(capability=name, method=method):
                    kinds = {
                        (scenario.client, scenario.server)
                        for suite in e2e.SUITES
                        for scenario in e2e.scenarios(suite)
                        if scenario.method == method
                        and e2e.PROTOCOLS[scenario.protocol].capability == name
                    }
                    self.assertEqual(
                        kinds, {("curl", "whitetext"), ("whitetext", "whitetext")}
                    )
        for suite in e2e.SUITES:
            for scenario in e2e.scenarios(suite):
                self.assertIn(scenario.method, e2e.METHODS)
                if scenario.method != "GET":
                    self.assertEqual(scenario.server, "whitetext")

    def test_peer_has_the_method_commands(self) -> None:
        """The peer has the client commands the method scenarios run."""
        source = (e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "main.rs").read_text()
        for command in e2e.METHOD_COMMANDS.values():
            self.assertIn(f'["{command}", protocol, url]', source)
        self.assertIn("Method::QUERY", source)
        self.assertIn("HeaderName::INCREMENTAL", source)

    def test_tls_and_cleartext_capabilities_differ(self) -> None:
        """A cleartext peer never enables the TLS scenarios."""
        tls = {p.capability for p in e2e.PROTOCOLS.values() if p.scheme in ("https", "wss")}
        clear = {p.capability for p in e2e.PROTOCOLS.values() if p.scheme in ("http", "ws")}
        self.assertEqual(tls & clear, set())
        self.assertEqual({p.scheme for p in e2e.PROTOCOLS.values()}, {"http", "https", "ws"})

    def test_unknown_capabilities(self) -> None:
        self.assertEqual(e2e.unknown_capabilities({"http/1.1", "h2c"}), set())
        self.assertEqual(e2e.unknown_capabilities({"http/1.1", "spdy"}), {"spdy"})


class FakeRun:
    """Records the calls `run_scenario` makes instead of running Docker."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def curl(
        self, protocol: str, port: int, path: str, host: str = "server",
        method: str = "GET",
    ):
        call = ("curl", protocol, port, path, host)
        self.calls.append(call if method == "GET" else (*call, method))
        return 0, f"{e2e.BODY}\n1.1", ""

    def whitetext_client(
        self, protocol: str, port: int, path: str, host: str = "server",
        method: str = "GET",
    ):
        call = ("whitetext", protocol, port, path, host)
        self.calls.append(call if method == "GET" else (*call, method))
        return 0, f"{e2e.BODY}\n1.1", ""

    def curl_fields(self, protocol: str, port: int, host: str):
        self.calls.append(("curl fields", protocol, port, host))
        return 0, "", ""

    def whitetext_fields(self, protocol: str, port: int):
        self.calls.append(("whitetext fields", protocol, port))
        return 0, f"{e2e.FIELDS_SUMMARY}{e2e.BODY}\n1.1", ""

    def start_whitetext_server(self, protocol: str) -> str:
        self.calls.append(("start", protocol))
        return f"whitetext-{protocol}"


class RunScenarioTest(unittest.TestCase):
    def test_each_side_reaches_the_right_server(self) -> None:
        fake = FakeRun()
        suite = e2e.SUITES["httpd"]
        servers: dict[str, str | None] = {}
        for scenario in e2e.scenarios("httpd"):
            if scenario.protocol == "http1" and scenario.extension is None:
                e2e.run_scenario(fake, suite, scenario, servers)  # type: ignore[arg-type]
        port = e2e.WHITETEXT_PORT
        self.assertEqual(fake.calls, [
            ("curl", "http1", 8080, "/e2e.txt", "server"),
            ("whitetext", "http1", 8080, "/e2e.txt", "server"),
            ("start", "http1"),
            ("curl", "http1", port, e2e.WHITETEXT_PATH, "whitetext-http1"),
            ("curl fields", "http1", 8080, "server"),
            ("whitetext fields", "http1", 8080),
            ("curl fields", "http1", port, "whitetext-http1"),
            ("curl", "http1", port, e2e.WHITETEXT_PATH, "whitetext-http1", "QUERY"),
            ("whitetext", "http1", port, e2e.WHITETEXT_PATH, "whitetext-http1", "QUERY"),
            ("curl", "http1", port, e2e.WHITETEXT_PATH, "whitetext-http1", "POST"),
            ("whitetext", "http1", port, e2e.WHITETEXT_PATH, "whitetext-http1", "POST"),
        ])
        self.assertEqual(servers, {"http1": "whitetext-http1"})

    def test_websocket_scenarios_start_the_backend_and_pick_paths(self) -> None:
        fake = FakeRun()
        suite = e2e.SUITES["httpd"]
        servers: dict[str, str | None] = {}
        for scenario in e2e.scenarios("httpd"):
            if e2e.PROTOCOLS[scenario.protocol].websocket:
                e2e.run_scenario(fake, suite, scenario, servers)  # type: ignore[arg-type]
        port = e2e.WHITETEXT_PORT
        echo, greeting = e2e.WS_ECHO_PATH, e2e.WS_GREETING_PATH
        self.assertEqual(fake.calls, [
            ("start", "ws"),
            ("curl", "ws", 8082, greeting, "server"),
            ("whitetext", "ws", 8082, echo, "server"),
            ("curl", "ws", port, greeting, "whitetext-ws"),
            ("whitetext", "ws-h2c", 8082, echo, "server"),
            ("start", "ws-h2c"),
            ("whitetext", "ws-h2c", port, echo, "whitetext-ws-h2c"),
        ])
        self.assertEqual(servers, {"ws": "whitetext-ws", "ws-h2c": "whitetext-ws-h2c"})

    def test_a_server_that_did_not_start_fails_each_scenario(self) -> None:
        class Broken(FakeRun):
            def start_whitetext_server(self, protocol: str) -> str:
                self.calls.append(("start", protocol))
                raise RuntimeError("no answer")

        fake = Broken()
        suite = e2e.SUITES["nginx"]
        scenario = e2e.Scenario("s", "http1", "curl", "whitetext")
        servers: dict[str, str | None] = {}
        for _ in range(2):
            with self.assertRaises(RuntimeError):
                e2e.run_scenario(fake, suite, scenario, servers)  # type: ignore[arg-type]
        self.assertEqual(fake.calls, [("start", "http1")])
        self.assertEqual(servers, {"http1": None})

    def test_check_output(self) -> None:
        scenario = e2e.Scenario("s", "http1", "whitetext", "peer")
        self.assertIsNone(e2e.check_output(scenario, 0, f"{e2e.BODY}\n1.1", ""))
        self.assertIn("HTTP/2", e2e.check_output(scenario, 0, f"{e2e.BODY}\n2", ""))
        self.assertIn("other", e2e.check_output(scenario, 0, "other\n1.1", ""))
        failure = e2e.check_output(scenario, 1, "", "refused\n")
        self.assertEqual(failure, "whitetext exited with 1: refused")

    def test_websocket_extension_offers_are_declined(self) -> None:
        """curl's WebSocket output starts with the response head, which
        must name no extension (RFC 7692 §5)."""
        curl = e2e.Scenario("s", "ws", "curl", "whitetext")
        head = "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n"
        self.assertIsNone(
            e2e.check_output(curl, 0, f"{head}\r\n{e2e.BODY}\n1.1", "")
        )
        named = f"{head}Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
        failure = e2e.check_output(curl, 0, f"{named}{e2e.BODY}\n1.1", "")
        self.assertIn("expected no extension", failure)
        self.assertIn("HTTP/2", e2e.check_output(curl, 0, f"{head}\r\n{e2e.BODY}\n2", ""))
        self.assertIn("exited", e2e.check_output(curl, 7, "", "refused"))
        # The whitetext client prints no head.
        client = e2e.Scenario("s", "ws", "whitetext", "peer")
        self.assertIsNone(e2e.check_output(client, 0, f"{e2e.BODY}\n1.1", ""))

    def test_the_websocket_echo_path_is_well_known(self) -> None:
        """RFC 8307: `/.well-known/` and one name."""
        prefix = "/.well-known/"
        self.assertTrue(e2e.WS_ECHO_PATH.startswith(prefix))
        name = e2e.WS_ECHO_PATH[len(prefix):]
        self.assertTrue(name and "/" not in name and name not in (".", ".."))


class FieldsTest(unittest.TestCase):
    def test_peers_send_the_fields(self) -> None:
        """The suites' configurations send `FIELDS` as they are."""
        nginx = (e2e.PEER_DIR / "nginx-fields.conf").read_text()
        httpd = (e2e.PEER_DIR / "httpd.conf").read_text()
        for name, value in e2e.FIELDS.items():
            with self.subTest(field=name):
                # Field names are case-insensitive; values are not.
                quoted = value.replace('"', '\\"')
                nginx_lines = [
                    line.strip().split(" ", 2)
                    for line in nginx.splitlines()
                    if line.strip().startswith("add_header ")
                ]
                self.assertIn(
                    ["add_header", name, f'"{quoted}" always;'],
                    [[k, n.lower(), v] for k, n, v in nginx_lines],
                )
                httpd_lines = [
                    line.strip().split(" ", 4)
                    for line in httpd.splitlines()
                    if line.strip().startswith("Header always set ")
                ]
                self.assertIn(
                    f'"{quoted.replace("%", "%%")}"',
                    [v for *_, n, v in httpd_lines if n.lower() == name],
                )
        self.assertEqual(len(nginx_lines), len(e2e.FIELDS))
        self.assertEqual(len(httpd_lines), len(e2e.FIELDS))

    def test_every_suite_runs_the_fields_both_ways(self) -> None:
        """curl reads the peer's fields for every port; whitetext reads
        them and serves them for every protocol it can run."""
        for suite in e2e.SUITES:
            with self.subTest(suite=suite):
                kinds = {
                    (s.client, s.server, s.protocol)
                    for s in e2e.scenarios(suite) if s.fields
                }
                # WebSocket ports are proxies to a WebSocket backend.
                ports = [
                    p for p in e2e.SUITES[suite].ports
                    if not e2e.PROTOCOLS[p].websocket
                ]
                self.assertEqual(kinds, {
                    ("curl", "peer", protocol) for protocol in ports
                } | {
                    (client, server, protocol)
                    for client, server in (("whitetext", "peer"), ("curl", "whitetext"))
                    for protocol in ports
                    if e2e.PROTOCOLS[protocol].capability is not None
                })

    def test_check_fields_output(self) -> None:
        whitetext = e2e.Scenario("s", "h2c", "whitetext", "peer", True)
        read = f"{e2e.FIELDS_SUMMARY}{e2e.BODY}\n2"
        self.assertIsNone(e2e.check_fields_output(whitetext, 0, read, ""))
        self.assertIn("expected", e2e.check_fields_output(whitetext, 0, "link\n", ""))
        self.assertIn("HTTP/2", e2e.check_fields_output(
            whitetext, 0, f"{e2e.FIELDS_SUMMARY}{e2e.BODY}\n1.1", ""
        ))
        self.assertIn("HTTP/2", e2e.check_fields_output(
            whitetext, 0, e2e.FIELDS_SUMMARY, ""
        ))
        self.assertIn("exited", e2e.check_fields_output(whitetext, 1, "", "no"))

        curl = e2e.Scenario("s", "h2c", "curl", "whitetext", True)
        headers = {name: [value] for name, value in e2e.FIELDS.items()}
        # As curl writes it, one field per line.
        output = f"{e2e.BODY}\n2\n{json.dumps(headers, indent=0)}"
        self.assertIsNone(e2e.check_fields_output(curl, 0, output, ""))
        self.assertIsNone(e2e.check_output(curl, 0, output, ""))
        headers["deprecation"] = ["@0"]
        output = f"{e2e.BODY}\n2\n{json.dumps(headers)}"
        self.assertIn("deprecation", e2e.check_fields_output(curl, 0, output, ""))
        self.assertIn("HTTP/1.1", e2e.check_fields_output(
            curl, 0, f"{e2e.BODY}\n1.1\n{{}}", ""
        ))
        self.assertIn("header JSON", e2e.check_fields_output(
            curl, 0, f"{e2e.BODY}\n2\n{{not json", ""
        ))


if __name__ == "__main__":
    unittest.main()
