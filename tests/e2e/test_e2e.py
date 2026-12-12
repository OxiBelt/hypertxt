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
                baseline = [s for s in scenarios if not s.needs_hypertxt]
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
                    self.assertIn(f"hypertxt-{spec.backend}:{e2e.HYPERTXT_PORT}", config)

    def test_websocket_scenarios(self) -> None:
        names = {s.name: s for s in e2e.scenarios("httpd")}
        proxied = names["curl -> httpd -> hypertxt (ws)"]
        self.assertEqual(proxied.capabilities, {"ws"})
        self.assertEqual(
            names["hypertxt -> httpd -> hypertxt (ws-h2c)"].capabilities,
            {"ws", "ws-h2c"},
        )
        # curl has no WebSocket over HTTP/2: hypertxt checks its own server.
        self.assertIn("hypertxt -> hypertxt (ws-h2c)", names)
        self.assertNotIn("curl -> hypertxt (ws-h2c)", names)


def binary_capabilities() -> set[str]:
    """The names in `CAPABILITIES` of the peer's source."""
    source = (e2e.ROOT / "crates" / "hypertxt-e2e" / "src" / "main.rs").read_text()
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
                client = "curl" if spec.curl_flags is not None else "hypertxt"
                self.assertTrue({("hypertxt", "peer"), (client, "hypertxt")} <= kinds)
            if spec.websocket:
                continue
            for extension in extensions.EXTENSIONS:
                with self.subTest(capability=name, extension=extension):
                    kinds = {
                        (scenario.client, scenario.server)
                        for suite in e2e.SUITES
                        for scenario in e2e.scenarios(suite)
                        if scenario.needs_hypertxt
                        and scenario.extension == extension
                        and e2e.PROTOCOLS[scenario.protocol].capability == name
                    }
                    expected = {
                        "webdav": {
                            ("hypertxt", "peer"), ("curl", "hypertxt"),
                            ("hypertxt", "hypertxt"),
                        },
                        "hints": {("curl", "hypertxt"), ("hypertxt", "hypertxt")},
                    }[extension]
                    if extension == "hints" and any(
                        p.capability == name and p.version in versions
                        for versions in extensions.SUITE_HINTS.values()
                        for p in e2e.PROTOCOLS.values()
                    ):
                        expected = expected | {("hypertxt", "peer")}
                    self.assertEqual(kinds, expected)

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

    def curl(self, protocol: str, port: int, path: str, host: str = "server"):
        self.calls.append(("curl", protocol, port, path, host))
        return 0, f"{e2e.BODY}\n1.1", ""

    def hypertxt_client(self, protocol: str, port: int, path: str, host: str = "server"):
        self.calls.append(("hypertxt", protocol, port, path, host))
        return 0, f"{e2e.BODY}\n1.1", ""

    def start_hypertxt_server(self, protocol: str) -> str:
        self.calls.append(("start", protocol))
        return f"hypertxt-{protocol}"


class RunScenarioTest(unittest.TestCase):
    def test_each_side_reaches_the_right_server(self) -> None:
        fake = FakeRun()
        suite = e2e.SUITES["httpd"]
        servers: dict[str, str | None] = {}
        for scenario in e2e.scenarios("httpd"):
            if scenario.protocol == "http1" and scenario.extension is None:
                e2e.run_scenario(fake, suite, scenario, servers)  # type: ignore[arg-type]
        port = e2e.HYPERTXT_PORT
        self.assertEqual(fake.calls, [
            ("curl", "http1", 8080, "/e2e.txt", "server"),
            ("hypertxt", "http1", 8080, "/e2e.txt", "server"),
            ("start", "http1"),
            ("curl", "http1", port, e2e.HYPERTXT_PATH, "hypertxt-http1"),
        ])
        self.assertEqual(servers, {"http1": "hypertxt-http1"})

    def test_websocket_scenarios_start_the_backend_and_pick_paths(self) -> None:
        fake = FakeRun()
        suite = e2e.SUITES["httpd"]
        servers: dict[str, str | None] = {}
        for scenario in e2e.scenarios("httpd"):
            if e2e.PROTOCOLS[scenario.protocol].websocket:
                e2e.run_scenario(fake, suite, scenario, servers)  # type: ignore[arg-type]
        port = e2e.HYPERTXT_PORT
        echo, greeting = e2e.WS_ECHO_PATH, e2e.WS_GREETING_PATH
        self.assertEqual(fake.calls, [
            ("start", "ws"),
            ("curl", "ws", 8082, greeting, "server"),
            ("hypertxt", "ws", 8082, echo, "server"),
            ("curl", "ws", port, greeting, "hypertxt-ws"),
            ("hypertxt", "ws-h2c", 8082, echo, "server"),
            ("start", "ws-h2c"),
            ("hypertxt", "ws-h2c", port, echo, "hypertxt-ws-h2c"),
        ])
        self.assertEqual(servers, {"ws": "hypertxt-ws", "ws-h2c": "hypertxt-ws-h2c"})

    def test_a_server_that_did_not_start_fails_each_scenario(self) -> None:
        class Broken(FakeRun):
            def start_hypertxt_server(self, protocol: str) -> str:
                self.calls.append(("start", protocol))
                raise RuntimeError("no answer")

        fake = Broken()
        suite = e2e.SUITES["nginx"]
        scenario = e2e.Scenario("s", "http1", "curl", "hypertxt")
        servers: dict[str, str | None] = {}
        for _ in range(2):
            with self.assertRaises(RuntimeError):
                e2e.run_scenario(fake, suite, scenario, servers)  # type: ignore[arg-type]
        self.assertEqual(fake.calls, [("start", "http1")])
        self.assertEqual(servers, {"http1": None})

    def test_check_output(self) -> None:
        scenario = e2e.Scenario("s", "http1", "hypertxt", "peer")
        self.assertIsNone(e2e.check_output(scenario, 0, f"{e2e.BODY}\n1.1", ""))
        self.assertIn("HTTP/2", e2e.check_output(scenario, 0, f"{e2e.BODY}\n2", ""))
        self.assertIn("other", e2e.check_output(scenario, 0, "other\n1.1", ""))
        failure = e2e.check_output(scenario, 1, "", "refused\n")
        self.assertEqual(failure, "hypertxt exited with 1: refused")


if __name__ == "__main__":
    unittest.main()
