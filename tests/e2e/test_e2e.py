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
                    {s.protocol for s in baseline}, set(e2e.SUITES[name].ports)
                )
                for scenario in scenarios:
                    if scenario.needs_hypertxt:
                        capability = e2e.PROTOCOLS[scenario.protocol].capability
                        self.assertIsNotNone(capability)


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
        """Every capability runs in at least one suite, both ways."""
        for name in binary_capabilities():
            with self.subTest(capability=name):
                kinds = {
                    (scenario.client, scenario.server)
                    for suite in e2e.SUITES
                    for scenario in e2e.scenarios(suite)
                    if scenario.needs_hypertxt
                    and scenario.method == "GET"
                    and e2e.PROTOCOLS[scenario.protocol].capability == name
                }
                self.assertEqual(kinds, {("hypertxt", "peer"), ("curl", "hypertxt")})

    def test_method_scenarios(self) -> None:
        """Every capability runs QUERY and the incremental POST against the
        hypertxt server, from curl and from hypertxt, and neither goes to a
        static peer server."""
        self.assertEqual(set(e2e.METHOD_LABELS), set(e2e.METHODS))
        self.assertEqual(set(e2e.METHOD_COMMANDS), set(e2e.METHODS))
        for name in binary_capabilities():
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
                        kinds, {("curl", "hypertxt"), ("hypertxt", "hypertxt")}
                    )
        for suite in e2e.SUITES:
            for scenario in e2e.scenarios(suite):
                self.assertIn(scenario.method, e2e.METHODS)
                if scenario.method != "GET":
                    self.assertEqual(scenario.server, "hypertxt")

    def test_peer_has_the_method_commands(self) -> None:
        """The peer has the client commands the method scenarios run."""
        source = (e2e.ROOT / "crates" / "hypertxt-e2e" / "src" / "main.rs").read_text()
        for command in e2e.METHOD_COMMANDS.values():
            self.assertIn(f'["{command}", protocol, url]', source)
        self.assertIn("Method::QUERY", source)
        self.assertIn("HeaderName::INCREMENTAL", source)

    def test_tls_and_cleartext_capabilities_differ(self) -> None:
        """A cleartext peer never enables the TLS scenarios."""
        tls = {p.capability for p in e2e.PROTOCOLS.values() if p.scheme == "https"}
        clear = {p.capability for p in e2e.PROTOCOLS.values() if p.scheme == "http"}
        self.assertEqual(tls & clear, set())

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
        self.calls.append(("curl", protocol, port, path, host, method))
        return 0, f"{e2e.BODY}\n1.1", ""

    def hypertxt_client(
        self, protocol: str, port: int, path: str, host: str = "server",
        method: str = "GET",
    ):
        self.calls.append(("hypertxt", protocol, port, path, host, method))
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
            if scenario.protocol == "http1":
                e2e.run_scenario(fake, suite, scenario, servers)  # type: ignore[arg-type]
        port = e2e.HYPERTXT_PORT
        path = e2e.HYPERTXT_PATH
        self.assertEqual(fake.calls, [
            ("curl", "http1", 8080, "/e2e.txt", "server", "GET"),
            ("hypertxt", "http1", 8080, "/e2e.txt", "server", "GET"),
            ("start", "http1"),
            ("curl", "http1", port, path, "hypertxt-http1", "GET"),
            ("curl", "http1", port, path, "hypertxt-http1", "QUERY"),
            ("hypertxt", "http1", port, path, "hypertxt-http1", "QUERY"),
            ("curl", "http1", port, path, "hypertxt-http1", "POST"),
            ("hypertxt", "http1", port, path, "hypertxt-http1", "POST"),
        ])
        self.assertEqual(servers, {"http1": "hypertxt-http1"})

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
