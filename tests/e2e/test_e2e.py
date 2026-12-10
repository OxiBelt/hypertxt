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


class CapabilitiesTest(unittest.TestCase):
    def test_binary_capabilities_are_harness_protocols(self) -> None:
        """`CAPABILITIES` in the peer only names protocols the harness knows."""
        source = (
            e2e.ROOT / "crates" / "hypertxt-e2e" / "src" / "main.rs"
        ).read_text()
        match = re.search(r"const CAPABILITIES: &\[&str\] = &\[(.*?)\];", source, re.S)
        self.assertIsNotNone(match)
        assert match is not None
        names = set(re.findall(r'"([^"]+)"', match.group(1)))
        known = {p.capability for p in e2e.PROTOCOLS.values() if p.capability}
        self.assertTrue(names <= known, names - known)


if __name__ == "__main__":
    unittest.main()
