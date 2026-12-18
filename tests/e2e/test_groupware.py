"""Tests of the groupware scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import ast
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import groupware  # noqa: E402
import security  # noqa: E402

PEER_SOURCE = e2e.ROOT / "crates" / "whitetext-e2e" / "src"
CLIENT_SOURCE = e2e.PEER_DIR / "groupware_client.py"


def scenario(kind: str = "caldav", client: str = "whitetext", server: str = "whitetext",
             protocol: str = "http1") -> groupware.Scenario:
    return groupware.Scenario("s", protocol, client, server, kind)


class ScenarioTest(unittest.TestCase):
    def test_scenarios(self) -> None:
        all_protocols = list(e2e.SUITES[groupware.SUITE].ports)
        scenarios = groupware.scenarios(all_protocols)
        names = [s.name for s in scenarios]
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(set(names).isdisjoint(groupware.SKIPPED))
        pairs = {(s.client, s.server, s.protocol, s.kind) for s in scenarios}
        for kind in groupware.KINDS:
            for protocol in groupware.CLEARTEXT:
                self.assertIn(("whitetext", "whitetext", protocol, kind), pairs)
            self.assertIn(("python", "whitetext", "http1", kind), pairs)
        for kind in ("caldav", "carddav"):
            self.assertIn(("whitetext", "radicale", "http1", kind), pairs)
            self.assertIn(("python", "radicale", "http1", kind), pairs)
        for s in scenarios:
            with self.subTest(scenario=s.name):
                self.assertIn(s.protocol, groupware.CLEARTEXT)
                if s.client == "python" or s.server == "radicale":
                    self.assertIn(s.protocol, groupware.THIRD_PARTY)
                self.assertFalse(s.server == "radicale" and s.kind == "scheduling")
                self.assertEqual(
                    s.name, f"{s.client} -> {s.server} ({s.protocol}, {s.kind})"
                )

    def test_the_groupware_suite_runs_both_protocols(self) -> None:
        self.assertIn(groupware.SUITE, e2e.SUITES)
        self.assertTrue(set(groupware.CLEARTEXT) <= set(e2e.SUITES[groupware.SUITE].ports))
        self.assertEqual(groupware.scenarios(["h2", "http1-tls"]), [])

    def test_capabilities(self) -> None:
        protocols = e2e.PROTOCOLS
        self.assertEqual(
            scenario("caldav", "python", "radicale").capabilities(protocols), set()
        )
        self.assertEqual(
            scenario("carddav", "python").capabilities(protocols),
            {"http/1.1", "carddav", "webdav-sync"},
        )
        self.assertEqual(
            scenario("scheduling", protocol="h2c").capabilities(protocols),
            {"h2c", "caldav", "caldav-scheduling"},
        )
        used = {name for features in groupware.KINDS.values() for name in features}
        self.assertEqual(used, set(groupware.FEATURES))
        self.assertEqual(e2e.unknown_capabilities(set(groupware.FEATURES)), set())
        self.assertEqual(e2e.unknown_capabilities({"caldav", "jmap"}), {"jmap"})

    def test_client_commands(self) -> None:
        protocols = e2e.PROTOCOLS
        base = "http://host:1/"
        self.assertEqual(
            groupware.client_command(scenario("carddav", "python", "radicale"), base, protocols),
            ["python", groupware.CLIENT_SCRIPT, "carddav", base,
             groupware.RADICALE_USER, groupware.RADICALE_PASSWORD],
        )
        self.assertEqual(
            groupware.client_command(scenario("scheduling", "python"), base, protocols),
            ["python", groupware.CLIENT_SCRIPT, "scheduling", base],
        )
        self.assertEqual(
            groupware.client_command(scenario("caldav", server="radicale"), base, protocols),
            ["caldav-client", "http/1.1", base, "radicale"],
        )
        self.assertEqual(
            groupware.client_command(
                scenario("scheduling", protocol="h2c"), base, protocols
            ),
            ["schedule-client", "h2c", base],
        )

    def test_check(self) -> None:
        steps = "\n".join(groupware.STEPS["carddav"]) + "\n"
        self.assertIsNone(groupware.check(scenario("carddav"), 0, steps, ""))
        partial = "principal\nhome\n"
        failure = groupware.check(scenario("carddav"), 1, partial, "x\nstep mkcol failed: 405")
        self.assertEqual(
            failure, "whitetext exited with 1 before step mkcol: step mkcol failed: 405"
        )
        self.assertIn("exit status 0", groupware.check(scenario("carddav"), 0, partial, "")
                      or "")
        self.assertIn("expected", groupware.check(scenario("caldav"), 0, steps, "") or "")
        self.assertIn("exited with 3", groupware.check(scenario("carddav"), 3, steps, "")
                      or "")


def rust_steps(source: str) -> list[str]:
    """The step names a Rust client passes, in order."""
    return re.findall(r'\.pass\("([a-z-]+)"\)', source)


class PeerTest(unittest.TestCase):
    def test_rust_clients_run_the_steps(self) -> None:
        groupware_rs = (PEER_SOURCE / "groupware.rs").read_text()
        discovery = rust_steps(groupware_rs)
        self.assertEqual(discovery, ["principal", "home"])
        for kind, module in (("caldav", "caldav"), ("carddav", "carddav")):
            with self.subTest(kind=kind):
                source = (PEER_SOURCE / f"{module}.rs").read_text()
                self.assertEqual(discovery + rust_steps(source), list(groupware.STEPS[kind]))
        source = (PEER_SOURCE / "schedule.rs").read_text()
        self.assertEqual(rust_steps(source), list(groupware.STEPS["scheduling"]))

    def test_python_client_runs_the_steps(self) -> None:
        tree = ast.parse(CLIENT_SOURCE.read_text())
        functions = {
            node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)
        }
        for kind in groupware.KINDS:
            with self.subTest(kind=kind):
                done = [
                    node.args[0].value
                    for node in ast.walk(functions[f"run_{kind}"])
                    if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "done"
                ]
                self.assertEqual(done, list(groupware.STEPS[kind]))

    def test_peer_names_the_features(self) -> None:
        source = (PEER_SOURCE / "main.rs").read_text()
        match = re.search(r"const FEATURES: &\[&str\] = &\[(.*?)\];", source, re.S)
        assert match is not None, "FEATURES not found"
        self.assertEqual(re.findall(r'"([^"]+)"', match.group(1)), list(groupware.FEATURES))
        for command in ("caldav-server", *groupware.COMMANDS.values()):
            self.assertIn(f'"{command}"', source)

    def test_addresses_and_credentials_agree(self) -> None:
        source = (PEER_SOURCE / "groupware.rs").read_text()
        client = CLIENT_SOURCE.read_text()
        for name in ("ALICE", "BOB", "BOB_HOME"):
            value = re.search(rf'const {name}: &str = "([^"]+)";', source)
            assert value is not None, name
            self.assertIn(f'{name} = "{value.group(1)}"', client)
        self.assertIn(f'RADICALE_USER: &str = "{groupware.RADICALE_USER}"', source)
        self.assertIn(f'RADICALE_PASSWORD: &str = "{groupware.RADICALE_PASSWORD}"', source)
        self.assertEqual(
            (groupware.RADICALE_USER, groupware.RADICALE_PASSWORD),
            (security.USER, security.PASSWORD),
        )
        htpasswd = (e2e.PEER_DIR / "radicale.htpasswd").read_text()
        self.assertEqual(htpasswd, f"{groupware.RADICALE_USER}:{groupware.RADICALE_PASSWORD}\n")

    def test_image(self) -> None:
        dockerfile = (e2e.PEER_DIR / groupware.DOCKERFILE).read_text()
        self.assertIn("--require-hashes --only-binary :all:", dockerfile)
        for name in ("groupware_client.py", "radicale.conf", "radicale.htpasswd"):
            self.assertIn(name, dockerfile)
        self.assertIn(
            (groupware.IMAGE, groupware.DOCKERFILE), e2e.peer_images(groupware.SUITE)
        )
        others = [s for s in e2e.SUITES if s != groupware.SUITE]
        for suite in others:
            self.assertNotIn(groupware.IMAGE, [tag for tag, _ in e2e.peer_images(suite)])
        config = (e2e.PEER_DIR / "radicale.conf").read_text()
        self.assertIn(f"hosts = 0.0.0.0:{groupware.RADICALE_PORT}\n", config)
        self.assertIn("filesystem_folder = /tmp/", config)

    def test_requirements_are_pinned_with_hashes(self) -> None:
        wanted = (e2e.PEER_DIR / "groupware-requirements.in").read_text()
        pinned = (e2e.PEER_DIR / "groupware-requirements.txt").read_text()
        requirements = re.findall(r"(?m)^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==(\S+)", pinned)
        self.assertTrue(requirements)
        for line in pinned.split("\n"):
            if re.match(r"^[A-Za-z0-9]", line):
                self.assertRegex(line, r"^[a-z0-9._-]+==\S+ \\$")
        blocks = re.split(r"(?m)^(?=[a-z0-9])", pinned)[1:]
        for block in blocks:
            self.assertIn("--hash=sha256:", block)
        versions = {name.lower(): version for name, version in requirements}
        for name, version in re.findall(r"(?m)^([a-z0-9._-]+)(?:\[[^\]]*\])?==(\S+)", wanted):
            self.assertEqual(versions.get(name), version, name)


class FakeRun:
    """Records the containers `groupware.run` starts and runs."""

    def __init__(self, answers: dict[str, tuple[int, str, str]] | None = None) -> None:
        self.calls: list[tuple] = []
        self.answers = answers or {}

    def start_server(self, image: str, alias: str, *args: str, options: tuple = ()) -> str:
        self.calls.append(("start", image, alias, *args))
        return alias

    def curl_with(self, protocol: str, *args: str):
        return 0, "", ""

    def client(self, image: str, *args: str):
        self.calls.append(("client", image, *args))
        kind = args[2] if image == groupware.IMAGE else next(
            kind for kind, command in groupware.COMMANDS.items() if command == args[0]
        )
        default = (0, "\n".join(groupware.STEPS[kind]), "")
        return self.answers.get(args[0], default)


class RunTest(unittest.TestCase):
    def run_suite(self, fake: FakeRun, capabilities: set[str]) -> tuple[int, list[str]]:
        logs: list[str] = []
        suite = groupware.SUITE
        failures = groupware.run(
            fake, suite, e2e.SUITES[suite].ports, capabilities, e2e.PROTOCOLS,
            "whitetext-e2e:amd64", logs.append,
        )
        return failures, logs

    def test_starts_each_server_once_and_passes(self) -> None:
        fake = FakeRun()
        capabilities = {"http/1.1", "h2c", *groupware.FEATURES}
        failures, logs = self.run_suite(fake, capabilities)
        self.assertEqual(failures, 0)
        starts = [call[2] for call in fake.calls if call[0] == "start"]
        self.assertEqual(starts, [
            "radicale", "groupware-python-http1", "groupware-whitetext-http1",
            "groupware-whitetext-h2c",
        ])
        passed = [line for line in logs if line.startswith("PASS ")]
        scenarios = groupware.scenarios(list(e2e.SUITES[groupware.SUITE].ports))
        self.assertEqual(passed, [f"PASS {s.name}" for s in scenarios])
        self.assertEqual(
            [line for line in logs if line.startswith("SKIP ")],
            [f"SKIP {name}: {reason}" for name, reason in groupware.SKIPPED.items()],
        )

    def test_pending_without_the_features(self) -> None:
        fake = FakeRun()
        failures, logs = self.run_suite(fake, {"http/1.1", "h2c"})
        self.assertEqual(failures, 0)
        self.assertEqual(
            [line for line in logs if line.startswith("PASS ")],
            ["PASS python -> radicale (http1, caldav)",
             "PASS python -> radicale (http1, carddav)"],
        )
        self.assertTrue(any(
            line.startswith("PENDING whitetext -> whitetext (h2c, scheduling)")
            for line in logs
        ))

    def test_other_suites_run_nothing(self) -> None:
        fake = FakeRun()
        other = next(s for s in e2e.SUITES if s != groupware.SUITE)
        failures = groupware.run(
            fake, other, e2e.SUITES[other].ports, set(groupware.FEATURES), e2e.PROTOCOLS,
            "image", lambda line: None,
        )
        self.assertEqual((failures, fake.calls), (0, []))

    def test_failures_are_counted(self) -> None:
        fake = FakeRun({"schedule-client": (1, "principal\n", "step schedule-urls failed")})
        failures, logs = self.run_suite(fake, {"http/1.1", "h2c", *groupware.FEATURES})
        self.assertEqual(failures, 2)
        self.assertIn(
            "FAIL whitetext -> whitetext (h2c, scheduling): whitetext exited with 1 "
            "before step schedule-urls: step schedule-urls failed",
            logs,
        )


if __name__ == "__main__":
    unittest.main()
