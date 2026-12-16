"""Tests of the authentication scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import base64
import hashlib
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import security  # noqa: E402

PEER_SOURCE = e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "auth.rs"


def scenario(scheme: str = "basic", client: str = "curl", wrong: bool = False):
    return security.Scenario("x", "http1", client, "whitetext", scheme, wrong)


class OutputTest(unittest.TestCase):
    def test_parses_curl_and_whitetext(self) -> None:
        curl = security.parse_output("curl", "whitetext-e2e\n\n200\n1.1\n")
        self.assertEqual(curl, security.Outcome(200, "1.1", "whitetext-e2e\n", ""))
        whitetext = security.parse_output("whitetext", "401\n2\n")
        self.assertEqual(whitetext, security.Outcome(401, "2", "", None))
        self.assertIsNone(security.parse_output("curl", "body"))
        self.assertIsNone(security.parse_output("whitetext", "x\n2\n"))

    def test_checks(self) -> None:
        good = "whitetext-e2e\n\n200\n1.1\n"
        self.assertIsNone(security.check(scenario(), "1.1", 0, good, ""))
        self.assertIn("HTTP/2", security.check(scenario(), "2", 0, good, "") or "")
        self.assertIn("exited", security.check(scenario(), "1.1", 7, good, "x") or "")
        self.assertIn("body", security.check(
            scenario(), "1.1", 0, "other\n200\n1.1\n", "") or "")
        mutual = "\n401\n1.1\nMutual version=1, reason=initial"
        self.assertIsNone(security.check(scenario("mutual", wrong=True), "1.1", 0, mutual, ""))
        refused = 'denied\n401\n1.1\nBasic realm="whitetext-e2e"'
        self.assertIsNone(security.check(scenario(wrong=True), "1.1", 0, refused, ""))
        self.assertIn("status", security.check(scenario(), "1.1", 0, refused, "") or "")
        self.assertIn("challenge", security.check(
            scenario("bearer", wrong=True), "1.1", 0, refused, "") or "")
        self.assertIn("status", security.check(
            scenario(wrong=True), "1.1", 0, good, "") or "")
        # The whitetext client: no challenge to check.
        self.assertIsNone(security.check(
            scenario(client="whitetext", wrong=True), "2", 0, "401\n2\n", ""))
        self.assertIn("unexpected", security.check(
            scenario(client="whitetext"), "2", 0, "", "") or "")

    def test_curl_sends_each_scheme(self) -> None:
        basic = security.curl_arguments(scenario())
        self.assertEqual(basic[:3], ["--basic", "--user", "e2e-user:e2e-pencil"])
        bearer = security.curl_arguments(scenario("bearer", wrong=True))
        self.assertEqual(bearer[:2], ["--oauth2-bearer", security.WRONG])
        digest = security.curl_arguments(scenario("digest"))
        self.assertEqual(digest[:3], ["--digest", "--user", "e2e-user:e2e-pencil"])
        # No credentials for the schemes curl lacks, only the challenge.
        scram = security.curl_arguments(scenario("scram", wrong=True))
        self.assertEqual(scram[0], "--write-out")
        with self.assertRaises(ValueError):
            security.curl_arguments(scenario("mutual"))


class ScenarioTest(unittest.TestCase):
    def test_every_suite_runs_them(self) -> None:
        for suite, spec in e2e.SUITES.items():
            with self.subTest(suite=suite):
                found = security.scenarios(suite, list(spec.ports))
                names = [s.name for s in found]
                self.assertEqual(len(names), len(set(names)))
                self.assertIn(f"whitetext -> {suite} (http1, basic)", names)
                self.assertIn("curl -> whitetext (h2c, bearer, wrong secret)", names)
                self.assertTrue({s.protocol for s in found} <= set(security.CLEARTEXT))
                for scheme in security.SCHEMES:
                    for wrong in (False, True):
                        self.assertTrue(any(
                            s.scheme == scheme and s.wrong == wrong
                            and s.client == "whitetext" and s.server == "whitetext"
                            for s in found
                        ))
                for scheme in set(security.SCHEMES) - set(security.CURL_SCHEMES):
                    curl = [s for s in found if s.client == "curl" and s.scheme == scheme]
                    self.assertTrue(curl and all(s.wrong for s in curl))
                    self.assertIn(f"curl -> whitetext (http1, {scheme}, challenge)", names)
                peer = {s.scheme for s in found if s.server == "peer"}
                self.assertEqual(peer, set(security.SUITE_SCHEMES[suite]))

    def test_missing_capabilities_are_pending(self) -> None:
        lines: list[str] = []
        failures = security.run(
            object(), "httpd", e2e.SUITES["httpd"].ports, set(), e2e.PROTOCOLS,
            "image", lines.append,
        )
        self.assertEqual(failures, 0)
        names = security.scenarios("httpd", list(e2e.SUITES["httpd"].ports))
        self.assertEqual(len(lines), len(names))
        self.assertTrue(all(line.startswith("PENDING ") for line in lines))

    def test_constants_match_the_peer(self) -> None:
        source = PEER_SOURCE.read_text()
        self.assertEqual(security.BODY, e2e.BODY)
        for name, value in (
            ("REALM", security.REALM), ("USER", security.USER),
            ("PASSWORD", security.PASSWORD), ("TOKEN", security.TOKEN),
        ):
            self.assertIn(f'const {name}: &str = "{value}";', source)
        for scheme, path in security.PATHS.items():
            self.assertIn(f'"{scheme}" => Some(', source)
            self.assertIn(f'=> "{path}",', source)
        self.assertNotIn(security.WRONG, (security.PASSWORD, security.TOKEN))

    def test_peers_protect_their_paths(self) -> None:
        digest = base64.b64encode(hashlib.sha1(security.PASSWORD.encode()).digest())
        self.assertEqual(
            (e2e.PEER_DIR / "htpasswd").read_text(),
            f"{security.USER}:{{SHA}}{digest.decode()}\n",
        )
        nginx = (e2e.PEER_DIR / "nginx.conf").read_text()
        self.assertEqual(nginx.count("include /etc/nginx/whitetext-e2e-auth.conf;"), 3)
        auth = (e2e.PEER_DIR / "nginx-auth.conf").read_text()
        self.assertIn(f"location = {security.PATHS['basic']} {{", auth)
        self.assertIn(f'auth_basic "{security.REALM}";', auth)
        httpd = (e2e.PEER_DIR / "httpd.conf").read_text()
        self.assertIn(f'<Location "{security.PATHS["basic"]}">', httpd)
        self.assertIn(f'AuthName "{security.REALM}"', httpd)
        digest = hashlib.md5(
            f"{security.USER}:{security.REALM}:{security.PASSWORD}".encode()
        ).hexdigest()
        self.assertEqual(
            (e2e.PEER_DIR / "htdigest").read_text(),
            f"{security.USER}:{security.REALM}:{digest}\n",
        )
        self.assertIn(f'<Location "{security.PATHS["digest"]}">', httpd)
        self.assertIn("COPY htdigest", (e2e.PEER_DIR / "httpd.Dockerfile").read_text())
        for module in (
            "auth_basic", "authn_core", "authn_file", "authz_user", "auth_digest",
        ):
            self.assertRegex(httpd, re.compile(rf"^LoadModule {module}_module", re.M))
        for dockerfile in ("nginx.Dockerfile", "httpd.Dockerfile"):
            self.assertIn("COPY htpasswd", (e2e.PEER_DIR / dockerfile).read_text())


if __name__ == "__main__":
    unittest.main()
