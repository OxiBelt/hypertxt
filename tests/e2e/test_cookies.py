"""Tests of the cookie scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cookies  # noqa: E402
import e2e  # noqa: E402

PEER_SOURCE = e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "cookies.rs"
NGINX = e2e.ROOT / "tests" / "e2e" / "peer" / "nginx-cookies.conf"
HTTPD = e2e.ROOT / "tests" / "e2e" / "peer" / "httpd.conf"

SET_HEAD = "HTTP/1.1 200 OK\r\n" + "".join(
    f"Set-Cookie: {line}\r\n" for line in cookies.SET_COOKIES
) + "\r\nwhitetext-e2e\n"


class OutputTest(unittest.TestCase):
    def test_engine_output(self) -> None:
        echo = "HTTP/2 200\r\nx-echo-cookie: a=1; b=2\r\n\r\nwhitetext-e2e\n"
        self.assertIsNone(cookies.check_engine(SET_HEAD + echo))
        wrong = echo.replace("a=1; b=2", "a=1; b=2; s=3")
        self.assertIn("x-echo-cookie", cookies.check_engine(SET_HEAD + wrong) or "")
        missing = echo.replace("x-echo-cookie: a=1; b=2\r\n", "")
        self.assertIsNotNone(cookies.check_engine(SET_HEAD + missing))
        self.assertIn("statuses", cookies.check_engine(echo) or "")

    def test_names_output(self) -> None:
        output = (
            f"HTTP/1.1 200 OK\r\nX-Echo-Cookie: {cookies.CURL_COOKIE}\r\n"
            f"X-Cookie-Names: {cookies.CURL_NAMES}\r\n\r\nwhitetext-e2e\n"
        )
        self.assertIsNone(cookies.check_names(output))
        self.assertIsNotNone(cookies.check_names(output.replace(",,", ",")))

    def test_pairs_ignore_order(self) -> None:
        self.assertEqual(cookies.pairs("b=2; a=1"), cookies.pairs(" a=1;b=2 "))

    def test_scenario_names(self) -> None:
        names = cookies.scenario_names("nginx", ["http1", "h2", "h2c", "ws"])
        self.assertEqual(len(names), 10)
        self.assertTrue(all("(http1," in n or "(h2c," in n for n in names))


class PeerTest(unittest.TestCase):
    """The harness, the whitetext peer and the suites' servers agree."""

    def test_the_peer_uses_the_same_paths_and_fields(self) -> None:
        source = PEER_SOURCE.read_text(encoding="utf-8")
        for constant in (cookies.SET, cookies.ECHO, cookies.ECHO_FIELD, cookies.NAMES_FIELD):
            self.assertIn(f'"{constant}"', source)
        self.assertIn(f'const AFTER_SET: &str = "{cookies.AFTER_SET}";', source)

    def test_the_suites_set_the_same_cookies(self) -> None:
        nginx = re.findall(r'add_header Set-Cookie "([^"]*)"', NGINX.read_text())
        httpd = re.findall(r'Header always add Set-Cookie "([^"]*)"', HTTPD.read_text())
        for found in (nginx, httpd):
            self.assertEqual(found[: len(cookies.SET_COOKIES)], list(cookies.SET_COOKIES))

    def test_run_is_wired_into_the_harness(self) -> None:
        self.assertIn("cookies.run(", (e2e.ROOT / "tests" / "e2e" / "e2e.py").read_text())


if __name__ == "__main__":
    unittest.main()
