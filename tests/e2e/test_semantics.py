"""Tests of the semantics scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import re
import sys
import unittest
from email.utils import formatdate
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import semantics  # noqa: E402

PEER_SOURCE = e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "semantics.rs"


class CurlOutputTest(unittest.TestCase):
    def test_parses_status_fields_and_body(self) -> None:
        output = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/13\r\n\r\nhype\n206 0"
        response = semantics.parse_curl(output)
        assert response is not None
        self.assertEqual(response.status, 206)
        self.assertEqual(response.fields["content-range"], ["bytes 0-3/13"])
        self.assertEqual(response.body, "hype")

    def test_skips_the_heads_of_redirects(self) -> None:
        output = (
            "HTTP/1.1 301 Moved Permanently\r\nLocation: /e2e.txt\r\n\r\n"
            "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nwhitetext-e2e\n\n200 1"
        )
        response = semantics.parse_curl(output)
        assert response is not None
        self.assertEqual(response.status, 200)
        self.assertEqual(response.redirects, 1)
        self.assertEqual(response.body, semantics.BODY)
        self.assertNotIn("location", response.fields)

    def test_a_304_has_no_body(self) -> None:
        response = semantics.parse_curl("HTTP/2 304\r\netag: \"e2e-1\"\r\n\r\n\n304 0")
        assert response is not None
        self.assertEqual((response.status, response.body), (304, ""))

    def test_other_output_is_refused(self) -> None:
        self.assertIsNone(semantics.parse_curl(""))
        self.assertIsNone(semantics.parse_curl("HTTP/1.1 200 OK\r\n\r\nbody"))
        self.assertIsNone(semantics.parse_curl("HTTP/1.1 200 OK\r\n\r\nbody\n200"))

    def test_a_multipart_body_is_kept_whole(self) -> None:
        body = "--b\r\ncontent-range: bytes 0-1/13\r\n\r\nhy\r\n--b--"
        response = semantics.parse_curl(f"HTTP/2 206\r\nx: y\r\n\r\n{body}\n206 0")
        assert response is not None
        self.assertEqual(response.body, body)

    def test_checks(self) -> None:
        check = semantics.CurlCheck(
            "x", "/", (), 200, "ok", (("content-type", "text/plain"),)
        )
        good = semantics.Response(200, {"content-type": ["text/plain; charset=utf-8"]}, "ok")
        self.assertIsNone(semantics.check_curl(check, good))
        self.assertIn("status", semantics.check_curl(
            check, semantics.Response(404, good.fields, "ok")) or "")
        self.assertIn("body", semantics.check_curl(
            check, semantics.Response(200, good.fields, "no")) or "")
        self.assertIn("content-type", semantics.check_curl(
            check, semantics.Response(200, {}, "ok")) or "")
        self.assertIsNotNone(semantics.check_curl(check, None))

    def test_token_absent_contains_and_redirect_checks(self) -> None:
        check = semantics.CurlCheck(
            "x", "/", (), 200, None, tokens=(("vary", "accept"),),
            absent=("transfer-encoding",), contains=("ok",), redirects=1,
        )
        good = semantics.Response(200, {"vary": ["Accept-Language, Accept"]}, "ok", 1)
        self.assertIsNone(semantics.check_curl(check, good))
        # A prefix of another token is not the token.
        self.assertIn("token", semantics.check_curl(check, semantics.Response(
            200, {"vary": ["Accept-Language"]}, "ok", 1)) or "")
        self.assertIn("unexpected", semantics.check_curl(check, semantics.Response(
            200, {**good.fields, "transfer-encoding": ["chunked"]}, "ok", 1)) or "")
        self.assertIn("lacks", semantics.check_curl(check, semantics.Response(
            200, good.fields, "no", 1)) or "")
        self.assertIn("redirect", semantics.check_curl(check, semantics.Response(
            200, good.fields, "ok", 0)) or "")


class ScenarioTest(unittest.TestCase):
    def test_missing_capabilities_are_pending(self) -> None:
        lines: list[str] = []
        with mock.patch.object(semantics, "docker") as docker:
            failures = semantics.run(
                object(), "nginx", e2e.SUITES["nginx"].ports, set(), e2e.PROTOCOLS,
                "image", "curl", lines.append,
            )
        docker.assert_not_called()
        self.assertEqual(failures, 0)
        names = semantics.scenario_names("nginx", list(e2e.SUITES["nginx"].ports))
        self.assertEqual(len(lines), len(names))
        self.assertTrue(all(line.startswith("PENDING ") for line in lines))

    def test_checks_have_unique_names_and_cleartext_protocols(self) -> None:
        names = [check.name for check in semantics.CURL_CHECKS]
        self.assertEqual(len(names), len(set(names)))
        for check in semantics.CURL_CHECKS:
            self.assertTrue(set(semantics.protocols_of(check)) <= set(semantics.CLEARTEXT))
            self.assertTrue(check.path.startswith("/"))

    def test_cleartext_protocols_are_whitetext_capabilities(self) -> None:
        for protocol in semantics.CLEARTEXT:
            self.assertIsNotNone(e2e.PROTOCOLS[protocol].capability)

    def test_every_suite_runs_them(self) -> None:
        for suite, spec in e2e.SUITES.items():
            with self.subTest(suite=suite):
                names = semantics.scenario_names(suite, list(spec.ports))
                self.assertIn(f"whitetext -> {suite} (http1, semantics)", names)
                self.assertIn("curl -> whitetext (h2c, semantics redirect)", names)
                self.assertIn("whitetext -> whitetext (h2c, caching)", names)
                self.assertIn("curl -> whitetext (http1, semantics memento-timegate)", names)
                self.assertEqual(len(names), len(set(names)))
                self.assertFalse(any("tls" in name for name in names))

    def test_constants_match_the_peer(self) -> None:
        source = PEER_SOURCE.read_text()
        self.assertEqual(semantics.BODY, e2e.BODY)
        self.assertIn(f'const ETAG: &str = "{semantics.ETAG.strip(chr(34))}";', source)
        match = re.search(r"const LAST_MODIFIED: i64 = ([0-9_]+);", source)
        assert match is not None
        seconds = int(match.group(1).replace("_", ""))
        self.assertEqual(semantics.LAST_MODIFIED, formatdate(seconds, usegmt=True))
        for path in ("/e2e.txt", "/redirect", "/negotiate"):
            self.assertIn(f'"{path}"', source)
        caching = (PEER_SOURCE.parent / "caching.rs").read_text()
        for check in semantics.CURL_CHECKS:
            if check.path.startswith("/caching/"):
                self.assertIn(f'"{check.path}"', caching)

    def test_peers_serve_the_file_and_the_redirect(self) -> None:
        nginx = (e2e.PEER_DIR / "nginx.conf").read_text()
        self.assertEqual(nginx.count("location = /e2e.txt"), 3)
        self.assertEqual(nginx.count("location = /redirect { return 301 /e2e.txt; }"), 3)
        self.assertIn("COPY e2e.txt", (e2e.PEER_DIR / "nginx.Dockerfile").read_text())
        httpd = (e2e.PEER_DIR / "httpd.conf").read_text()
        self.assertIn("Redirect 301 /redirect /e2e.txt", httpd)
        self.assertRegex(httpd, re.compile(r"^LoadModule alias_module", re.M))
        self.assertEqual((e2e.PEER_DIR / "e2e.txt").read_text(), semantics.BODY)


if __name__ == "__main__":
    unittest.main()
