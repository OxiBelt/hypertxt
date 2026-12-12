"""Tests of the semantics scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import semantics  # noqa: E402

PEER_SOURCE = e2e.ROOT / "crates" / "hypertxt-e2e" / "src" / "semantics.rs"


class CurlOutputTest(unittest.TestCase):
    def test_parses_status_fields_and_body(self) -> None:
        output = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/13\r\n\r\nhype\n206"
        response = semantics.parse_curl(output)
        assert response is not None
        self.assertEqual(response.status, 206)
        self.assertEqual(response.fields["content-range"], ["bytes 0-3/13"])
        self.assertEqual(response.body, "hype")

    def test_skips_the_heads_of_redirects(self) -> None:
        output = (
            "HTTP/1.1 301 Moved Permanently\r\nLocation: /e2e.txt\r\n\r\n"
            "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nhypertxt-e2e\n\n200"
        )
        response = semantics.parse_curl(output)
        assert response is not None
        self.assertEqual(response.status, 200)
        self.assertEqual(response.body, semantics.BODY)
        self.assertNotIn("location", response.fields)

    def test_a_304_has_no_body(self) -> None:
        response = semantics.parse_curl("HTTP/2 304\r\netag: \"e2e-1\"\r\n\r\n\n304")
        assert response is not None
        self.assertEqual((response.status, response.body), (304, ""))

    def test_other_output_is_refused(self) -> None:
        self.assertIsNone(semantics.parse_curl(""))
        self.assertIsNone(semantics.parse_curl("HTTP/1.1 200 OK\r\n\r\nbody"))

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


class ScenarioTest(unittest.TestCase):
    def test_checks_have_unique_names_and_cleartext_protocols(self) -> None:
        names = [check.name for check in semantics.CURL_CHECKS]
        self.assertEqual(len(names), len(set(names)))
        for check in semantics.CURL_CHECKS:
            self.assertTrue(set(semantics.protocols_of(check)) <= set(semantics.CLEARTEXT))
            self.assertTrue(check.path.startswith("/"))

    def test_cleartext_protocols_are_hypertxt_capabilities(self) -> None:
        for protocol in semantics.CLEARTEXT:
            self.assertIsNotNone(e2e.PROTOCOLS[protocol].capability)

    def test_every_suite_runs_them(self) -> None:
        for suite, spec in e2e.SUITES.items():
            with self.subTest(suite=suite):
                names = semantics.scenario_names(suite, list(spec.ports))
                self.assertIn(f"hypertxt -> {suite} (http1, semantics)", names)
                self.assertIn("curl -> hypertxt (h2c, semantics redirect)", names)
                self.assertFalse(any("tls" in name for name in names))

    def test_constants_match_the_peer(self) -> None:
        source = PEER_SOURCE.read_text()
        self.assertEqual(semantics.BODY, e2e.BODY)
        self.assertIn(f'const ETAG: &str = "{semantics.ETAG.strip(chr(34))}";', source)
        # 2026-01-01T00:00:00Z, the date of `LAST_MODIFIED`.
        self.assertRegex(source, r"const LAST_MODIFIED: i64 = 1_767_225_600;")
        self.assertEqual(semantics.LAST_MODIFIED, "Thu, 01 Jan 2026 00:00:00 GMT")
        for path in ("/e2e.txt", "/redirect", "/negotiate"):
            self.assertIn(f'"{path}"', source)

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
