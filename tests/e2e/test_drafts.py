"""Tests of the Internet-Draft scenarios that need neither Docker nor Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import drafts  # noqa: E402
import e2e  # noqa: E402
import proxy  # noqa: E402
import security  # noqa: E402

PEER_SOURCE = e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "drafts.rs"


class ScenarioTest(unittest.TestCase):
    def test_names_follow_the_protocols(self) -> None:
        names = drafts.scenario_names("nginx", list(e2e.PROTOCOLS))
        self.assertEqual(len(names), len(set(names)))
        per_protocol = 1 + len(drafts.CURL_CHECKS)
        proxied = 1 + len(drafts.PROXY_CURL_CHECKS)
        self.assertEqual(len(names), 2 * per_protocol + proxied)
        self.assertIn("whitetext -> whitetext (h2c, drafts)", names)
        self.assertIn("whitetext -> nginx -> whitetext (http1, upload)", names)
        self.assertIn("curl -> nginx -> whitetext (http1, upload)", names)
        self.assertFalse(any("h2c" in n and "nginx ->" in n for n in names))
        self.assertEqual(drafts.scenario_names("nginx", ["h2", "http1-tls"]), [])

    def test_cleartext_protocols_exist(self) -> None:
        for protocol in drafts.CLEARTEXT:
            self.assertIn(protocol, e2e.PROTOCOLS)

    def test_check_names_are_unique(self) -> None:
        names = [check.name for check, _ in drafts.CURL_CHECKS]
        self.assertEqual(len(names), len(set(names)))


class AnswerTest(unittest.TestCase):
    def test_checksum_matches_the_peer(self) -> None:
        source = PEER_SOURCE.read_text()
        self.assertIn("sum.wrapping_add(u32::from(byte))", source)
        self.assertIn('format!("{} bytes {}\\n", data.len(), checksum(&data))', source)
        self.assertEqual(drafts.checksum(b"\xff" * 3), 765)
        self.assertEqual(drafts.files_answer("ab"), "2 bytes 195\n")

    def test_body_matches_the_peer(self) -> None:
        self.assertEqual(drafts.BODY, e2e.BODY)

    def test_upload_length_matches_the_body(self) -> None:
        creation = next(c for c, _ in drafts.CURL_CHECKS if c.name == "upload creation")
        self.assertIn(f"Upload-Length: {len(drafts.BODY.encode())}", creation.args)

    def test_sha256_is_a_byte_sequence(self) -> None:
        self.assertEqual(
            drafts.sha256(""), ":47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
        )

    def test_interim_texts(self) -> None:
        output = "HTTP/1.1 104 Upload Resumption Supported\r\nLocation: /uploads/ab\r\n"
        self.assertIsNone(drafts.check_interim(output, (" 104", "location: /uploads/")))
        failure = drafts.check_interim(output, ("upload-draft-interop-version: 11",))
        self.assertIn("lacks", failure or "")


class PeerTest(unittest.TestCase):
    def test_suites_proxy_to_the_drafts_server(self) -> None:
        backend = f"{drafts.host('http1')}:{drafts.PORT}"
        nginx = (e2e.PEER_DIR / "nginx.conf").read_text()
        self.assertIn(f"listen {drafts.SUITE_PROXY_PORT};", nginx)
        self.assertIn(f"set $backend {backend};", nginx)
        self.assertIn("proxy_request_buffering off;", nginx)
        self.assertIn('proxy_set_header Upload-Draft-Interop-Version "";', nginx)
        self.assertEqual(set(drafts.PROXY_INTERIM), set(e2e.SUITES))
        httpd = (e2e.PEER_DIR / "httpd.conf").read_text()
        self.assertIn(f"Listen {drafts.SUITE_PROXY_PORT}", httpd)
        self.assertIn(f"ProxyPass / http://{backend}/", httpd)

    def test_ports_are_free(self) -> None:
        used = {proxy.SUITE_PROXY_PORT, proxy.WHITETEXT_PORT, security.PORT}
        for suite in e2e.SUITES.values():
            used.update(suite.ports.values())
        self.assertNotIn(drafts.SUITE_PROXY_PORT, used)
        self.assertNotIn(drafts.PORT, used)

    def test_peer_has_the_commands(self) -> None:
        main = (e2e.ROOT / "crates" / "whitetext-e2e" / "src" / "main.rs").read_text()
        self.assertIn('["drafts-client", protocol, base, set]', main)
        self.assertIn('["drafts-server", protocol, port]', main)


if __name__ == "__main__":
    unittest.main()
