"""Tests of the proxy and tunnel scenarios that need neither Docker nor
Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import proxy  # noqa: E402

PEER_SRC = e2e.ROOT / "crates" / "whitetext-e2e" / "src"

# RFC 9292 Figure 8: a known-length GET request.
FIGURE_8 = bytes.fromhex(
    "00034745 54056874 74707300 0a2f6865 6c6c6f2e 74787440 6c0a7573"
    "65722d61 67656e74 34637572 6c2f372e 31362e33 206c6962 6375726c 2f372e31 362e3320"
    "4f70656e 53534c2f 302e392e 376c207a 6c69622f 312e322e 3304686f 73740f77 77772e65"
    "78616d70 6c652e63 6f6d0f61 63636570 742d6c61 6e677561 67650665 6e2c206d 690000"
    .replace(" ", "")
)
# RFC 9292 Figure 13: a known-length response, trailing parts cut.
FIGURE_13 = bytes.fromhex(
    "0140c800 1d546869 7320636f 6e74656e 7420636f 6e746169 6e732043"
    "524c462e 0d0a0d07 74726169 6c657204 74657874".replace(" ", "")
)


class BinaryHttpTest(unittest.TestCase):
    def test_varint(self) -> None:
        self.assertEqual(proxy.varint(37), b"\x25")
        self.assertEqual(proxy.varint(15293), bytes.fromhex("7bbd"))
        self.assertEqual(proxy.varint(494878333), bytes.fromhex("9d7f3e7d"))
        reader = proxy.Reader(bytes.fromhex("c2197c5eff14e88c"))
        self.assertEqual(reader.varint(), 151288809941952652)
        with self.assertRaises(ValueError):
            proxy.varint(1 << 62)

    def test_request_matches_the_rfc(self) -> None:
        # Figure 8 without its padding-free trailing zeros is the request
        # with its content and trailers encoded as empty.
        request = proxy.encode_request(
            "GET", "https", "", "/hello.txt",
            [
                ("user-agent", "curl/7.16.3 libcurl/7.16.3 OpenSSL/0.9.7l zlib/1.2.3"),
                ("host", "www.example.com"),
                ("accept-language", "en, mi"),
            ],
        )
        self.assertEqual(request, FIGURE_8)

    def test_response_decodes(self) -> None:
        interim, status, fields, content = proxy.decode_response(FIGURE_13)
        self.assertEqual((interim, status, fields), ([], 200, []))
        self.assertEqual(content, b"This content contains CRLF.\r\n")
        with self.assertRaises(ValueError):
            proxy.decode_response(FIGURE_8)

    def test_summary(self) -> None:
        response = (
            proxy.varint(1) + proxy.varint(103)
            + proxy.prefixed(proxy.prefixed(b"link") + proxy.prefixed(b"</a>"))
            + proxy.varint(200) + proxy.prefixed(b"") + proxy.prefixed(e2e.BODY.encode())
        )
        status, output, errors = proxy.summarize_bhttp(response + b"\n200 2")
        self.assertEqual((status, errors), (0, ""))
        self.assertEqual(output, f"2\n[103] 200 {e2e.BODY!r}")
        self.assertIsNotNone(proxy.check_bhttp("2", status, output, "", e2e.BODY))
        plain = (
            proxy.varint(1) + proxy.varint(200) + proxy.prefixed(b"")
            + proxy.prefixed(e2e.BODY.encode()) + b"\n200 1.1"
        )
        status, output, _ = proxy.summarize_bhttp(plain)
        self.assertIsNone(proxy.check_bhttp("1.1", status, output, "", e2e.BODY))
        self.assertEqual(proxy.summarize_bhttp(b"oops\n502 1.1")[0], 1)
        self.assertEqual(proxy.summarize_bhttp(b"\x01\x40\n200 1.1")[0], 1)


class ChecksTest(unittest.TestCase):
    def test_status_fields(self) -> None:
        def output(code: int, value: str, version: str = "1.1") -> str:
            return f"body\n{code} {version}\n{{\"proxy-status\":[\"{value}\"]}}"

        loop = output(502, "whitetext-e2e; error=proxy_loop_detected")
        self.assertIsNone(proxy.check_status_fields("cdn-loop", "1.1", 0, loop, ""))
        self.assertIsNotNone(proxy.check_status_fields("proxy-status", "1.1", 0, loop, ""))
        dns = output(502, "whitetext-e2e; error=dns_error", "2")
        self.assertIsNone(proxy.check_status_fields("proxy-status", "2", 0, dns, ""))
        self.assertIsNotNone(proxy.check_status_fields("proxy-status", "1.1", 0, dns, ""))
        ok = output(200, "whitetext-e2e; error=dns_error")
        self.assertIsNotNone(proxy.check_status_fields("proxy-status", "1.1", 0, ok, ""))
        self.assertIsNotNone(proxy.check_status_fields("proxy-status", "1.1", 0, "junk", ""))

    def test_well_known(self) -> None:
        body = proxy.WELL_KNOWN_BODY
        self.assertIsNone(proxy.check_well_known("curl", "2", 0, f"{body}\n2\n405", ""))
        self.assertIsNotNone(proxy.check_well_known("curl", "2", 0, f"{body}\n2\n200", ""))
        self.assertIsNone(proxy.check_well_known("whitetext", "1.1", 0, f"{body}\n1.1", ""))
        self.assertIsNotNone(proxy.check_well_known("whitetext", "1.1", 0, f"{e2e.BODY}\n1.1", ""))

    def test_udp(self) -> None:
        self.assertIsNone(proxy.check_udp("2", 0, f"echo:{e2e.BODY}\n2", "", e2e.BODY))
        self.assertIsNotNone(proxy.check_udp("2", 0, f"{e2e.BODY}\n2", "", e2e.BODY))
        self.assertIsNotNone(proxy.check_udp("1.1", 1, "", "refused", e2e.BODY))

    def test_tcp(self) -> None:
        good = f"echo:{e2e.BODY}\n{proxy.TCP_REFUSAL}\n2"
        self.assertIsNone(proxy.check_tcp("2", 0, good, "", e2e.BODY))
        self.assertIsNotNone(proxy.check_tcp("1.1", 0, good, "", e2e.BODY))
        unfiltered = f"echo:{e2e.BODY}\n200 none\n2"
        self.assertIsNotNone(proxy.check_tcp("2", 0, unfiltered, "", e2e.BODY))
        self.assertIsNotNone(proxy.check_tcp("1.1", 1, "", "refused", e2e.BODY))

    def test_forwarded(self) -> None:
        good = "for=172.18.0.4;by=_nginx;proto=http\n\n1.1"
        self.assertIsNone(proxy.check_forwarded("nginx", 0, good, ""))
        self.assertIsNotNone(proxy.check_forwarded("httpd", 0, good, ""))
        two = "for=172.18.0.4;by=_nginx;proto=http\nfor=10.0.0.1\n\n1.1"
        self.assertIsNotNone(proxy.check_forwarded("nginx", 0, two, ""))
        quoted = 'for="[2001:db8::1]";by=_nginx;proto=http\n\n1.1'
        self.assertIsNotNone(proxy.check_forwarded("nginx", 0, quoted, ""))
        for suite in e2e.SUITES:
            self.assertIn(suite, proxy.SUITE_BY)


class FakeRun:
    """Records what `run_proxy` would run."""

    arch = "amd64"
    network = "net"
    volume = "pki"

    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def client(self, image: str, *args: str):
        self.calls.append(("client", *args))
        return 0, "", ""

    def curl_with(self, protocol: str, *args: str):
        self.calls.append(("curl", protocol, args[-1]))
        return 0, "", ""

    def start_whitetext_proxy_server(self, protocol: str) -> str:
        self.calls.append(("start", protocol))
        return proxy.host(protocol)


class ScenarioTest(unittest.TestCase):
    def test_every_suite_runs_every_extension(self) -> None:
        for suite in e2e.SUITES:
            scenarios = [
                s for s in e2e.scenarios(suite) if s.extension in proxy.PROXY_EXTENSIONS
            ]
            names = [s.name for s in scenarios]
            self.assertEqual(len(names), len(set(names)))
            self.assertEqual({s.extension for s in scenarios}, set(proxy.PROXY_EXTENSIONS))
            self.assertEqual({s.protocol for s in scenarios}, set(proxy.PROTOCOLS))
            through = {(s.client, s.extension) for s in scenarios if s.server == "peer"}
            self.assertEqual(through, {
                ("curl", "forwarded"), ("whitetext", "connect-udp"), ("whitetext", "connect-tcp"),
            })
            for scenario in scenarios:
                self.assertEqual(scenario.capabilities, {
                    e2e.PROTOCOLS[scenario.protocol].capability
                })

    def test_run_proxy(self) -> None:
        fake = FakeRun()
        suite = e2e.SUITES["nginx"]
        servers: dict[str, str | None] = {}
        for scenario in e2e.scenarios("nginx"):
            if scenario.extension not in proxy.PROXY_EXTENSIONS or scenario.extension == "bhttp":
                continue
            e2e.run_scenario(fake, suite, scenario, servers)  # type: ignore[arg-type]
        self.assertEqual(servers, {
            "proxy:http1": "whitetext-proxy-http1", "proxy:h2c": "whitetext-proxy-h2c",
        })
        self.assertIn(
            ("client", "udp-client", "h2c",
             "http://whitetext-proxy-h2c:8080/.well-known/masque/udp/{target_host}/{target_port}/",
             proxy.UDP_TARGET),
            fake.calls,
        )
        self.assertIn(
            ("client", "udp-client", "http/1.1",
             "http://server:8083/.well-known/masque/udp/{target_host}/{target_port}/",
             proxy.UDP_TARGET),
            fake.calls,
        )
        self.assertIn(
            ("client", "tcp-client", "h2c",
             "http://whitetext-proxy-h2c:8080/.well-known/masque/tcp/{target_host}/{target_port}/",
             proxy.TCP_TARGET),
            fake.calls,
        )
        self.assertIn(
            ("client", "tcp-client", "http/1.1",
             "http://server:8083/.well-known/masque/tcp/{target_host}/{target_port}/",
             proxy.TCP_TARGET),
            fake.calls,
        )
        urls = {call[2] for call in fake.calls if call[0] == "curl"}
        self.assertLessEqual({
            "http://server:8083/forwarded",
            "http://whitetext-proxy-h2c:8080/unreachable",
            "http://whitetext-proxy-http1:8080/.well-known/whitetext-e2e",
        }, urls)


class PeerTest(unittest.TestCase):
    def test_peer_has_the_commands_and_constants(self) -> None:
        main = (PEER_SRC / "main.rs").read_text()
        self.assertIn('["proxy-server", protocol, port]', main)
        self.assertIn('["udp-client", protocol, template, target]', main)
        self.assertIn('["tcp-client", protocol, template, target]', main)
        source = (PEER_SRC / "proxy.rs").read_text()
        self.assertIn(f'const ID: &str = "{proxy.ID}";', source)
        literal = proxy.WELL_KNOWN_BODY.replace("\n", "\\n")
        self.assertIn(f'const WELL_KNOWN_BODY: &str = "{literal}";', source)
        name = proxy.WELL_KNOWN_PATH.rsplit("/", 1)[1]
        self.assertIn(f'const WELL_KNOWN: &str = "{name}";', source)
        port = proxy.UDP_TARGET.rsplit(":", 1)[1]
        self.assertIn(f"const UDP_ECHO_PORT: u16 = {port};", source)
        self.assertIn(proxy.TEMPLATE_PATH.replace("{", "{{").replace("}", "}}"), source)
        port = proxy.TCP_TARGET.rsplit(":", 1)[1]
        self.assertIn(f"const TCP_ECHO_PORT: u16 = {port};", source)
        self.assertIn(proxy.TCP_TEMPLATE_PATH.replace("{", "{{").replace("}", "}}"), source)

    def test_suites_proxy_to_the_peer(self) -> None:
        backend = f"{proxy.host(proxy.BACKEND)}:{proxy.WHITETEXT_PORT}"
        nginx = (e2e.PEER_DIR / "nginx.conf").read_text()
        self.assertIn(f"listen {proxy.SUITE_PROXY_PORT};", nginx)
        self.assertIn(f"set $backend {backend};", nginx)
        self.assertIn(f"by={proxy.SUITE_BY['nginx']};", nginx)
        httpd = (e2e.PEER_DIR / "httpd.conf").read_text()
        self.assertIn(f"Listen {proxy.SUITE_PROXY_PORT}", httpd)
        for path, token in (
            (proxy.TEMPLATE_PATH, "connect-udp"), (proxy.TCP_TEMPLATE_PATH, "connect-tcp"),
        ):
            prefix = path.split("{", 1)[0]
            self.assertIn(
                f"ProxyPass {prefix} http://{backend}{prefix} upgrade={token}\n", httpd
            )
        # nginx sends CONNECT-TCP requests to the proxy without 100 (Continue).
        prefix = proxy.TCP_TEMPLATE_PATH.split("{", 1)[0]
        self.assertIn(f"location {prefix} {{", nginx)
        self.assertIn("proxy_pass http://$backend/no-continue$request_uri;", nginx)
        source = (e2e.ROOT / "crates/whitetext-e2e/src/proxy.rs").read_text()
        self.assertIn('const NO_CONTINUE: &str = "/no-continue";', source)
        self.assertIn(f"by={proxy.SUITE_BY['httpd']};", httpd)


if __name__ == "__main__":
    unittest.main()
