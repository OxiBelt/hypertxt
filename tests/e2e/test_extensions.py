"""Tests of the WebDAV and Early Hints scenarios that need neither Docker nor
Rust.

Run with `python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'`.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e2e  # noqa: E402
import extensions  # noqa: E402

PEER_SRC = e2e.ROOT / "crates" / "whitetext-e2e" / "src"


def curl_output(body: str, status: int, version: str = "1.1",
                token: str = "", dav: str = "", **fields: str) -> str:
    """What curl prints for a step with `CurlSession.arguments`; `fields`
    are the other `CURL_FIELDS`, with `_` for `-`."""
    fields = {name.replace("_", "-"): value for name, value in fields.items()}
    values = {"lock-token": token, "dav": dav, **fields}
    assert set(values) <= set(extensions.CURL_FIELDS)
    return "\n".join(
        [body, str(status), version, *(values.get(name, "") for name in extensions.CURL_FIELDS)]
    )


class StepsTest(unittest.TestCase):
    def test_profiles(self) -> None:
        names = [step.name for step in extensions.steps("extensions")]
        self.assertEqual(names, [step.name for step in extensions.STEPS])
        self.assertEqual(len(names), len(set(names)))
        class2 = [step.name for step in extensions.steps("class2")]
        self.assertEqual(
            class2, [step.name for step in extensions.STEPS if not step.extension]
        )
        self.assertIn("lock", class2)
        self.assertNotIn("post", class2)
        basic = [step.name for step in extensions.steps("basic")]
        self.assertEqual(basic, [
            "mkcol", "put", "get", "copy", "move", "get-moved", "get-source",
            "delete", "get-deleted",
        ])
        with self.assertRaises(ValueError):
            extensions.steps("class3")

    def test_suites_have_profiles(self) -> None:
        self.assertEqual(set(extensions.SUITE_PROFILES), set(e2e.SUITES))
        for profile in (*extensions.SUITE_PROFILES.values(), extensions.WHITETEXT_PROFILE):
            self.assertIn(profile, extensions.PROFILES)

    def test_peer_runs_the_same_steps(self) -> None:
        """`whitetext-e2e dav-client` reports the steps of `STEPS`, in order.
        Which profile runs which step the Docker runs check
        (`check_webdav`)."""
        source = (PEER_SRC / "webdav.rs").read_text()
        run = source[source.index("async fn run("):source.index("async fn properties(")]
        locks = source[source.index("async fn locks("):source.index("async fn expect(")]
        ext = (PEER_SRC / "webdav" / "ext.rs").read_text()
        ext = ext[ext.index("async fn extensions("):ext.index("async fn mkcol_extended(")]
        push = r'out\.push\("([a-z-]+)"\)'
        # `run` calls `extensions` and `locks` where it writes `self.extensions(out)`
        # and `self.locks(out)`.
        before, rest = run.split("self.extensions(out)")
        middle, after = rest.split("self.locks(out)")
        pushed = [
            *re.findall(push, before), *re.findall(push, ext), *re.findall(push, middle),
            *re.findall(push, locks), *re.findall(push, after),
        ]
        self.assertEqual(pushed, [step.name for step in extensions.STEPS])

    def test_peer_constants(self) -> None:
        hints = (PEER_SRC / "hints.rs").read_text()
        self.assertIn(f'LINK: &str = "{extensions.HINTS_LINK}";', hints)
        self.assertIn(f'PATH: &str = "{extensions.HINTS_PATH}";', hints)
        webdav = (PEER_SRC / "webdav.rs").read_text()
        self.assertIn(f'NAMESPACE: &str = "{extensions.NAMESPACE}";', webdav)
        self.assertIn('CONTENT: &str = "whitetext-e2e\\n";', webdav)
        self.assertEqual(extensions.CONTENT, e2e.BODY)
        # The quota of `dav-server` is half of its tmpfs.
        self.assertIn("QUOTA: u64 = 8 << 20;", webdav)
        self.assertIn(",size=16m", extensions.WHITETEXT_DAV_TMPFS)
        ext = (PEER_SRC / "webdav" / "ext.rs").read_text()
        self.assertIn(f'POST_SLUG: &str = "{extensions.POST_SLUG}";', ext)


class CurlSessionTest(unittest.TestCase):
    BASE = "http://server:8080/dav/curl-http1/"

    def step(self, name: str) -> extensions.Step:
        return next(step for step in extensions.STEPS if step.name == name)

    def test_arguments(self) -> None:
        session = extensions.CurlSession(self.BASE, "class2", "1.1")
        arguments = session.arguments(self.step("copy"))
        self.assertEqual(arguments[:2], ["--request", "COPY"])
        self.assertIn(f"Destination: {self.BASE}b.txt", arguments)
        self.assertEqual(arguments[-1], f"{self.BASE}a.txt")
        self.assertEqual(session.arguments(self.step("mkcol"))[-1], self.BASE)
        with self.assertRaises(ValueError):
            session.arguments(self.step("unlock"))
        session.token = "urn:uuid:1"
        self.assertIn("Lock-Token: <urn:uuid:1>", session.arguments(self.step("unlock")))
        self.assertIn("If: (<urn:uuid:1>)", session.arguments(self.step("put-token")))

    def test_status_and_version(self) -> None:
        session = extensions.CurlSession(self.BASE, "class2", "2")
        mkcol = self.step("mkcol")
        self.assertIsNone(session.check(mkcol, 0, curl_output("", 201, "2"), ""))
        self.assertIn("HTTP/1.1", session.check(mkcol, 0, curl_output("", 201), ""))
        self.assertIn("405", session.check(mkcol, 0, curl_output("", 405, "2"), ""))
        self.assertIn("refused", session.check(mkcol, 7, "", "refused"))
        self.assertIn("no status", session.check(mkcol, 0, "garbage", ""))
        self.assertEqual(session.passed, ["mkcol"])

    def test_nginx_transfers(self) -> None:
        """204 for a new `COPY` destination passes on `basic` servers only."""
        copy = self.step("copy")
        basic = extensions.CurlSession(self.BASE, "basic", "1.1")
        self.assertIsNone(basic.check(copy, 0, curl_output("", 204), ""))
        class2 = extensions.CurlSession(self.BASE, "class2", "1.1")
        self.assertIsNotNone(class2.check(copy, 0, curl_output("", 204), ""))
        self.assertIsNone(class2.check(copy, 0, curl_output("", 201), ""))

    def test_content_options_and_lock(self) -> None:
        session = extensions.CurlSession(self.BASE, "class2", "1.1")
        get = self.step("get")
        self.assertIsNone(session.check(get, 0, curl_output(extensions.CONTENT, 200), ""))
        self.assertIsNotNone(session.check(get, 0, curl_output("other", 200), ""))
        options = self.step("options")
        self.assertIsNone(session.check(options, 0, curl_output("", 200, dav="1,2, 3"), ""))
        self.assertIn("classes", session.check(options, 0, curl_output("", 200, dav="1"), ""))
        lock = self.step("lock")
        body = "<D:locktoken><D:href>urn:uuid:7</D:href></D:locktoken>"
        self.assertIn("Lock-Token", session.check(lock, 0, curl_output(body, 200), ""))
        self.assertIsNone(
            session.check(lock, 0, curl_output(body, 200, token="<urn:uuid:7>"), "")
        )
        self.assertEqual(session.token, "urn:uuid:7")
        other = extensions.CurlSession(self.BASE, "class2", "1.1")
        failure = other.check(lock, 0, curl_output("", 200, token="<urn:uuid:7>"), "")
        self.assertIn("urn:uuid:7", failure)

    def test_extension_checks(self) -> None:
        session = extensions.CurlSession(self.BASE, "extensions", "1.1")
        options = self.step("options-ext")
        output = curl_output("", 200, dav="1, 2, extended-mkcol", dasl="<DAV:basicsearch>")
        self.assertIsNone(session.check(options, 0, output, ""))
        failure = session.check(options, 0, curl_output("", 200, dav="1, 2, extended-mkcol"), "")
        self.assertIn("dasl", failure)
        quota = self.step("propfind-quota")
        body = ">Ext<quota-used-bytes>14<quota-available-bytes>8<"
        self.assertIsNone(session.check(quota, 0, curl_output(body, 207), ""))
        body = ">Ext<quota-used-bytes><quota-available-bytes>8<"
        self.assertIn("no match", session.check(quota, 0, curl_output(body, 207), ""))
        search = self.step("search")
        body = "<D:response>a.txt</D:href><D:response>note.txt</D:href>".replace("</", "<")
        self.assertIsNone(session.check(search, 0, curl_output(body, 207), ""))
        more = body + "<D:response>ext/<"
        self.assertIn("'ext/<' in", session.check(search, 0, curl_output(more, 207), ""))
        more = body + "<D:response>/dav/<"
        self.assertIn("3 responses", session.check(search, 0, curl_output(more, 207), ""))
        minimal = self.step("proppatch-minimal")
        self.assertIsNotNone(session.check(minimal, 0, curl_output("", 204), ""))
        output = curl_output("", 204, preference_applied="return=minimal")
        self.assertIsNone(session.check(minimal, 0, output, ""))

    def test_fake_matches_patterns(self) -> None:
        for step in extensions.STEPS:
            for pattern in step.patterns:
                self.assertRegex(MATCHES[step.name], pattern)

    def test_check_webdav(self) -> None:
        names = "\n".join(step.name for step in extensions.steps("basic"))
        self.assertIsNone(extensions.check_webdav("curl", "basic", 0, names, ""))
        failure = extensions.check_webdav("curl", "class2", 0, names, "")
        self.assertIn("after mkcol, put", failure)
        failure = extensions.check_webdav("whitetext", "basic", 1, "mkcol\n", "step put failed")
        self.assertEqual(failure, "whitetext exited with 1 after mkcol: step put failed")


class HintsTest(unittest.TestCase):
    def test_whitetext_output(self) -> None:
        output = f"{extensions.HINTS}{extensions.CONTENT}\n2"
        self.assertIsNone(extensions.check_hints("whitetext", "2", 0, output, ""))
        self.assertIn("HTTP/1.1", extensions.check_hints("whitetext", "1.1", 0, output, ""))
        output = f"{extensions.CONTENT}\n2"
        self.assertIn("expected", extensions.check_hints("whitetext", "2", 0, output, ""))

    def test_curl_output(self) -> None:
        link = extensions.HINTS_LINK
        for version, line in (("1.1", "HTTP/1.1 103 Early Hints"), ("2", "HTTP/2 103 ")):
            final = line.replace("103 Early Hints", "200 OK").replace("103", "200")
            output = (
                f"{line}\r\nlink: {link}\r\n\r\n"
                f"{final}\r\ncontent-length: 13\r\n\r\n{extensions.CONTENT}\n{version}"
            )
            with self.subTest(version=version):
                self.assertIsNone(extensions.check_hints("curl", version, 0, output, ""))
        no_hints = f"HTTP/1.1 200 OK\r\n\r\n{extensions.CONTENT}\n1.1"
        self.assertIsNotNone(extensions.check_hints("curl", "1.1", 0, no_hints, ""))
        other_link = (
            f"HTTP/1.1 103 Early Hints\r\nlink: </a.js>\r\n\r\n"
            f"HTTP/1.1 200 OK\r\n\r\n{extensions.CONTENT}\n1.1"
        )
        self.assertIn("Link", extensions.check_hints("curl", "1.1", 0, other_link, ""))


# Body text that matches the `patterns` of a step.
MATCHES = {"propfind-quota": "quota-used-bytes>14<quota-available-bytes>8<"}


class FakeRun:
    """Records the containers `run_extension` would run."""

    arch = "amd64"

    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.pending: list[extensions.Step] = []

    def client(self, image: str, *args: str):
        self.calls.append(("client", image, *args))
        return 0, "", ""

    def curl_with(self, protocol: str, *args: str):
        """Answer a WebDAV step as it should be: the step is the next of
        `STEPS` with the request's method and target."""
        method, url = args[1], args[-1]
        self.calls.append(("curl", protocol, method, url))
        if url.endswith(extensions.HINTS_PATH):
            return 0, "", ""
        # A scenario starts with the `MKCOL` of its collection; `mkcol-ext`
        # makes a member of it.
        if method == "MKCOL" and not any(
            step.method == method and step.member and url.endswith("/" + step.member)
            for step in self.pending
        ):
            self.pending = list(extensions.STEPS)
        while True:
            step = self.pending.pop(0)
            if step.method == method and url.endswith("/" + step.member):
                break
        token = "<urn:uuid:1>" if step.name == "lock" else ""
        # A body and fields that pass the step's checks.
        body = extensions.CONTENT if step.content else "".join(
            text.replace("{token}", "urn:uuid:1") for text in step.contains
        )
        body += MATCHES.get(step.name, "") + "<D:response>" * (step.responses or 0)
        fields = {name.replace("-", "_"): text for name, text in step.fields}
        fields.setdefault("dav", "1, 2")
        version = e2e.PROTOCOLS[protocol].version
        output = curl_output(body, step.statuses[0], version, token, **fields)
        return 0, output, ""

    def start_whitetext_server(self, protocol: str) -> str:
        self.calls.append(("start", protocol))
        return f"whitetext-{protocol}"

    def start_whitetext_dav_server(self, protocol: str) -> str:
        self.calls.append(("start-dav", protocol))
        return f"whitetext-dav-{protocol}"


class ScenarioTest(unittest.TestCase):
    def test_scenarios_and_collections(self) -> None:
        for suite in e2e.SUITES:
            scenarios = [s for s in e2e.scenarios(suite) if s.extension]
            self.assertTrue(scenarios)
            webdav = [s for s in scenarios if s.extension == "webdav"]
            collections = {
                (s.server, s.protocol, extensions.collection("/", s.client, s.protocol))
                for s in webdav
            }
            self.assertEqual(len(collections), len(webdav))
            for scenario in webdav:
                expected = (
                    extensions.SUITE_PROFILES[suite] if scenario.server == "peer"
                    else extensions.WHITETEXT_PROFILE
                )
                self.assertEqual(scenario.profile, expected)

    def test_run_extension(self) -> None:
        fake = FakeRun()
        suite = e2e.SUITES["httpd"]
        servers: dict[str, str | None] = {}
        for scenario in e2e.scenarios("httpd"):
            if scenario.protocol != "h2c" or scenario.extension not in extensions.EXTENSIONS:
                continue
            status, output, errors = e2e.run_scenario(
                fake, suite, scenario, servers  # type: ignore[arg-type]
            )
            if scenario.client == "curl" and scenario.extension == "webdav":
                self.assertEqual((status, errors), (0, ""), scenario.name)
                expected = [step.name for step in extensions.steps(scenario.profile)]
                self.assertEqual(output.split(), expected)
        self.assertEqual(servers, {"dav:h2c": "whitetext-dav-h2c", "h2c": "whitetext-h2c"})
        clients = [call for call in fake.calls if call[0] == "client"]
        image = e2e.whitetext_image("amd64")
        self.assertEqual(clients, [
            ("client", image, "dav-client", "h2c", "http://server:8080/dav/whitetext-h2c/",
             "class2"),
            ("client", image, "dav-client", "h2c",
             "http://whitetext-dav-h2c:8080/whitetext-h2c/", "extensions"),
            ("client", image, "hints", "h2c", "http://server:8080/hints"),
            ("client", image, "hints", "h2c", "http://whitetext-h2c:8080/hints"),
        ])
        urls = {call[3] for call in fake.calls if call[0] == "curl"}
        self.assertIn("http://server:8080/dav/curl-h2c/a.txt", urls)
        self.assertIn("http://whitetext-dav-h2c:8080/curl-h2c/a.txt", urls)
        self.assertIn("http://server:8080/hints", urls)
        self.assertIn("http://whitetext-h2c:8080/hints", urls)

    def test_hints_only_where_the_peer_sends_them(self) -> None:
        peer = {
            (suite, s.protocol) for suite in e2e.SUITES for s in e2e.scenarios(suite)
            if s.extension == "hints" and s.server == "peer"
        }
        self.assertEqual(peer, {("httpd", "h2c"), ("httpd", "h2")})


class PeerConfigTest(unittest.TestCase):
    def test_nginx_serves_webdav_in_every_server(self) -> None:
        """Every server that answers itself, not the WebSocket proxy."""
        config = (e2e.PEER_DIR / "nginx.conf").read_text()
        servers = config.count('location / { return 200 "whitetext-e2e\\n"; }')
        self.assertEqual(servers, 3)
        self.assertEqual(config.count("include whitetext-e2e-dav.conf;"), servers)
        dav = (e2e.PEER_DIR / "nginx-dav.conf").read_text()
        self.assertIn(f"location {extensions.PEER_DAV_PATH} {{", dav)
        dockerfile = (e2e.PEER_DIR / "nginx.Dockerfile").read_text()
        self.assertIn("COPY nginx-dav.conf /etc/nginx/whitetext-e2e-dav.conf", dockerfile)

    def test_httpd_sends_early_hints(self) -> None:
        config = (e2e.PEER_DIR / "httpd.conf").read_text()
        self.assertIn(
            f'<Location "{extensions.HINTS_PATH}">\n'
            f'    H2EarlyHint Link "{extensions.HINTS_LINK}"\n</Location>',
            config,
        )
        self.assertIn("H2EarlyHints on", config)

    def test_httpd_serves_webdav(self) -> None:
        config = (e2e.PEER_DIR / "httpd.conf").read_text()
        directory = f"/usr/local/apache2/whitetext-e2e{extensions.PEER_DAV_PATH.rstrip('/')}"
        self.assertIn(f"<Directory {directory}>\n    Dav On\n</Directory>", config)
        self.assertIn("LoadModule dav_fs_module", config)


if __name__ == "__main__":
    unittest.main()
