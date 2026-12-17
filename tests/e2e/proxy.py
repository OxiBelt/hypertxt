"""Scenarios of proxies and tunnels: Forwarded (RFC 7239), Proxy-Status
(RFC 9209), CDN-Loop (RFC 8586), well-known URIs (RFC 8615), UDP
proxying (RFC 9297, RFC 9298), TCP proxying (CONNECT-TCP,
draft-ietf-httpbis-connect-tcp-18) and binary HTTP messages (RFC 9292).

`e2e.py` adds them to every suite, as `Scenario.extension`, for the
cleartext protocols whitetext has (`http1`, `h2c`). The server is
`whitetext-e2e proxy-server` (`crates/whitetext-e2e/src/proxy.rs`),
reachable as `whitetext-proxy-<protocol>` on port `WHITETEXT_PORT`:

- `well-known`: `GET /.well-known/whitetext-e2e` from curl and from the
  whitetext client gets `WELL_KNOWN_BODY`; curl's `POST` there gets 405;
- `cdn-loop`: curl's request whose `CDN-Loop` already names the peer gets
  502 with `Proxy-Status: whitetext-e2e; error=proxy_loop_detected`;
- `proxy-status`: curl's `GET /unreachable`, which the peer forwards to a
  host that does not resolve, gets 502 with `error=dns_error`;
- `bhttp`: curl posts a binary request, encoded here, to `/gateway`; the
  peer sends it to the suite's server and answers with the binary
  response, decoded here, which must be 200 with `BODY`;
- `connect-udp`: `whitetext-e2e udp-client` opens a UDP tunnel through
  the peer to its own UDP echo and gets `echo:` and `BODY` back;
- `connect-tcp`: `whitetext-e2e tcp-client` opens a TCP tunnel through
  the peer to its own TCP echo, sends `BODY` and `FINAL_DATA` (a FIN),
  reads `echo:` and `BODY` until the echo's `FINAL_DATA`, then asks for a
  prohibited destination and gets 403 with
  `Proxy-Status: ...; error=destination_ip_prohibited`;
- `forwarded`: curl through the suite's server, a reverse proxy on
  `SUITE_PROXY_PORT` that adds `Forwarded` (`peer/nginx.conf`,
  `peer/httpd.conf`), to `/forwarded`, which the peer answers with the
  field as it parsed it.

`connect-udp` and `connect-tcp` also run through the suite's proxy with
HTTP/1.1, which passes the `Upgrade` on (nginx with `$http_upgrade`,
httpd with `upgrade=connect-udp` and `upgrade=connect-tcp` on the
templates' paths), as a CONNECT-TCP gateway must (§5.3). nginx takes a
100 (Continue) for the final response, so it sends CONNECT-TCP requests
to the peer's proxy under `/no-continue`, which sends none. Neither proxy
speaks the extended `CONNECT` of HTTP/2 to a
backend, so `h2c` tunnels go to the peer directly.

This module builds commands and checks outputs; `e2e.py` runs them.
"""

from __future__ import annotations

import json
import re
import subprocess

PROXY_EXTENSIONS = (
    "well-known", "cdn-loop", "proxy-status", "bhttp", "connect-udp", "connect-tcp",
    "forwarded",
)

# The protocols of the scenarios.
PROTOCOLS = ("http1", "h2c")

WHITETEXT_PORT = 8080
# The suites' reverse proxy to `whitetext-proxy-http1` (HTTP/1.1).
SUITE_PROXY_PORT = 8083
BACKEND = "http1"

ID = "whitetext-e2e"
WELL_KNOWN_PATH = "/.well-known/whitetext-e2e"
WELL_KNOWN_BODY = "whitetext-e2e well-known\n"
UDP_TARGET = "127.0.0.1:9000"
TEMPLATE_PATH = "/.well-known/masque/udp/{target_host}/{target_port}/"
TCP_TARGET = "127.0.0.1:9001"
TCP_TEMPLATE_PATH = "/.well-known/masque/tcp/{target_host}/{target_port}/"
# The status and `Proxy-Status` error of the peer's refusal of a
# prohibited TCP destination (§4.2).
TCP_REFUSAL = "403 destination_ip_prohibited"
# The `by` node each suite's proxy names itself with in `Forwarded`.
SUITE_BY = {"nginx": "_nginx", "httpd": "_httpd"}


def host(protocol: str) -> str:
    """The network alias of the peer's proxy server of `protocol`."""
    return f"whitetext-proxy-{protocol}"


def scenarios(suite: str, protocols: list[str]) -> list[tuple[str, str, str, str, str]]:
    """The proxy scenarios of a suite as (name, protocol, client, server,
    extension); `server` is "whitetext", or "peer" through the suite's
    proxy."""
    result = []
    for protocol in protocols:
        if protocol not in PROTOCOLS:
            continue
        for client, extension in (
            ("curl", "well-known"), ("whitetext", "well-known"), ("curl", "cdn-loop"),
            ("curl", "proxy-status"), ("curl", "bhttp"), ("whitetext", "connect-udp"),
            ("whitetext", "connect-tcp"),
        ):
            result.append((
                f"{client} -> whitetext ({protocol}, {extension})",
                protocol, client, "whitetext", extension,
            ))
    if BACKEND in protocols:
        for client, extension in (
            ("curl", "forwarded"), ("whitetext", "connect-udp"), ("whitetext", "connect-tcp"),
        ):
            result.append((
                f"{client} -> {suite} -> whitetext ({BACKEND}, {extension})",
                BACKEND, client, "peer", extension,
            ))
    return result


# Binary HTTP (RFC 9292), written here independently of whitetext.

def varint(value: int) -> bytes:
    """A QUIC variable-length integer (RFC 9000 §16), shortest form."""
    for length, prefix in ((1, 0x00), (2, 0x40), (4, 0x80), (8, 0xC0)):
        if value < 1 << (8 * length - 2):
            encoded = bytearray(value.to_bytes(length, "big"))
            encoded[0] |= prefix
            return bytes(encoded)
    raise ValueError(f"{value} is too large for a variable-length integer")


def prefixed(data: bytes) -> bytes:
    return varint(len(data)) + data


def encode_request(method: str, scheme: str, authority: str, path: str,
                   fields: list[tuple[str, str]]) -> bytes:
    """A known-length binary request without content or trailers."""
    lines = b"".join(prefixed(n.encode()) + prefixed(v.encode()) for n, v in fields)
    return (
        varint(0) + prefixed(method.encode()) + prefixed(scheme.encode())
        + prefixed(authority.encode()) + prefixed(path.encode())
        + prefixed(lines) + prefixed(b"") + prefixed(b"")
    )


class Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def at_end(self) -> bool:
        return self.pos >= len(self.data)

    def varint(self) -> int:
        first = self.data[self.pos]
        length = 1 << (first >> 6)
        value = first & 0x3F
        for byte in self.data[self.pos + 1:self.pos + length]:
            value = (value << 8) | byte
        if self.pos + length > len(self.data):
            raise ValueError("truncated integer")
        self.pos += length
        return value

    def prefixed(self) -> bytes:
        length = self.varint()
        if self.pos + length > len(self.data):
            raise ValueError("truncated field")
        data = self.data[self.pos:self.pos + length]
        self.pos += length
        return data


def fields(section: bytes) -> list[tuple[str, str]]:
    reader = Reader(section)
    result = []
    while not reader.at_end():
        name = reader.prefixed().decode()
        result.append((name, reader.prefixed().decode("latin-1")))
    return result


def decode_response(data: bytes) -> tuple[list[int], int, list[tuple[str, str]], bytes]:
    """A known-length binary response: the interim statuses, the final
    status, its fields and the content (trailing parts may be cut)."""
    reader = Reader(data)
    if reader.varint() != 1:
        raise ValueError("not a known-length response")
    interim = []
    while True:
        status = reader.varint()
        section = fields(reader.prefixed())
        if status >= 200:
            break
        interim.append(status)
    content = b"" if reader.at_end() else reader.prefixed()
    return interim, status, section, content


# Running the scenarios.

def curl_bytes(network: str, volume: str, image: str, flags: tuple[str, ...],
               args: tuple[str, ...], data: bytes = b"") -> tuple[int, bytes, str]:
    """Run curl with `data` on its standard input; output as bytes."""
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", network,
         "--volume", f"{volume}:/pki:ro", image,
         "--silent", "--show-error", "--max-time", "15", *flags, *args],
        input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    return result.returncode, result.stdout, result.stderr.decode(errors="replace")


# curl's `--write-out` of the scenarios that check a status and fields:
# a newline, the status, the version and the fields as JSON.
WRITE_OUT = "\n%{http_code} %{http_version}\n%{header_json}"


def curl_arguments(extension: str, url: str) -> tuple[str, ...]:
    """The arguments of curl for the scenarios that only fetch `url`."""
    if extension == "cdn-loop":
        return ("--header", f"CDN-Loop: other.example, {ID}",
                "--write-out", WRITE_OUT, url)
    return ("--write-out", WRITE_OUT, url)


def split_write_out(output: str) -> tuple[str, int, str, dict]:
    """The body, status, version and fields of a `WRITE_OUT` output."""
    body, brace, header_json = output.rpartition("\n{")
    body, _, status_line = body.rpartition("\n")
    code, _, version = status_line.partition(" ")
    headers = json.loads("{" + header_json) if brace else {}
    return body, int(code or 0), version, headers


def check_status_fields(extension: str, version: str, status: int, output: str,
                        errors: str) -> str | None:
    """Check a `cdn-loop` or `proxy-status` answer: 502 and the
    `Proxy-Status` of the peer with the expected error."""
    if status != 0:
        return f"curl exited with {status}: {errors.strip()}"
    try:
        _, code, negotiated, headers = split_write_out(output)
    except (ValueError, json.JSONDecodeError) as error:
        return f"unreadable curl output ({error}): {output!r}"
    error = "proxy_loop_detected" if extension == "cdn-loop" else "dns_error"
    values = headers.get("proxy-status", [])
    if negotiated != version or code != 502:
        return f"HTTP/{negotiated} {code}, expected HTTP/{version} 502"
    if not any(v.startswith(ID) and f"error={error}" in v for v in values):
        return f"Proxy-Status {values!r}, expected {ID} with error={error}"
    return None


def check_well_known(client: str, version: str, status: int, output: str,
                     errors: str) -> str | None:
    """`GET` gets `WELL_KNOWN_BODY`; curl's `POST` (its last line) 405."""
    if status != 0:
        return f"{client} exited with {status}: {errors.strip()}"
    if client == "curl":
        output, _, post = output.rpartition("\n")
        if post != "405":
            return f"POST got {post!r}, expected 405"
    body, _, negotiated = output.rpartition("\n")
    if negotiated != version or body != WELL_KNOWN_BODY:
        return f"HTTP/{negotiated} {body!r}, expected HTTP/{version} {WELL_KNOWN_BODY!r}"
    return None


def check_bhttp(version: str, status: int, output: str, errors: str, body: str) -> str | None:
    """The summary `run_bhttp` makes: version, interim statuses, final
    status and content of the binary response."""
    if status != 0:
        return f"curl exited with {status}: {errors.strip()}"
    expected = f"{version}\n[] 200 {body!r}"
    if output != expected:
        return f"read {output!r}, expected {expected!r}"
    return None


def summarize_bhttp(raw: bytes) -> tuple[int, str, str]:
    """Turn curl's output of a `bhttp` scenario (the binary response, a
    newline, the status and the version) into a summary for
    `check_bhttp`."""
    content, _, status_line = raw.rpartition(b"\n")
    code, _, version = status_line.decode(errors="replace").partition(" ")
    if code != "200":
        return 1, "", f"the gateway answered {code}: {content[:200]!r}"
    try:
        interim, status, _, body = decode_response(content)
    except (ValueError, IndexError, UnicodeDecodeError) as error:
        return 1, "", f"undecodable binary response ({error}): {content[:200]!r}"
    return 0, f"{version}\n{interim} {status} {body.decode(errors='replace')!r}", ""


def check_udp(version: str, status: int, output: str, errors: str, body: str) -> str | None:
    if status != 0:
        return f"udp-client exited with {status}: {errors.strip()}"
    expected = f"echo:{body}\n{version}"
    if output != expected:
        return f"read {output!r}, expected {expected!r}"
    return None


def check_tcp(version: str, status: int, output: str, errors: str, body: str) -> str | None:
    """The echo of the TCP tunnel, the refusal of the prohibited
    destination, and the HTTP version."""
    if status != 0:
        return f"tcp-client exited with {status}: {errors.strip()}"
    expected = f"echo:{body}\n{TCP_REFUSAL}\n{version}"
    if output != expected:
        return f"read {output!r}, expected {expected!r}"
    return None


FORWARDED_LINE = re.compile(
    r"for=(?P<for>\d{1,3}(?:\.\d{1,3}){3});by=(?P<by>_[A-Za-z0-9._-]+);proto=http"
)


def check_forwarded(suite: str, status: int, output: str, errors: str) -> str | None:
    """The peer's answer to `/forwarded` through the suite's proxy: one
    element naming the client by its IPv4 address and the proxy by its
    obfuscated identifier (the peer writes `for`, `by`, `host`, `proto`
    in that order)."""
    if status != 0:
        return f"curl exited with {status}: {errors.strip()}"
    body, _, negotiated = output.rpartition("\n")
    lines = body.splitlines()
    if negotiated != "1.1" or len(lines) != 1:
        return f"HTTP/{negotiated} {body!r}, expected HTTP/1.1 and one element"
    match = FORWARDED_LINE.fullmatch(lines[0])
    if match is None or match["by"] != SUITE_BY[suite]:
        return f"element {lines[0]!r}, expected for=<IPv4>;by={SUITE_BY[suite]};proto=http"
    return None
