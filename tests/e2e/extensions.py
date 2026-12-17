"""Scenarios of HTTP extensions: WebDAV (RFC 4918) and Early Hints (RFC 8297).

`e2e.py` adds them to every suite next to its plain scenarios, as
`Scenario.extension`:

- `webdav`: a client runs the steps of `STEPS` in a new collection of a
  WebDAV server and checks every answer. curl runs them one request at a
  time; `whitetext-e2e dav-client` runs them with the whitetext WebDAV
  client and prints the name of each step that passed. The servers are
  the suites' own (nginx's WebDAV module, Apache httpd's mod_dav, see
  `peer/`) and `whitetext-e2e dav-server`, the whitetext file system server.
  A server's profile says which steps it supports: nginx only has the
  methods that change the namespace (`basic`); Apache httpd also has
  properties and locks (`class2`, RFC 4918 compliance class 2); the
  whitetext server also the WebDAV extensions it serves (`extensions`:
  extended `MKCOL`, quotas, `POST` to collections, the expand-property
  `REPORT`, `SEARCH` and a minimal `PROPPATCH`);
- `hints`: `GET HINTS_PATH` from a server that sends 103 (Early Hints)
  with `HINTS_LINK` before its final response: the plain `whitetext-e2e
  server`, and Apache httpd on HTTP/2 (`H2EarlyHint`, `SUITE_HINTS`).
  curl prints every response head it gets; `whitetext-e2e hints` prints the
  interim responses as `HINTS`, then the body and version as `client`.
  nginx sends Early Hints only from a proxied backend, and httpd none on
  HTTP/1.1, so those have no hints scenarios.

This module only builds commands and checks outputs; `e2e.py` runs them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# The body of the file the WebDAV steps write: the plain scenarios' body.
CONTENT = "whitetext-e2e\n"

EXTENSIONS = ("webdav", "hints")

# The WebDAV profiles: `extensions` servers run all steps, `class2` ones
# those without `Step.extension`, `basic` ones those without `Step.class2`
# either.
PROFILES = ("basic", "class2", "extensions")
# The profile of each suite's server, and of the whitetext server.
SUITE_PROFILES = {"nginx": "basic", "httpd": "class2"}
WHITETEXT_PROFILE = "extensions"

# Where the collections of the scenarios go, by server: the suites' servers
# serve WebDAV under `/dav/` (their other paths are read-only), the
# whitetext server from its root.
PEER_DAV_PATH = "/dav/"
WHITETEXT_DAV_PATH = "/"

# The whitetext WebDAV server: its port, and the empty directory it
# serves, a tmpfs owned by the user of the image.
WHITETEXT_DAV_PORT = 8080
WHITETEXT_DAV_ROOT = "/srv"
WHITETEXT_DAV_TMPFS = f"{WHITETEXT_DAV_ROOT}:uid=65532,gid=65532,mode=0700,size=16m"

HINTS_PATH = "/hints"
# The HTTP versions (`Protocol.version`) on which each suite's server sends
# Early Hints for `HINTS_PATH`.
SUITE_HINTS: dict[str, tuple[str, ...]] = {"nginx": (), "httpd": ("2",)}
HINTS_LINK = "</style.css>; rel=preload; as=style"
# What `whitetext-e2e hints` prints for the interim responses.
HINTS = f"103 {HINTS_LINK}\n"

NAMESPACE = "urn:whitetext-e2e"
XML_TYPE = 'application/xml; charset="utf-8"'
PROPFIND_ALL = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
)
PROPPATCH_COLOR = (
    '<?xml version="1.0" encoding="utf-8"?>'
    f'<D:propertyupdate xmlns:D="DAV:" xmlns:E="{NAMESPACE}">'
    "<D:set><D:prop><E:color>blue</E:color></D:prop></D:set>"
    "</D:propertyupdate>"
)
PROPFIND_COLOR = (
    '<?xml version="1.0" encoding="utf-8"?>'
    f'<D:propfind xmlns:D="DAV:" xmlns:E="{NAMESPACE}">'
    "<D:prop><E:color/></D:prop></D:propfind>"
)
MKCOL_EXTENDED = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<D:mkcol xmlns:D="DAV:"><D:set><D:prop>'
    "<D:resourcetype><D:collection/></D:resourcetype>"
    "<D:displayname>Ext</D:displayname>"
    "</D:prop></D:set></D:mkcol>"
)
PROPFIND_QUOTA = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/>'
    "<D:quota-available-bytes/><D:quota-used-bytes/></D:prop></D:propfind>"
)
# The slug of the member the `post` step adds.
POST_SLUG = "note.txt"
REPORT_EXPAND = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<D:expand-property xmlns:D="DAV:">'
    '<D:property name="getcontentlength"/></D:expand-property>'
)
# A search of the collection (".", relative to the request URI) for files
# of the steps' content's length.
SEARCH_LENGTH = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<D:searchrequest xmlns:D="DAV:"><D:basicsearch>'
    "<D:select><D:prop><D:getcontentlength/></D:prop></D:select>"
    "<D:from><D:scope><D:href>.</D:href><D:depth>1</D:depth></D:scope></D:from>"
    "<D:where><D:eq><D:prop><D:getcontentlength/></D:prop>"
    f"<D:literal>{len(CONTENT)}</D:literal></D:eq></D:where>"
    "</D:basicsearch></D:searchrequest>"
)
PROPPATCH_SHADE = (
    '<?xml version="1.0" encoding="utf-8"?>'
    f'<D:propertyupdate xmlns:D="DAV:" xmlns:E="{NAMESPACE}">'
    "<D:set><D:prop><E:shade>dark</E:shade></D:prop></D:set>"
    "</D:propertyupdate>"
)
LOCKINFO = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope>'
    "<D:locktype><D:write/></D:locktype></D:lockinfo>"
)


@dataclass(frozen=True)
class Step:
    """One request of the WebDAV scenarios and what its answer must be."""

    name: str
    method: str
    # The member of the collection the request is for; "" for the
    # collection itself.
    member: str
    # The statuses that pass.
    statuses: tuple[int, ...]
    # Request fields; `{base}` is the collection's URL and `{token}` the
    # lock token that the `lock` step got.
    headers: tuple[str, ...] = ()
    body: str | None = None
    # Text the response body must contain.
    contains: tuple[str, ...] = ()
    # Text the response body must not contain.
    excludes: tuple[str, ...] = ()
    # Regular expressions the response body must match.
    patterns: tuple[str, ...] = ()
    # How many `DAV:response` elements a multi-status body must have.
    responses: int | None = None
    # Response fields (lower-case name, text) whose value must contain the
    # text; the names must be in `CURL_FIELDS`.
    fields: tuple[tuple[str, str], ...] = ()
    # Whether only `class2` and `extensions` servers run the step:
    # properties and locks.
    class2: bool = False
    # Whether only `extensions` servers run the step: the WebDAV
    # extensions.
    extension: bool = False
    # Whether the response body must be `CONTENT`.
    content: bool = False
    # The statuses that pass on a `basic` server, if they differ.
    basic_statuses: tuple[int, ...] | None = None

    def passes(self, profile: str, status: int) -> bool:
        if profile == "basic" and self.basic_statuses is not None:
            return status in self.basic_statuses
        return status in self.statuses


# The response fields curl writes after the status and version of a step,
# for the checks of `CurlSession.check` and `Step.fields`.
CURL_FIELDS = ("lock-token", "dav", "dasl", "preference-applied", "location")

# nginx answers `COPY` and `MOVE` of a file with 204 (No Content) also when
# the destination did not exist, where RFC 4918 §9.8.5 and §9.9.4 ask for
# 201 (Created); the `basic` profile accepts either.
NGINX_TRANSFER = (201, 204)


STEPS: tuple[Step, ...] = (
    Step("mkcol", "MKCOL", "", (201,)),
    Step("options", "OPTIONS", "", (200, 204), class2=True),
    Step("put", "PUT", "a.txt", (201,),
         headers=("Content-Type: text/plain",), body=CONTENT),
    Step("get", "GET", "a.txt", (200,), content=True),
    Step("propfind", "PROPFIND", "", (207,),
         headers=("Depth: 1", f"Content-Type: {XML_TYPE}"), body=PROPFIND_ALL,
         contains=("a.txt<", f"getcontentlength>{len(CONTENT)}<"), class2=True),
    Step("proppatch", "PROPPATCH", "a.txt", (207,),
         headers=(f"Content-Type: {XML_TYPE}",), body=PROPPATCH_COLOR,
         contains=(" 200 ",), class2=True),
    Step("propfind-dead", "PROPFIND", "a.txt", (207,),
         headers=("Depth: 0", f"Content-Type: {XML_TYPE}"), body=PROPFIND_COLOR,
         contains=(">blue<",), class2=True),
    Step("options-ext", "OPTIONS", "", (200, 204),
         fields=(("dav", "extended-mkcol"), ("dasl", "<DAV:basicsearch>")),
         extension=True),
    Step("mkcol-ext", "MKCOL", "ext/", (201,),
         headers=(f"Content-Type: {XML_TYPE}",), body=MKCOL_EXTENDED, extension=True),
    Step("propfind-quota", "PROPFIND", "ext/", (207,),
         headers=("Depth: 0", f"Content-Type: {XML_TYPE}"), body=PROPFIND_QUOTA,
         contains=(">Ext<", "quota-used-bytes>", "quota-available-bytes>"),
         patterns=(r"quota-used-bytes>[0-9]+<", r"quota-available-bytes>[0-9]+<"),
         extension=True),
    Step("post", "POST", "", (201,),
         headers=("Content-Type: text/plain", f"Slug: {POST_SLUG}"), body=CONTENT,
         fields=(("location", f"/{POST_SLUG}"),), extension=True),
    Step("get-posted", "GET", POST_SLUG, (200,), content=True, extension=True),
    Step("report", "REPORT", "a.txt", (207,),
         headers=(f"Content-Type: {XML_TYPE}",), body=REPORT_EXPAND,
         contains=(f"getcontentlength>{len(CONTENT)}<",), extension=True),
    Step("search", "SEARCH", "", (207,),
         headers=(f"Content-Type: {XML_TYPE}",), body=SEARCH_LENGTH,
         contains=("a.txt<", f"{POST_SLUG}<"), excludes=("ext/<",),
         responses=2,
         extension=True),
    Step("proppatch-minimal", "PROPPATCH", "a.txt", (204,),
         headers=(f"Content-Type: {XML_TYPE}", "Prefer: return=minimal"),
         body=PROPPATCH_SHADE, fields=(("preference-applied", "return=minimal"),),
         extension=True),
    Step("copy", "COPY", "a.txt", (201,),
         headers=("Destination: {base}b.txt", "Overwrite: F"),
         basic_statuses=NGINX_TRANSFER),
    Step("move", "MOVE", "b.txt", (201,),
         headers=("Destination: {base}c.txt", "Overwrite: F"),
         basic_statuses=NGINX_TRANSFER),
    Step("get-moved", "GET", "c.txt", (200,), content=True),
    Step("get-source", "GET", "b.txt", (404,)),
    Step("lock", "LOCK", "a.txt", (200,),
         headers=("Depth: 0", "Timeout: Second-60", f"Content-Type: {XML_TYPE}"),
         body=LOCKINFO, contains=("{token}",), class2=True),
    Step("put-locked", "PUT", "a.txt", (423,),
         headers=("Content-Type: text/plain",), body=CONTENT, class2=True),
    Step("put-token", "PUT", "a.txt", (204,),
         headers=("Content-Type: text/plain", "If: (<{token}>)"), body=CONTENT,
         class2=True),
    Step("unlock", "UNLOCK", "a.txt", (204,),
         headers=("Lock-Token: <{token}>",), class2=True),
    Step("delete", "DELETE", "", (204,)),
    Step("get-deleted", "GET", "c.txt", (404,)),
)


def steps(profile: str) -> list[Step]:
    """The steps a server of `profile` runs, in order."""
    if profile not in PROFILES:
        raise ValueError(f"unknown WebDAV profile {profile!r}")
    if profile == "extensions":
        return list(STEPS)
    return [
        step for step in STEPS
        if not step.extension and (profile == "class2" or not step.class2)
    ]


def collection(server_path: str, client: str, protocol: str) -> str:
    """The path of a scenario's collection: one per client and protocol, so
    the scenarios of a run never share one."""
    return f"{server_path}{client}-{protocol}/"


@dataclass
class CurlSession:
    """The state of the curl steps of one scenario."""

    # The collection's URL, with its final `/`.
    base: str
    profile: str
    # The HTTP version every answer must have, as curl's `%{http_version}`.
    version: str
    token: str | None = None
    passed: list[str] = field(default_factory=list)

    def arguments(self, step: Step) -> list[str]:
        """curl's arguments for `step`, after the protocol's."""
        arguments = ["--request", step.method]
        for header in step.headers:
            if "{token}" in header and self.token is None:
                raise ValueError(f"step {step.name} needs the lock token")
            value = header.replace("{base}", self.base)
            arguments += ["--header", value.replace("{token}", self.token or "")]
        if step.body is not None:
            arguments += ["--data-binary", step.body]
        # The status and the fields some steps check, after the body.
        fields = "".join(f"\n%header{{{name}}}" for name in CURL_FIELDS)
        arguments += [
            "--write-out",
            "\n%{http_code}\n%{http_version}" + fields,
            self.base + step.member,
        ]
        return arguments

    def check(self, step: Step, status: int, output: str, errors: str) -> str | None:
        """Check curl's result for `step`; return the failure, or None."""
        if status != 0:
            return f"curl exited with {status}: {errors.strip()}"
        body, code, version, fields = split_curl_output(output)
        if code == 0:
            return f"no status in curl's output {output!r}"
        if version != self.version:
            return f"HTTP/{version}, expected HTTP/{self.version}"
        if not step.passes(self.profile, code):
            return f"{step.method} answered {code}: {body!r}"
        if step.content and body != CONTENT:
            return f"body {body!r}, expected {CONTENT!r}"
        if step.name == "options":
            dav = fields["dav"]
            if not {"1", "2"} <= {part.strip() for part in dav.split(",")}:
                return f"DAV: {dav!r}, expected classes ['1', '2']"
        if step.name == "lock":
            lock_token = fields["lock-token"]
            token = lock_token.strip()
            if not (token.startswith("<") and token.endswith(">") and len(token) > 2):
                return f"Lock-Token: {lock_token!r}"
            self.token = token[1:-1]
        for name, text in step.fields:
            if text not in fields[name]:
                return f"no {text!r} in {name}: {fields[name]!r}"
        for text in step.contains:
            text = text.replace("{token}", self.token or "")
            if text not in body:
                return f"no {text!r} in {body!r}"
        for text in step.excludes:
            if text in body:
                return f"{text!r} in {body!r}"
        for pattern in step.patterns:
            if not re.search(pattern, body):
                return f"no match of {pattern!r} in {body!r}"
        if step.responses is not None:
            count = len(re.findall(r"<(?:[A-Za-z_][\w.-]*:)?response>", body))
            if count != step.responses:
                return f"{count} responses, expected {step.responses}: {body!r}"
        self.passed.append(step.name)
        return None


def split_curl_output(output: str) -> tuple[str, int, str, dict[str, str]]:
    """The body, status, HTTP version and `CURL_FIELDS` of a curl step's
    output; the status is 0 if the output has none."""
    parts = output.rsplit("\n", 2 + len(CURL_FIELDS))
    if len(parts) != 3 + len(CURL_FIELDS):
        return output, 0, "", dict.fromkeys(CURL_FIELDS, "")
    body, code, version, *values = parts
    try:
        status = int(code)
    except ValueError:
        status = 0
    return body, status, version, dict(zip(CURL_FIELDS, values))


def check_webdav(
    client: str, profile: str, status: int, output: str, errors: str
) -> str | None:
    """Check a WebDAV scenario: every step of `profile` passed, in order.
    `output` names the steps that passed, one per line, as
    `whitetext-e2e dav-client` prints them and `e2e.py` collects them from
    the curl steps."""
    expected = [step.name for step in steps(profile)]
    passed = output.split()
    if status != 0 or passed != expected:
        done = ", ".join(passed) or "no step"
        return f"{client} exited with {status} after {done}: {errors.strip()}"
    return None


def curl_hints_arguments() -> list[str]:
    """curl's arguments that print every response head, then the body and
    the version."""
    return ["--fail", "--dump-header", "-", "--write-out", "\n%{http_version}"]


def check_hints(
    client: str, version: str, status: int, output: str, errors: str
) -> str | None:
    """Check a client's result for `GET HINTS_PATH`."""
    if status != 0:
        return f"{client} exited with {status}: {errors.strip()}"
    rest, _, negotiated = output.rpartition("\n")
    if negotiated != version:
        return f"HTTP/{negotiated}, expected HTTP/{version}"
    if client == "whitetext":
        if rest != HINTS + CONTENT:
            return f"read {rest!r}, expected {HINTS + CONTENT!r}"
        return None
    # curl: the heads, each ended by an empty line, then the body.
    heads = rest.replace("\r\n", "\n").split("\n\n")
    body = heads.pop()
    if body != CONTENT or len(heads) != 2:
        return f"read {rest!r}, expected a 103 and a final head, then {CONTENT!r}"
    interim = heads[0].split("\n")
    links = [line.split(":", 1)[1].strip() for line in interim[1:]
             if line.lower().startswith("link:")]
    if interim[0].split()[1:2] != ["103"] or links != [HINTS_LINK]:
        return f"interim response {heads[0]!r}, expected 103 with Link {HINTS_LINK!r}"
    if heads[1].split()[1:2] != ["200"]:
        return f"final response {heads[1]!r}, expected 200"
    return None
