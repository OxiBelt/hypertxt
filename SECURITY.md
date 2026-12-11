# Security policy

## Scope and support

hypertxt is a Rust HTTP library project in initial development. It is
unreleased, unaudited and carries no production-readiness claim. Public APIs
may change. `main` is the supported development branch for triage and fixes;
no released versions or backport commitments exist yet. The support policy
is established before the first release (docs/Maintenance.md#releases).

Reports affecting repository code, documentation, dependency choices, build
and CI configuration, or published artifacts are in scope when they establish
a realistic unsafe outcome.

## Threat boundaries

These are requirements for design and review, not claims that the controls
are implemented:

- Treat peer-controlled protocol data as untrusted: HTTP/1.1 message syntax
  and body framing (request smuggling through conflicting `Content-Length`
  and `Transfer-Encoding`), HTTP/2 frames, HPACK header blocks, stream and
  flow-control state, and the `Upgrade` mechanism.
- Bound the memory, buffering, CPU work and concurrency a peer can cause
  (header size and count, stream count, decompression, rapid reset and
  similar resource exhaustion).
- Security failures must produce safe errors, not silent acceptance or
  externally reachable panics.
- Preserve build and release integrity across dependencies, build scripts,
  Actions, tool downloads and publication credentials.

## Private reporting

Use [GitHub private vulnerability
reporting](https://github.com/OxiBelt/hypertxt/security/advisories/new). Do
not disclose an unpatched vulnerability in public issues, discussions, pull
requests, commits, or CI artifacts.

Include the affected revision or release, relevant configuration and
platform, attacker prerequisites, impact, and a minimal safe reproduction
when available. Sanitize logs and never submit credentials or secret keys.

## Response and disclosure

Maintainers validate reports and coordinate remediation privately. There are
no guaranteed response deadlines. Reporters are credited with their consent.
