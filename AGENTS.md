# Agent guidance

whitetext is a Rust HTTP library project with high-level and low-level APIs
for HTTP/1.1, HTTP/2 (`h2` over TLS and `h2c` over cleartext TCP) and, once
the project's own QUIC library exists, HTTP/3. Its architecture is described
in [Architecture](docs/Architecture.md) and its status in
[Roadmap](docs/Roadmap.md). HTTP/1.1 is implemented without TLS (shared
types, the sans-I/O `whitetext-h1` layer and the Tokio client and server);
the other protocols are in progress or planned.

## Source of truth

[CONTRIBUTING.md](CONTRIBUTING.md) governs contribution workflow, validation,
security requirements, signed commits, and LLM assistance notices. Follow it
when this orientation file diverges. See [maintenance](docs/Maintenance.md)
for the MSRV, dependency and release prerequisites and
[SECURITY.md](SECURITY.md) for reporting and disclosure.

Current layout:

- Root Markdown files: project and contributor guidance; `CHANGELOG.md`
  holds the release notes.
- `crates/whitetext/`: the crate applications depend on; the high-level API
  and, by feature, the low-level crates as `whitetext::h1` and
  `whitetext::h2`.
- `crates/whitetext-core/`: protocol-independent HTTP types.
- `crates/whitetext-h1/`: HTTP/1.1 low-level connection layer.
- `crates/whitetext-h2/`: HTTP/2 low-level connection layer (`h2`, `h2c`).
- `crates/whitetext-security/`: sans-I/O HTTP security mechanisms
  (authentication schemes, message signatures, digests, encrypted content
  coding) behind a cryptography provider interface.
- `crates/whitetext-ws/`: WebSocket Protocol (RFC 6455) without I/O.
- `crates/whitetext-h3/`: HTTP/3 placeholder (unpublished, no items).
- `crates/whitetext-e2e/`: HTTP peer of the Docker end-to-end tests (test
  tooling, not published).
- `docs/`: technical and maintenance documentation.
- `scripts/ci/`: CI helpers (toolchain installation, MSRV check).
- `scripts/release/`: release staging and crates.io index checks.
- `scripts/fuzz/`: fuzz matrix planner, fuzz runner and the sealing of
  fuzz findings.
- `tests/scripts/`: portable repository checks and their regression tests.
- `tests/e2e/`: Docker end-to-end matrix and its harness tests.
- `fuzz/`: cargo-fuzz targets for the parsers, codecs and connection state
  machines, outside the workspace with its own lockfile
  ([Fuzz targets](fuzz/README.md)).
- `.agents/` (linked from `.claude/`): agent skills.
- `.cargo/config.toml`: Cargo build configuration (the x86-64-v3 CPU
  baseline, [CPU baseline](docs/Maintenance.md#cpu-baseline)).
- `.github/`: workflows, contribution templates, and update automation.

The workspace version stays `0.0.0-dev` and nothing is published from the
development tree; releases are staged from tags
([releases](docs/Maintenance.md#releases)). Do not add functionality to the
scaffold crates outside the milestone that owns it
([Roadmap](docs/Roadmap.md)), and do not implement HTTP/3 before the QUIC
library exists.

## Working principles

Inspect the affected code and policies before editing. Make bounded changes,
preserve documented behavior, and update tests and documentation together.
Report evidence separately from inference, including skipped checks and
limits. Never present successful documentation CI as validation of an HTTP
implementation. Deliver source changes as a chain of small pull requests,
each based on the previous one, rather than one large pull request.

Delegate only when useful tools are available and the task has a clear
boundary. Parallelize independent investigation; give write tasks
non-overlapping ownership. Require concise evidence and verification from
workers. Apply the mandatory
[independent review gate](CONTRIBUTING.md#independent-review) to substantive
behavior or safety changes in sensitive areas. If a suitable reviewer is
unavailable, continue useful preparation and testing but leave those changes
unlanded; report the gap rather than inventing a reviewer.

Use the [subagent delegation skill](.agents/skills/subagent-delegation/SKILL.md)
when delegation materially helps. It supports GPT and Claude workers in the
same application and is also discoverable by Codex and Claude Code. Keep roles
capability-based; resolve permitted model choices against the active runtime
rather than assuming particular model names or subscription capabilities
exist.

Start security review from a trustworthy baseline and cover the change plus
affected surrounding surfaces. Expand coverage when evidence warrants it;
record gaps explicitly. Do not run a monolithic repository scan by default.

## Attribution and disclosure

Every LLM-assisted commit and account-authored issue, comment, PR, or review
needs the assistance notice required by CONTRIBUTING.md. Keep commit context
portable: no absolute host paths, session aliases, private evidence links,
credentials, or undisclosed vulnerability details. When additional context is
useful, prefer publicly accessible tracked repository files, GitHub projects,
issues, pull requests and commits, published security advisories, and
official documentation. If no suitable public reference exists, explain the
context inline without citing inaccessible local or private material. Follow
the full [public reference policy](CONTRIBUTING.md#portable-public-references).

For validated report-worthy vulnerabilities, use one private repository
advisory per finding until disclosure is authorized. Preview the exact
payload and obtain explicit approval before submitting or publishing an
advisory. Verify identity, repository, immutable source revision, duplicates,
permissions, and visibility; read back writes. Do not request a CVE unless
explicitly authorized. If private reporting is unavailable, stop that
submission rather than using a public issue.
