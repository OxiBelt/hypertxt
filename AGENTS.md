# Agent guidance

hypertxt is a Rust HTTP library project with high-level and low-level APIs
for HTTP/1.1, HTTP/2 (`h2` and `h2c`) and, once the project's QUIC library
exists, HTTP/3. Its design is described in
[Architecture](docs/Architecture.md) and its status in
[Roadmap](docs/Roadmap.md).

## Source of truth

[CONTRIBUTING.md](CONTRIBUTING.md) governs contribution workflow, validation,
security requirements, signed commits, and LLM assistance notices. Follow it
when this orientation file diverges. See [maintenance](docs/Maintenance.md)
for the MSRV, dependency and release rules and [SECURITY.md](SECURITY.md) for
reporting and disclosure.

Current layout:

- Root Markdown files: project and contributor guidance; `CHANGELOG.md`
  holds the release notes.
- `crates/hypertxt/`: the crate applications depend on; the high-level API
  and, by feature, the low-level crates as `hypertxt::h1` and
  `hypertxt::h2`.
- `crates/hypertxt-core/`: protocol-independent HTTP types.
- `crates/hypertxt-h1/`: HTTP/1.1 low-level connection layer.
- `crates/hypertxt-h2/`: HTTP/2 low-level connection layer (`h2`, `h2c`).
- `crates/hypertxt-h3/`: HTTP/3 placeholder (unpublished, no items).
- `crates/hypertxt-e2e/`: HTTP peer of the Docker end-to-end tests (test
  tooling, not published).
- `docs/`: technical and maintenance documentation.
- `scripts/ci/`: CI helpers (toolchain installation, MSRV check).
- `scripts/release/`: release staging and crates.io index checks.
- `tests/scripts/`: tests of the release scripts.
- `tests/e2e/`: Docker end-to-end matrix and its harness tests.
- `.github/`: workflows, contribution templates, and update automation.

## Working principles

Inspect the affected code and policies before editing. Make bounded changes,
preserve documented behavior, and update tests and documentation together.
Report evidence separately from inference, including skipped checks and
limits. Deliver source changes as a chain of small pull requests, each based
on the previous one, rather than one large pull request.

The workspace version stays `0.0.0-dev` and nothing is published from the
development tree; releases are staged from tags
([releases](docs/Maintenance.md#releases)).

Do not add functionality to the scaffold crates outside the milestone that
owns it ([Roadmap](docs/Roadmap.md)), and do not implement HTTP/3 before the
QUIC library exists.

## Attribution and disclosure

Every LLM-assisted commit and account-authored issue, comment, PR, or review
needs the assistance notice required by CONTRIBUTING.md. Keep commit context
portable: no absolute host paths, session aliases, private evidence links,
credentials, or undisclosed vulnerability details.
