# Contributing to hypertxt

hypertxt is a Rust HTTP library project in initial development. Its crates
are unreleased and have no stable API or support commitment yet. This
document is the source of truth for contributor workflow;
[AGENTS.md](AGENTS.md) provides agent orientation and
[Architecture](docs/Architecture.md) the design.

## Repository layout

Root documents describe the project and its policies. Rust crates live in
`crates/`, technical documentation in `docs/`, CI helpers in `scripts/ci/`,
the Docker end-to-end harness in `tests/e2e/`, and GitHub automation in
`.github/`. Do not create empty runtime directories
or modules to imply an architecture: [Architecture](docs/Architecture.md)
records the intended structure until code lands.

Use repository-relative paths in documentation and contribution
descriptions.

## Contribution workflow

1. Identify the affected behavior and applicable policies before editing.
2. Make the smallest coherent change. Deliver a larger change as a chain of
   small pull requests, each based on the previous one (stacked pull
   requests), so that each step can be reviewed on its own.
3. Add regression coverage for changed behavior. Do not remove or suppress
   tests merely to make CI pass.
4. Update documentation for behavior, compatibility, tooling, and workflow
   changes.
5. Run applicable checks and report failures, omissions, and environmental
   limits.
6. Clean up generated files and resources; review the complete diff before
   landing.

## Local checks

Run from the repository root. The toolchain is pinned to the MSRV by
`rust-toolchain.toml`:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --all-features --no-deps --locked
git diff --check
```

The `hypertxt` crate must also build with each protocol feature alone and
with none:

```sh
cargo clippy -p hypertxt --no-default-features --locked -- -D warnings
cargo clippy -p hypertxt --no-default-features --features h1 --locked -- -D warnings
cargo clippy -p hypertxt --no-default-features --features h2 --locked -- -D warnings
```

Repository checks (Python 3.11 or newer, and
[actionlint](https://github.com/rhysd/actionlint) 1.7.12):

```sh
python3 -B scripts/ci/check_msrv.py --repo-root .
python3 -B scripts/release/release_contract.py check-dev "$(git rev-parse HEAD)"
python3 -B -m unittest discover -s tests/scripts -p 'test_*.py'
python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'
actionlint -shellcheck= -pyflakes=
```

The Docker end-to-end matrix needs Docker and the musl target of the host;
see [Docker end-to-end tests](tests/e2e/README.md):

```sh
python3 -B tests/e2e/e2e.py run --arch amd64 --suite nginx
```

Docker checks must be reproducible locally and in CI. Use run-specific names
or labels, clean up only the resources a run created, and never use broad
prune commands.

## Continuous integration

The [Rust workflow](.github/workflows/rust.yml) runs on every push and pull
request and weekly:

- formatting, Clippy (workspace and each `hypertxt` feature set) and
  documentation on the pinned toolchain;
- the MSRV job, which checks that `rust-version` and `rust-toolchain.toml`
  agree and builds and tests with exactly that version;
- the unit test matrix: the MSRV and stable on Linux x86-64, Linux aarch64,
  macOS and Windows, plus beta and nightly on Linux x86-64 (nightly failures
  do not fail the run);
- packaging of the released crates, staged as a release would be
  (`release_contract.py package-check`);
- `cargo deny` with a checksum-pinned binary.

The [Docker E2E workflow](.github/workflows/e2e.yml) runs the
[end-to-end matrix](tests/e2e/README.md) (nginx and Apache httpd with curl,
on x86-64 and aarch64 runners). A
version tag creates a draft GitHub release, and publishing it uploads the
crates to crates.io with Trusted Publishing
([releases](docs/Maintenance.md#releases)).

The [repository checks](.github/workflows/check.yml) run actionlint, the
MSRV consistency check, the release script tests and the development
version check, and look for whitespace errors. Third-party Actions
are pinned to full commit SHAs and downloaded tools to verified SHA-256
checksums ([maintenance](docs/Maintenance.md#ci-and-automation)).

## Commit messages and signatures

All contribution commits must be cryptographically signed. Use Conventional
Commits with an imperative summary:

```text
<type>(<scope>): <subject>
```

Types: `feat`, `fix`, `chore`, `docs`, `ci`, `refactor`, `security`,
`tests`, or `perf`. Choose a responsibility-based scope. Put literal
identifiers, paths, and commands in inline code spans when used in prose.

## LLM assistance notices

If any LLM agent participated in preparing or reviewing a contribution,
disclose that assistance on each affected commit, issue, comment, pull
request, review, or other account-authored contribution with an
`Assisted-by` trailer or notice identifying the actual agent, for example:

```text
Assisted-by: Claude Code
```

Review by a person does not remove the notice requirement.

## Security requirements

Follow [SECURITY.md](SECURITY.md) for undisclosed findings. Do not expose an
unpatched vulnerability through public issues, PRs, logs, or commit
descriptions.

Treat peer-controlled protocol bytes (request and status lines, header
fields, frames, compressed header blocks, bodies) as untrusted. Bound the
memory, buffering and CPU work a peer can cause, reject malformed messages
safely, and do not add externally reachable panics. First-party Rust denies
`unsafe` code (`unsafe_code = "deny"` in the workspace lints); an exception
needs a documented narrow scope, safety invariants and a named reviewer.

Review direct and transitive dependencies, features, sources, build scripts,
licences, maintenance, and unsafe code before adding them; record the
review in [maintenance](docs/Maintenance.md#dependencies).

## Pull request checklist

- Explain the behavior change, affected area, and compatibility implications.
- Use signed Conventional Commits and disclose every LLM-assisted
  contribution.
- Include relevant tests, documentation, and exact validation results or
  limits.
- Review dependency, unsafe-code, MSRV and release requirements when
  applicable.

Public contributions are made under the repository's
[Apache-2.0 license](LICENSE).
