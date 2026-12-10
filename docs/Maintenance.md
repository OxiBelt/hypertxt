# Maintenance

## Current baseline

hypertxt has a Cargo workspace (`hypertxt-core`, `hypertxt-h1`,
`hypertxt-h2`, the unpublished placeholder `hypertxt-h3`, the crate
applications depend on, `hypertxt`, and the unpublished end-to-end peer
`hypertxt-e2e`) described in
[Architecture](Architecture.md), with no published releases. The
[contributor guide](../CONTRIBUTING.md) owns workflow and commit rules; the
[security policy](../SECURITY.md) owns disclosure and support.

## Rust toolchain and MSRV

The MSRV is Rust 1.100.0. It appears in two places that must stay equal:
`rust-version` in the workspace `Cargo.toml` (inherited by every crate) and
`channel` in `rust-toolchain.toml`, which pins the toolchain of local builds
to the MSRV. Raising the MSRV is a deliberate change: update both in the same
commit and note it in the release notes.

`Cargo.lock` is committed and every check runs with `--locked`.

## CI and automation

The workflows are described in the
[contributor guide](../CONTRIBUTING.md#continuous-integration). Pin
third-party Actions to full commit SHAs with release comments, and
downloaded tools to explicit versions with SHA-256 checksums from the
official upstream release. Jobs get `contents: read` unless they need more,
and checkouts do not persist credentials.

Dependabot proposes weekly updates of the GitHub Actions and Cargo
dependencies and of the digest-pinned images of the
[end-to-end peers](../tests/e2e/README.md). Review the generated changes
before merging; there is no automatic merge.

## Dependencies

The workspace has no external dependencies yet. `deny.toml` holds the policy
that `cargo deny` applies to any that are added (advisories, licences, bans,
sources). Review each new direct and transitive dependency for its features,
sources, build scripts, licences, maintenance and `unsafe` code, and record
the reason for it here.

## Releases

All published crates share the workspace version and pin each other exactly
(`version = "=x.y.z"` in `[workspace.dependencies]`), so they are always
released together. A crate opts in to publication with `publish = true` in
its manifest; the workspace default is `publish = false`. `hypertxt-h3` stays
unpublished until HTTP/3 is implemented.

The publication order follows the dependency graph: `hypertxt-core`, then
`hypertxt-h1` and `hypertxt-h2`, then `hypertxt`. `cargo publish --workspace`
publishes in that order and skips unpublished crates.

Before a release:

1. Record API, protocol, feature and MSRV changes in the release notes.
2. Validate the exact candidate revision with all applicable checks.
3. Create a signed annotated SemVer tag at that revision. Tags become
   immutable once pushed; fix mistakes with a new version, never a retag.
4. Review the package contents (`cargo package --workspace --list`).
