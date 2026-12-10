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

### Trusted Publishing

The [release workflow](../.github/workflows/release.yml) publishes with
crates.io Trusted Publishing: the publish job requests a GitHub OIDC token
(`id-token: write`) and `rust-lang/crates-io-auth-action` exchanges it for a
short-lived crates.io token, which is revoked when the job ends. The
repository stores no crates.io token.

One-time setup, by a crates.io owner and a repository administrator:

1. crates.io accepts Trusted Publishing only for crates that already exist,
   so publish the first version of each published crate manually, from a
   clean checkout of the tagged revision, with a short-lived API token
   limited to `publish-new` (`cargo publish --workspace --locked`). Revoke
   the token afterwards.
2. On crates.io, add a GitHub Trusted Publisher to each published crate
   (`hypertxt-core`, `hypertxt-h1`, `hypertxt-h2`, `hypertxt`): owner
   `OxiBelt`, repository `hypertxt`, workflow `release.yml`, environment
   `crates-io`.
3. In the repository settings, create the `crates-io` environment with
   required reviewers and a deployment rule that allows only `v*` tags.
4. Once a release has gone through the workflow, enable the crates.io
   setting that accepts Trusted Publishing only, so that API tokens can no
   longer publish the crates.

A crate that becomes published later (such as `hypertxt-h3`) repeats steps
1, 2 and 4.

### Release steps

1. Record API, protocol, feature and MSRV changes in the release notes, and
   set the new version in `[workspace.package]` and in the exact pins of
   `[workspace.dependencies]`.
2. Validate the exact candidate revision on `main` with all applicable
   checks, and review the package contents
   (`cargo package --workspace --list`).
3. Create a signed annotated SemVer tag `vX.Y.Z` at that revision and push
   it. Tags become immutable once pushed; fix mistakes with a new version,
   never a retag.
4. The release workflow checks that the tag is annotated, points to a
   commit of `main` and names the workspace version
   (`scripts/ci/check_release.py`), runs the tests and a publish dry run,
   and waits for approval of the `crates-io` environment before it
   publishes.
5. Verify the published versions on crates.io and docs.rs.

A manual run of the workflow (`workflow_dispatch`) runs the checks and the
dry run without publishing.
