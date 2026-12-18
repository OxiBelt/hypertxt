# Maintenance

## Current baseline

whitetext has a Cargo workspace (`whitetext-core`, `whitetext-h1`,
`whitetext-h2`, `whitetext-security`, `whitetext-ws`, the unpublished
placeholder `whitetext-h3`, the crate
applications depend on, `whitetext`, and the unpublished end-to-end peer
`whitetext-e2e`) described in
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

## CPU baseline

x86-64 builds of the repository target the x86-64-v3 microarchitecture
level as their minimum CPU: x86-64-v2 plus AVX, AVX2, BMI1, BMI2, F16C, FMA,
LZCNT, MOVBE and XSAVE (Intel Haswell, AMD Excavator and later).
`.cargo/config.toml` passes `-C target-cpu=x86-64-v3` to rustc for every
target whose `target_arch` is `x86_64`, so tests, CI on Linux and Windows
x86-64, and the amd64 image of the
[Docker end-to-end tests](../tests/e2e/README.md) are compiled for it and
do not run on older x86-64 CPUs. aarch64 and other architectures keep the
default CPU of their target.

Cargo reads `.cargo/config.toml` from the directory it runs in and its
parents, not from dependencies, so the file does not reach applications
that depend on whitetext from crates.io. The baseline holds for them too:
`whitetext-core`, which every whitetext crate depends on, fails to compile
with `compile_error!` when `target_arch` is `x86_64` and any target feature
of x86-64-v3 is missing. Applications pass `-C target-cpu=x86-64-v3` in
their own build configuration, as the crate READMEs show. Rustdoc does not
receive the rustc flags and generates no machine code, so it is exempt
(`cfg(doc)` and `cfg(doctest)`); docs.rs needs no extra flags. The
[Rust workflow](../.github/workflows/rust.yml) checks that a build below
x86-64-v3 is refused.

A `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` environment variable replaces
the flags of the configuration file instead of adding to them: include
`-C target-cpu=x86-64-v3` when setting one for an x86-64 build here.
Changing the baseline is a deliberate change: update the configuration
file, the check in `whitetext-core`, the crate READMEs and this section in
the same commit and note it in the release notes.

## CI and automation

The workflows are described in the
[contributor guide](../CONTRIBUTING.md#local-checks). Pin
third-party Actions to full commit SHAs with release comments, and
downloaded tools to explicit versions with SHA-256 checksums from the
official upstream release. Jobs get `contents: read` unless they need more,
and checkouts do not persist credentials.

Dependabot proposes weekly updates of the GitHub Actions and Cargo
dependencies (the workspace and the fuzz project) and of the digest-pinned
images and Python requirements (pinned by hash) of the
[end-to-end peers](../tests/e2e/README.md) and of the Alpine Linux image of
the musl jobs (`scripts/ci/alpine.Dockerfile`). The packages that
`scripts/ci/alpine.sh` installs come unversioned from that Alpine release's
signed repositories. Review the generated changes
before merging; there is no automatic merge.

The repository checks, Rust and Docker E2E workflows run on pushes to
`main` and tags, on pull requests, weekly and by hand. Other branches are
checked through their pull requests (GitHub runs none while a pull request
has a merge conflict), so a push to a pull request's branch starts one run
of each, not two. A newer push to a pull request cancels the runs of the
older one (a `concurrency` group per workflow and pull request); runs on
`main`, tags and schedules are never cancelled, and the release preflight
needs the `push` runs of the tagged `main` commit.
The fuzz workflow runs on pull requests, weekly and by hand, and cancels
the runs of an older push to a pull request the same way.

## Unicode tables

The PRECIS profiles of `whitetext-security` (feature `precis`) read tables in
`crates/whitetext-security/src/precis/unicode/` that
`scripts/unicode/generate_tables.py` generates, with the test oracles beside
them and the normalisation conformance fixture in
`crates/whitetext-security/tests/fixtures/precis/`. The script is ported
from the generator of browntls. It reads the Unicode Character Database
files of a pinned ICU release, fetched from GitHub and checked against
SHA-256 digests in the script; they are Unicode 18.0 (ICU 79.1), as in
browntls. The generated files are checked in, so builds fetch nothing.
Regenerate them for a new Unicode version: update the release tag, the
version and the digests, run the script, and review the changed code
points, since a newly assigned code point stops being refused as
unassigned (RFC 8264 §13.4).

## Dependencies

`deny.toml` holds the policy that `cargo deny` applies to the dependencies
(advisories, licences, bans, sources). Review each new direct and transitive
dependency for its features, sources, build scripts, licences, maintenance
and `unsafe` code, and record the reason for it here.

`whitetext-core`, `whitetext-h1`, `whitetext-h2` and `whitetext-ws` have no
external dependencies. `whitetext-security` keeps its cryptography behind a
provider interface, like browntls; its RustCrypto provider (feature
`rustcrypto`) holds the cryptographic dependencies until the project's own
browntls primitives are released and can back a second provider.

| Manifest | Lockfile | Checked by |
|---|---|---|
| `Cargo.toml` (workspace) | `Cargo.lock` | Every Rust CI job with `--locked`; `cargo deny` |
| `fuzz/Cargo.toml` (cargo-fuzz project, outside the workspace) | `fuzz/Cargo.lock` | The fuzz harness job of the Rust workflow and the Fuzz workflow with `--locked`; `cargo deny` with the same `deny.toml` |

| Manifest | Lockfile | Checked by |
|---|---|---|
| `Cargo.toml` (workspace) | `Cargo.lock` | Every Rust CI job with `--locked`; `cargo deny` |
| `fuzz/Cargo.toml` (cargo-fuzz project, outside the workspace) | `fuzz/Cargo.lock` | The fuzz harness job of the Rust workflow and the Fuzz workflow with `--locked`; `cargo deny` with the same `deny.toml` |

| Dependency | Used by | Why | Review notes |
|---|---|---|---|
| `tokio` (`>= 1.53`, the newest LTS line, as in browntls) | `whitetext` | The runtime of the high-level API: TCP sockets, I/O traits, tasks, channels and timers (features `net`, `io-util`, `rt`, `sync`, `time`, `macros`) | MIT; the de facto Rust async runtime, maintained by the Tokio project. Its transitive dependencies (`mio`, `socket2`, `libc` or `windows-sys`, `bytes`, `pin-project-lite`, and `tokio-macros` with `syn`, `quote`, `proc-macro2`, `unicode-ident` at build time) are MIT or Apache-2.0 (`unicode-ident` also Unicode-3.0) and come from crates.io. They contain `unsafe` code for system calls and buffers; no build scripts run beyond the proc-macro crates. |
| `zeroize` (`1.8`) | `whitetext-security`; `whitetext` (`basic`, `digest-auth`) | Clears key material (the padded HMAC key block, PBKDF2 blocks, hash outputs) when dropped; the RustCrypto hashes use its `zeroize` feature to clear their states, which hold keyed HMAC states. In `whitetext`, clears the passwords that the `Basic` and `Digest` authenticators of the client and the `Basic` logins of the server hold | Apache-2.0 OR MIT; RustCrypto. No dependencies with the `alloc` feature; `unsafe` volatile writes and a compiler fence, which is its purpose. Already a dependency of `aes-gcm`. |
| `md-5`, `sha1`, `sha2` (`0.11`, feature `zeroize`; `oid` for `sha1` and `sha2`) | `whitetext-security` (`rustcrypto`) | Hashes of the RustCrypto provider: MD5 for Digest authentication with older peers (RFC 7616), SHA-1 for SCRAM-SHA-1 and HOBA (RFC 7804, RFC 7486), the SHA-2 family for everything else; `oid` names the hash in the `DigestInfo` of RSASSA-PKCS1-v1_5 | MIT OR Apache-2.0; RustCrypto. `no_std`, default features off. They pull `digest`, `block-buffer`, `crypto-common`, `hybrid-array`, `typenum`, `ctutils`, `cmov`, `cpubits`, `cfg-if` and `cpufeatures` (CPU detection with `unsafe` `cpuid`, a build script that only reads the target), all MIT OR Apache-2.0 from crates.io; `sha2` and `sha1` use `unsafe` SIMD intrinsics behind runtime detection. |
| `aes-gcm` (`0.11`, features `aes`, `zeroize`) | `whitetext-security` (`rustcrypto`) | AES-128-GCM of the RustCrypto provider, for the `aes128gcm` content coding (RFC 8188) | Apache-2.0 OR MIT; RustCrypto, constant-time AES and GHASH with hardware backends (AES-NI, PCLMULQDQ, ARMv8) behind runtime detection, which use `unsafe` intrinsics. It pulls `aead`, `aes`, `cipher`, `ctr`, `ghash`, `polyval`, `universal-hash` and `inout`, all MIT OR Apache-2.0 from crates.io. Default features (`alloc`, `getrandom`) are off. |
| `getrandom` (`0.4`, default features off) | `whitetext-security` (`rustcrypto`); `whitetext` (`ws`) | Random bytes from the operating system for nonces, salts and keys, and for the `Sec-WebSocket-Key` nonces and masking keys of WebSocket clients (RFC 6455 §10.3) | MIT OR Apache-2.0; rust-random. System calls through `libc` (or `windows-sys`, `r-efi`, `wasip2` on those targets) in `unsafe` code; its build script and `libc`'s only read the target. |
| `rsa` (`0.10`, features `encoding`, `pkcs1v15`) | `whitetext-security` (`rustcrypto`) | RSASSA-PSS with SHA-512 and RSASSA-PKCS1-v1_5 with SHA-256 (RFC 9421 §3.3.1, §3.3.2) and SHA-1 (HOBA, RFC 7486) of the RustCrypto provider, with PKCS #1, PKCS #8 and SPKI keys | MIT OR Apache-2.0; RustCrypto. 0.10 fixes RUSTSEC-2023-0071 (Marvin): private-key operations run on the constant-time `crypto-bigint` and are blinded with the provider's random source. `pkcs1v15` is opt-in because of the padding's history; it is used for signatures only, never decryption. Default features (`std`, `getrandom`) are off. It pulls `crypto-bigint` (with `num-traits`), `crypto-primes`, `pkcs1`, `pkcs8`, `spki`, `der`, `pem-rfc7468`, `base64ct`, `const-oid`, `signature`, `rand_core` and `hmac`, all MIT OR Apache-2.0 from crates.io, and `subtle` (BSD-3-Clause, constant-time selection); `crypto-bigint` and the encoding crates (`der`, `base64ct`, `pem-rfc7468`, `const-oid`) have narrow `unsafe` code (limb arithmetic, unchecked UTF-8 of validated ASCII), `num-traits` a build script that probes the compiler (`autocfg`). |
| `p256`, `p384` (`0.14`, features `ecdsa`, `pkcs8`) | `whitetext-security` (`rustcrypto`) | ECDSA over P-256 with SHA-256 and P-384 with SHA-384 (RFC 9421 §3.3.4, §3.3.5) of the RustCrypto provider, with PKCS #8, SEC 1 and SPKI keys | Apache-2.0 OR MIT; RustCrypto. Signing uses the deterministic nonces of RFC 6979, so it needs no random source. Default features (`std`, `getrandom`, `pem`, precomputed tables) are off. They pull `ecdsa`, `elliptic-curve`, `primefield`, `primeorder`, `ff`, `group`, `wnaf`, `rfc6979`, `sec1` and `base16ct`, all Apache-2.0 OR MIT from crates.io, without build scripts; `elliptic-curve` and `base16ct` have narrow `unsafe` code. |
| `p521` (`0.14`, feature `arithmetic`) | `whitetext-security` (`rustcrypto`) | The P-521 group of the KAM3 key exchange of Mutual authentication (`iso-kam3-ec-p521-sha512`, RFC 8121 §3.3); P-256 uses the arithmetic of `p256` | Apache-2.0 OR MIT; RustCrypto, same release line as `p256` and `p384`, constant-time field and scalar arithmetic. Default features (`ecdsa`, `pem`, `std`, precomputed tables) are off. Its dependencies (`elliptic-curve`, `primefield`, `primeorder`, `base16ct`) are already those of `p256`, so it adds no other crate. |
| `crypto-bigint` (`0.7`, feature `zeroize`) | `whitetext-security` (`rustcrypto`) | Modular arithmetic of the 2048- and 4096-bit MODP groups of the KAM3 key exchange (RFC 8121 §3.2): constant-time exponentiation with secret exponents and inversion modulo the group order, Jacobi symbols for the subgroup check of received elements | Apache-2.0 OR MIT; RustCrypto. Already in the graph through `rsa`, at the same version; a direct dependency now because the MODP arithmetic uses it directly. Default features (`rand_core`) are off; `zeroize` clears the secret exponents. Narrow `unsafe` code for limb arithmetic, as noted for `rsa`. |
| `ed25519-dalek` (`3`, features `pkcs8`, `zeroize`) | `whitetext-security` (`rustcrypto`) | Ed25519 (RFC 8032, RFC 9421 §3.3.6) of the RustCrypto provider, with PKCS #8, SPKI and raw keys | BSD-3-Clause; dalek-cryptography. Verification uses `verify_strict`. Default features (precomputed tables) are off; `zeroize` clears private keys when dropped. It pulls `ed25519` (Apache-2.0 OR MIT) and `curve25519-dalek` (BSD-3-Clause), which has `unsafe` SIMD backends behind CPU detection, a build script that reads the compiler version (`rustc_version`, `semver`) and the proc-macro `curve25519-dalek-derive` (with `syn` 2, `quote`, `proc-macro2`; a second major version of `syn` next to the one of `tokio-macros`, which `cargo deny` reports as a duplicate warning). |
| `hmac` (`0.13`, dev-dependency) | `whitetext-security` tests | Differential oracle for the provider-generic HMAC with every hash | MIT OR Apache-2.0; RustCrypto. Tests only, never built into the library. |
| `libfuzzer-sys` (`0.4`) | `fuzz/` only | The libFuzzer runtime and `fuzz_target!` of the cargo-fuzz targets | Development tooling, never part of a whitetext build. "(MIT OR Apache-2.0) AND NCSA": it bundles LLVM's libFuzzer (C++, NCSA licence), which `deny.toml` admits for the exact locked version only; the exception is due for review by 2027-06-11 and has to be revisited whenever the version changes. It builds the C++ sources with `cc` (with `jobserver`, `shlex`, `find-msvc-tools`) and depends on `arbitrary`; all MIT or Apache-2.0, from crates.io. |

### Fuzzing

[`fuzz/`](../fuzz/README.md) holds cargo-fuzz targets for the parsers of
`whitetext-core`, the HTTP/1.1 heads, framing, chunked coding and connection
state machines, the HTTP/2 frames, HPACK and connection state machine,
the WebSocket protocol and the security mechanisms of `whitetext-security`.
CI builds the harnesses with the pinned stable toolchain and runs them over
generated seeds; the [Fuzz workflow](../.github/workflows/fuzz.yml) fuzzes
the targets as a matrix with a pinned nightly toolchain: for two minutes on
pull requests for the targets whose sources changed, and weekly for twenty
minutes per target on one x86-64 runner, keeping corpora in the Actions
cache. The nightly toolchain and `cargo-fuzz` versions are pinned in the
workflow and upgraded explicitly; fuzz builds pass `-C target-cpu=x86-64-v3`
themselves ([CPU baseline](#cpu-baseline)). A crash is handled as a
potential vulnerability under [SECURITY.md](../SECURITY.md): a failing CI
job prints only the target, the kind of finding and the input's hash,
uploads its findings only encrypted to the maintainers' recipient
certificate (`FUZZ_FINDINGS_RECIPIENT`, see
[fuzz/README.md](../fuzz/README.md#continuous-fuzzing)), and saves no corpus
to the Actions cache, which pull requests can read (the failing input may be
a corpus entry).

## Releases

The release process follows
[string2fingerprint](https://github.com/OxiBelt/string2fingerprint): the
development tree never carries a release version, the tag is staged and
tested in a disposable worktree, publishing the GitHub release is the
approval, and crates.io Trusted Publishing (OIDC) uploads without a stored
token.

### Development version

The workspace version on `main` is always `0.0.0-dev`, the exact pins
between the workspace crates are `=0.0.0-dev`, and nothing is published
(`publish = false` in `[workspace.package]`). The released crates are listed
in publication order in `RELEASE_CRATES` of
`scripts/release/release_contract.py`: `whitetext-core`, `whitetext-h1`,
`whitetext-h2`, `whitetext-security`, `whitetext-ws`, then `whitetext`.
`whitetext-h3` and `whitetext-e2e` are not released. The repository checks
run `release_contract.py check-dev` on every change, and the Rust
workflow's package job runs `release_contract.py package-check`, which
stages HEAD as version `0.0.0` and packages and builds the released crates.
Its package-musl job runs the same check against musl libc in Alpine Linux
on x86-64, aarch64 and riscv64 (cross-built on x86-64,
`scripts/ci/alpine.sh`).

`release_contract.py stage` checks the tag (`X.Y.Z` or `X.Y.Z-beta.N`, no
`v`), that its commit is on `main` and is a development tree, and that
`CHANGELOG.md` has exactly one non-empty section for the version. In a
detached worktree it replaces `0.0.0-dev` with the version in the workspace,
the pins and `Cargo.lock`, sets `publish = ["crates-io"]` on the released
crates, packages them, runs the tests, and writes the SHA-256 digest of each
`.crate` archive. Packaging is reproducible, so every later step can prove
it uploads exactly those archives.

### Workflows

| Workflow | Trigger | What it does |
|---|---|---|
| [`prepare-release-draft.yml`](../.github/workflows/prepare-release-draft.yml) | Push of a version tag | Preflight, then a draft GitHub release with the changelog section; the job summary lists the archive digests |
| [`publish-crates.yml`](../.github/workflows/publish-crates.yml) | Publication of that release | Preflight again, check the release, reproduce the digests before authenticating, upload the crates crates.io does not have yet, verify the index checksums |
| [`release-preflight.yml`](../.github/workflows/release-preflight.yml) | Called by both | Require successful `push` runs of the repository checks, Rust and Docker E2E workflows on the tagged `main` commit; stage, test and package; then stage, test and package again against musl in Alpine Linux on x86-64, aarch64 and riscv64 (riscv64 tests under QEMU) and require the same archive digests |

The publishing job runs in the `crates-io` environment with
`id-token: write` and gets a short-lived token from
`rust-lang/crates-io-auth-action`, which revokes it when the job ends.
`scripts/release/release_registry.py` reads the official sparse index: a
version that already exists with the same checksum is skipped (re-runs, the
bootstrap below), and a yanked version or another checksum fails the job.

### Release steps

1. Prepare a pull request that turns `## Unreleased` into `## X.Y.Z` (or
   `## X.Y.Z-beta.N`) in `CHANGELOG.md`; the section is the release notes of
   every published crate. Keep `0.0.0-dev` everywhere. Before the first
   release, establish the support policy in [SECURITY.md](../SECURITY.md).
2. Merge it and wait for successful `push` runs of the repository checks,
   Rust and Docker E2E workflows on its exact `main` commit. Push the
   unprefixed version tag on that commit.
3. Review the draft release and the digests in the job summary, then publish
   the draft to start the upload. Use **Re-run all jobs** for transient
   failures, so that the workflow rechecks everything on the original tag.

### Repository settings

- Environment `crates-io`: allow only tags matching `[0-9]*.[0-9]*.[0-9]*`.
  Publishing the GitHub release is the approval; add required reviewers if
  a second approval is wanted.
- Enable immutable releases (the publishing job requires them) and a tag
  ruleset that blocks updates and deletions of version tags, limited to the
  release managers.

### First release (bootstrap)

crates.io accepts Trusted Publishing only for crates that already exist, so
the first version of each released crate is uploaded once by hand, from the
same staged archives:

1. Push the tag and wait for the draft. In a clean Linux checkout of the
   exact tag, with the canonical `origin` and its current `origin/main`,
   stage locally (`version` is the tag):

   ```sh
   release_tmp="$(mktemp -d)"
   python3 -B scripts/release/release_contract.py stage "$version" \
     "$(git rev-parse HEAD)" --local \
     --stage-dir "$release_tmp/stage" --target-dir "$release_tmp/target" \
     --body-output "$release_tmp/notes.md" \
     --digest-output "$release_tmp/digests.txt"
   cat "$release_tmp/digests.txt"
   ```

2. Compare the digests with the draft workflow's job summary. With a
   short-lived crates.io API token limited to `publish-new`, upload each
   crate in the listed order from the staging directory:

   ```sh
   cd "$release_tmp/stage"
   for crate in whitetext-core whitetext-h1 whitetext-h2 whitetext-security whitetext-ws whitetext; do
     cargo publish --package "$crate" --allow-dirty --locked \
       --registry crates-io --no-verify --target-dir "$release_tmp/target"
   done
   ```

   Revoke the token and remove the worktree with
   `git worktree remove --force "$release_tmp/stage"`.
3. In each crate's Trusted Publishing settings on crates.io, add GitHub
   owner `OxiBelt`, repository `whitetext`, workflow filename
   `publish-crates.yml` and environment `crates-io`, and enable Trusted
   Publishing Only.
4. Publish the GitHub draft. The workflow finds every crate on crates.io
   with the expected checksum and uploads nothing; the next release
   exercises the OIDC upload. See the
   [crates.io documentation](https://crates.io/docs/trusted-publishing).

A crate added to `RELEASE_CRATES` later (such as `whitetext-h3`) repeats the
bootstrap for its first version.
