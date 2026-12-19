#!/usr/bin/env bash
# Run the unit tests of the Rust workflow's test jobs: the whole workspace
# with every feature, then the feature sets that the workspace build does
# not cover (each crate with no default features and with single features).
#
# The toolchain is whatever `cargo` selects (rust-toolchain.toml or
# RUSTUP_TOOLCHAIN, see scripts/ci/install-rust.sh), and the target is the
# host's unless CARGO_BUILD_TARGET names another.
set -euo pipefail

run() {
  echo "+ cargo test $*" >&2
  cargo test "$@"
}

run --workspace --all-features --locked
run -p whitetext-h2 --no-default-features --locked
run -p whitetext --no-default-features --locked
run -p whitetext --no-default-features --features h1 --locked
run -p whitetext --no-default-features --features h2 --locked
run -p whitetext --no-default-features --features h1,ws --locked
run -p whitetext --features ws --locked
run -p whitetext --no-default-features --features h1,query --locked
run -p whitetext --no-default-features --features h1,incremental --locked
run -p whitetext --no-default-features --features h1,immutable --locked
run -p whitetext --no-default-features --features h1,stale-content --locked
run -p whitetext --no-default-features --features h1,forwarded --locked
run -p whitetext --no-default-features --features h1,proxy-status --locked
run -p whitetext --no-default-features --features h1,cdn-loop --locked
run -p whitetext --no-default-features --features h1,well-known --locked
run -p whitetext --no-default-features --features h1,capsule --locked
run -p whitetext --no-default-features --features h1,connect-udp --locked
run -p whitetext --no-default-features --features h1,connect-tcp --locked
run -p whitetext --no-default-features --features h1,connect-ip --locked
run -p whitetext --no-default-features --features h1,bhttp --locked
run -p whitetext --no-default-features --features h1,webdav --locked
run -p whitetext --no-default-features --features h1,webdav-sync --locked
run -p whitetext --no-default-features --features h1,caldav --locked
run -p whitetext --no-default-features --features h1,carddav --locked
run -p whitetext --no-default-features --features h1,caldav-scheduling --locked
run -p whitetext --no-default-features --features h1,pre-denied --locked
run -p whitetext --no-default-features --features h1,no-vary-search --locked
run -p whitetext --no-default-features --features h1,resumable-upload --locked
run -p whitetext --no-default-features --features h1,cookie --locked
run -p whitetext --no-default-features --features h1,basic --locked
run -p whitetext --no-default-features --features h1,bearer --locked
run -p whitetext --no-default-features --features h1,digest-auth,rustcrypto --locked
run -p whitetext --no-default-features --features h1,scram,rustcrypto --locked
run -p whitetext --no-default-features --features h1,mutual,rustcrypto --locked
run -p whitetext --no-default-features --features h1,unencoded-digest,rustcrypto --locked
run -p whitetext-security --no-default-features --locked
run -p whitetext-security --no-default-features --features basic --locked
run -p whitetext-security --no-default-features --features bearer --locked
run -p whitetext-security --no-default-features --features digest-auth --locked
run -p whitetext-security --no-default-features --features digest-fields --locked
run -p whitetext-security --no-default-features --features unencoded-digest,rustcrypto --locked
run -p whitetext-security --no-default-features --features ece --locked
run -p whitetext-security --no-default-features --features precis --locked
run -p whitetext-security --no-default-features --features signatures --locked
run -p whitetext-security --no-default-features --features scram --locked
run -p whitetext-security --no-default-features --features hoba --locked
run -p whitetext-security --no-default-features --features mutual --locked
