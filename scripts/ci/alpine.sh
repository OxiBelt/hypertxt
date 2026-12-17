#!/usr/bin/env bash
# Run a command in an Alpine Linux container, to build and test against musl
# libc: scripts/ci/alpine.sh COMMAND [ARGUMENT...]
#
# On the host (Linux with Docker), start a disposable container of the Alpine
# image pinned in scripts/ci/alpine.Dockerfile for the host's architecture, with the repository mounted at
# /src, and run this script again inside it. Inside, install the build
# packages and the Rust toolchain (scripts/ci/install-rust.sh, which reads
# RUST_TOOLCHAIN), then run the command in /src. When the command ends, the
# files under /src are handed back to the host user. ALPINE_ENV names further
# environment variables (separated by spaces) to pass into the container.
#
# With CROSS_TARGET=riscv64gc-unknown-linux-musl, cargo builds for 64-bit
# RISC-V instead (CARGO_BUILD_TARGET). There are no RISC-V runners, so the
# build is a cross build that links statically with rust-lld and Rust's own
# copy of musl, and the test binaries and doctests run under QEMU user-mode
# emulation. Unoptimized code is slow enough there to break tests with
# deadlines of a few hundred milliseconds, so the dev and test profiles are
# optimized (debug assertions and overflow checks stay on).
set -euo pipefail

if [[ $# -eq 0 ]]; then
  echo "usage: $0 COMMAND [ARGUMENT...]" >&2
  exit 2
fi

if [[ "${WHITETEXT_ALPINE_CONTAINER:-}" != 1 ]]; then
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  image="$(sed -n 's/^FROM //p' "${root}/scripts/ci/alpine.Dockerfile")"
  passed=()
  for name in ${ALPINE_ENV:-}; do
    passed+=(--env "${name}")
  done
  # Alpine has no bash; install it first and run this script with it. The
  # expansion of passed also works with bash before 4.4 when it is empty.
  exec docker run --rm --volume "${root}:/src" --workdir /src \
    --env WHITETEXT_ALPINE_CONTAINER=1 --env HOST_OWNER="$(id -u):$(id -g)" \
    --env RUST_TOOLCHAIN --env CROSS_TARGET \
    --env CARGO_TERM_COLOR --env CARGO_INCREMENTAL --env RUST_BACKTRACE \
    ${passed[@]+"${passed[@]}"} \
    "${image}" /bin/sh -euc \
    'apk add --no-cache bash; exec bash scripts/ci/alpine.sh "$@"' alpine.sh "$@"
fi

trap 'chown -R "${HOST_OWNER}" /src' EXIT
cat /etc/alpine-release
# coreutils: install-rust.sh needs `sha256sum --strict`, which BusyBox lacks.
apk add --no-cache coreutils curl gcc git musl-dev python3
# /src belongs to the host user; cargo package and the release scripts use
# git in it.
git config --global --add safe.directory /src
export PATH="${HOME}/.cargo/bin:${PATH}"

targets=()
case "${CROSS_TARGET:-}" in
  '') ;;
  riscv64gc-unknown-linux-musl)
    apk add --no-cache qemu-riscv64
    # Rust links this target dynamically by default and would need a RISC-V
    # C toolchain; rustdoc does not read the target's RUSTFLAGS.
    flags='-C linker=rust-lld -C linker-flavor=ld.lld -C target-feature=+crt-static'
    flags+=' -C link-self-contained=yes'
    export CARGO_BUILD_TARGET="${CROSS_TARGET}"
    export CARGO_PROFILE_DEV_OPT_LEVEL=2
    export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUSTFLAGS="${flags}"
    export RUSTDOCFLAGS="${flags}"
    export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUNNER=qemu-riscv64
    targets+=("${CROSS_TARGET}")
    ;;
  *)
    echo "unsupported CROSS_TARGET ${CROSS_TARGET}" >&2
    exit 1
    ;;
esac

scripts/ci/install-rust.sh "${targets[@]}"
# install-rust.sh selects a toolchain other than the MSRV for its own process
# (and GitHub's later steps) only.
if [[ "${RUST_TOOLCHAIN:-msrv}" != msrv ]]; then
  export RUSTUP_TOOLCHAIN="${RUST_TOOLCHAIN}"
fi
"$@"
