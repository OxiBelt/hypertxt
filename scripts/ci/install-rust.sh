#!/usr/bin/env bash
# Install the Rust toolchain a CI job runs with.
#
# Without RUST_TOOLCHAIN (or with RUST_TOOLCHAIN=msrv), install the toolchain
# pinned in rust-toolchain.toml, which is the MSRV. With RUST_TOOLCHAIN set
# to another toolchain name (`stable`, `beta`, `nightly` or a version),
# install that one with rustfmt and Clippy and select it for the rest of the
# job through RUSTUP_TOOLCHAIN, which takes precedence over
# rust-toolchain.toml.
#
# If rustup is missing, download the official rustup-init for the host and
# verify it against the SHA-256 published next to it on static.rust-lang.org
# before running it. Extra arguments are rustup target triples to add.
set -euo pipefail

if ! command -v rustup >/dev/null 2>&1; then
  # musl hosts, such as Alpine Linux (scripts/ci/alpine.sh), get the musl
  # rustup. Only musl's ldd names musl in its version output.
  libc=gnu
  case "$(ldd --version 2>&1 || true)" in
    *musl*) libc=musl ;;
  esac
  case "$(uname -m)" in
    x86_64) host="x86_64-unknown-linux-${libc}" ;;
    aarch64) host="aarch64-unknown-linux-${libc}" ;;
    *) echo "unsupported host $(uname -m)" >&2; exit 1 ;;
  esac
  tmp="$(mktemp -d)"
  trap 'rm -rf "${tmp}"' EXIT
  base="https://static.rust-lang.org/rustup/dist/${host}"
  curl --fail --silent --show-error --location --retry 3 --proto '=https' --tlsv1.2 \
    "${base}/rustup-init" --output "${tmp}/rustup-init"
  curl --fail --silent --show-error --location --retry 3 --proto '=https' --tlsv1.2 \
    "${base}/rustup-init.sha256" --output "${tmp}/rustup-init.sha256"
  printf '%s  %s\n' "$(cut -d' ' -f1 < "${tmp}/rustup-init.sha256")" "${tmp}/rustup-init" \
    | sha256sum --check --strict
  chmod +x "${tmp}/rustup-init"
  "${tmp}/rustup-init" -y --no-modify-path --profile minimal --default-toolchain none
  export PATH="${HOME}/.cargo/bin:${PATH}"
  if [[ -n "${GITHUB_PATH:-}" ]]; then
    echo "${HOME}/.cargo/bin" >> "${GITHUB_PATH}"
  fi
fi

toolchain="${RUST_TOOLCHAIN:-msrv}"
if [[ "${toolchain}" == msrv ]]; then
  # Installs the channel and components listed in rust-toolchain.toml.
  rustup toolchain install
else
  rustup toolchain install "${toolchain}" --profile minimal \
    --component rustfmt --component clippy
  export RUSTUP_TOOLCHAIN="${toolchain}"
  if [[ -n "${GITHUB_ENV:-}" ]]; then
    echo "RUSTUP_TOOLCHAIN=${toolchain}" >> "${GITHUB_ENV}"
  fi
fi
for target in "$@"; do
  rustup target add "${target}"
done
rustc --version --verbose
cargo --version
