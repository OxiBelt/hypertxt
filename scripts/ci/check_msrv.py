#!/usr/bin/env python3
"""Check that the MSRV is declared consistently.

The workspace `rust-version` in Cargo.toml is the MSRV, and
rust-toolchain.toml pins the same version. Every workspace crate must
inherit `rust-version` from the workspace instead of declaring its own.

With `--print`, print the MSRV and exit (for CI jobs that install it).
"""

from __future__ import annotations

import argparse
import sys
import tomllib
from pathlib import Path


def load(path: Path) -> dict:
    with path.open("rb") as f:
        return tomllib.load(f)


def check(root: Path) -> tuple[str | None, list[str]]:
    errors: list[str] = []
    workspace = load(root / "Cargo.toml")
    msrv = workspace.get("workspace", {}).get("package", {}).get("rust-version")
    if not isinstance(msrv, str) or msrv.count(".") != 2:
        errors.append(
            "Cargo.toml: [workspace.package] rust-version must be a full "
            f"version such as 1.100.0, found {msrv!r}"
        )
        msrv = None

    channel = load(root / "rust-toolchain.toml").get("toolchain", {}).get("channel")
    if msrv is not None and channel != msrv:
        errors.append(
            f"rust-toolchain.toml: channel {channel!r} differs from the MSRV "
            f"{msrv!r} in Cargo.toml"
        )

    for member in workspace.get("workspace", {}).get("members", []):
        manifest = root / member / "Cargo.toml"
        package = load(manifest).get("package", {})
        if package.get("rust-version") != {"workspace": True}:
            errors.append(
                f"{manifest.relative_to(root)}: set `rust-version.workspace = true`"
            )
    return msrv, errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--print", action="store_true", help="print the MSRV")
    args = parser.parse_args()

    msrv, errors = check(args.repo_root)
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    if args.print:
        print(msrv)
    else:
        print(f"MSRV {msrv} is consistent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
