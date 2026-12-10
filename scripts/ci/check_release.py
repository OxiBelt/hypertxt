#!/usr/bin/env python3
"""Check that a release tag matches the workspace before publishing.

The tag must be `v` followed by the workspace version, and every crate that
is published must take its version from the workspace, so that one tag
releases one version of all of them (docs/Maintenance.md#releases).
"""

from __future__ import annotations

import argparse
import sys
import tomllib
from pathlib import Path


def load(path: Path) -> dict:
    with path.open("rb") as f:
        return tomllib.load(f)


def check(root: Path, tag: str) -> tuple[list[str], list[str]]:
    """Return the published crates and the errors found."""
    errors: list[str] = []
    workspace = load(root / "Cargo.toml")["workspace"]
    version = workspace["package"]["version"]
    if tag != f"v{version}":
        errors.append(f"tag {tag!r} does not match the workspace version {version!r}")

    published: list[str] = []
    default_publish = workspace["package"].get("publish", True)
    for member in workspace.get("members", []):
        manifest = root / member / "Cargo.toml"
        package = load(manifest)["package"]
        publish = package.get("publish", True)
        if publish == {"workspace": True}:
            publish = default_publish
        if publish is False:
            continue
        published.append(package["name"])
        if package.get("version") != {"workspace": True}:
            errors.append(
                f"{manifest.relative_to(root)}: a published crate must set "
                "`version.workspace = true`"
            )
    if not published:
        errors.append("no crate of the workspace is published")
    return published, errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--tag", required=True, help="the release tag, such as v0.1.0")
    args = parser.parse_args()

    published, errors = check(args.repo_root, args.tag)
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print(f"{args.tag} publishes: {', '.join(published)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
