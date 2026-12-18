#!/usr/bin/env python3
"""Verify SHA-256 manifests without modifying the files.

The manifest format is the common `sha256sum` format:

    64-hex-digest  relative/path
    64-hex-digest *relative/path

Usage:
    python3 scripts/verify_hashes.py evidence/sanitized/hashes/firmware-sha256.txt
    python3 scripts/verify_hashes.py manifest.txt --base /path/to/files
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import sys


def parse_manifest(path: pathlib.Path):
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            print(f"{path}:{number}: skipping malformed line", file=sys.stderr)
            continue
        digest, name = parts
        yield digest.lower(), name.lstrip("*")


def sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=pathlib.Path)
    parser.add_argument(
        "--base",
        type=pathlib.Path,
        default=pathlib.Path("."),
        help="directory the manifest paths are relative to (default: .)",
    )
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    if not args.manifest.is_file():
        print(f"manifest not found: {args.manifest}", file=sys.stderr)
        return 2

    ok = 0
    missing: list[str] = []
    mismatched: list[tuple[str, str, str]] = []

    for expected, name in parse_manifest(args.manifest):
        path = args.base / name
        if not path.is_file():
            missing.append(name)
            continue
        actual = sha256(path)
        if actual != expected:
            mismatched.append((name, actual, expected))
        else:
            ok += 1
            if not args.quiet:
                print(f"OK   {name}")

    for name in missing:
        print(f"MISS {name}", file=sys.stderr)
    for name, actual, expected in mismatched:
        print(f"BAD  {name}\n     expected {expected}\n     actual   {actual}", file=sys.stderr)

    print(
        f"verified={ok} missing={len(missing)} mismatched={len(mismatched)}",
        file=sys.stderr,
    )
    return 0 if not missing and not mismatched else 1


if __name__ == "__main__":
    raise SystemExit(main())
