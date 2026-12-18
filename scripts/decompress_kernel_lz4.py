#!/usr/bin/env python3
"""Safely decompress an LZ4-framed kernel image.

Reads the input as data; never executes it.

Usage:
    python3 scripts/decompress_kernel_lz4.py input.lz4 OUT_DIR [--name vmlinux]
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import struct
import sys

try:
    import lz4.frame
except Exception:  # pragma: no cover
    print("python lz4 package is required (pip install lz4)", file=sys.stderr)
    raise SystemExit(2)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=pathlib.Path)
    parser.add_argument("out_dir", type=pathlib.Path)
    parser.add_argument("--name", default="vmlinux")
    args = parser.parse_args()

    data = args.input.read_bytes()
    print(f"input: {args.input} size={len(data)} sha256={sha256(data)}")
    if data[:4] != b"\x04\x22\x4d\x18":
        print("not an LZ4 frame (magic mismatch)", file=sys.stderr)
        return 2

    try:
        decoded = lz4.frame.decompress(data)
        method = "lz4.frame.decompress"
    except Exception as exc:  # noqa: BLE001
        print(f"frame decompress failed: {exc!r}; trying the first block", file=sys.stderr)
        offset = 7
        (block_size,) = struct.unpack_from("<I", data, offset)
        block_size &= 0x7FFFFFFF
        decoded = lz4.block.decompress(data[offset + 4 : offset + 4 + block_size])
        method = "lz4.block.decompress (first block only)"

    args.out_dir.mkdir(parents=True, exist_ok=True)
    out = args.out_dir / args.name
    out.write_bytes(decoded)
    print(f"method: {method}")
    print(f"output: {out} size={len(decoded)} sha256={sha256(decoded)}")
    print(f"ratio: {len(data) / len(decoded):.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
