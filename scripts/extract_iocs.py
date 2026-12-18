#!/usr/bin/env python3
"""Extract URLs, IPs, domains, emails, MACs, and secret indicators from a tree.

The input tree is untrusted firmware content. The script reads files as data and
never executes them. Use --redact for any output that will be shared.

Usage:
    python3 scripts/extract_iocs.py EXTRACTED_DIR OUT_DIR [--redact] [--max-mb 64]
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import re
import subprocess
import sys

PATTERNS = {
    "url": re.compile(rb'https?://[^\s"\'<>\\\x00]{3,300}'),
    "ipv4": re.compile(rb'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])'),
    "domain": re.compile(
        rb'\b(?:[A-Za-z0-9-]{1,63}\.)+(?:com|net|org|cn|io|info|xyz|top|cc|ru|de|link|local|lan)\b'
    ),
    "email": re.compile(rb'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'),
    "mac": re.compile(rb'(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])'),
    "privkey": re.compile(rb'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----'),
    "cred_kw": re.compile(
        rb'(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|passphrase|psk)\b'
    ),
    "shellapi": re.compile(rb'\b(system|popen|execve|execl|execlp|execv|execvp|fork|setsid)\s*\('),
    "susp": re.compile(
        rb'(?i)\b(telnetd|dropbear|sshd|reverse shell|backdoor|nc -e|/bin/sh|chmod \+x|wget |curl |insmod|rmmod|mknod|crontab|rc\.local|init\.d)\b'
    ),
}

REDACTED = {
    "mac": b"<MAC>",
    "ipv4": b"<IPV4>",
    "email": b"<EMAIL>",
    "privkey": b"<PRIVATE_KEY>",
}


def strings_for(path: pathlib.Path):
    for encoding, flags in (("ascii", ["-a", "-n", "4"]), ("utf16le", ["-a", "-e", "l", "-n", "4"])):
        try:
            result = subprocess.run(
                ["strings", *flags, str(path)], capture_output=True, timeout=120, check=False
            )
        except Exception:
            continue
        for line in result.stdout.splitlines():
            yield encoding, line


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=pathlib.Path)
    parser.add_argument("out", type=pathlib.Path)
    parser.add_argument("--redact", action="store_true", help="replace MACs, IPs, emails, and key blocks")
    parser.add_argument("--max-mb", type=int, default=64)
    args = parser.parse_args()

    if not args.root.is_dir():
        print(f"not a directory: {args.root}", file=sys.stderr)
        return 2
    args.out.mkdir(parents=True, exist_ok=True)

    hits: dict[str, set[tuple[str, bytes]]] = collections.defaultdict(set)
    files = [p for p in args.root.rglob("*") if p.is_file()]
    limit = args.max_mb * 1024 * 1024

    with (args.out / "ioc.jsonl").open("w", encoding="utf-8") as stream:
        for path in files:
            if path.stat().st_size > limit:
                continue
            rel = str(path.relative_to(args.root))
            for encoding, line in strings_for(path):
                for kind, pattern in PATTERNS.items():
                    for match in pattern.finditer(line):
                        value = match.group(0)
                        if args.redact and kind in REDACTED:
                            value = REDACTED[kind]
                        key = (rel, value)
                        if key in hits[kind]:
                            continue
                        hits[kind].add(key)
                        stream.write(
                            json.dumps(
                                {
                                    "file": rel,
                                    "kind": kind,
                                    "source": encoding,
                                    "value": value.decode("latin1", "replace"),
                                },
                                ensure_ascii=False,
                            )
                            + "\n"
                        )

    for kind in PATTERNS:
        values = sorted({value for _, value in hits[kind]})
        text = "\n".join(value.decode("latin1", "replace") for value in values)
        (args.out / f"{kind}.txt").write_text(text + ("\n" if text else ""), encoding="utf-8")
        print(f"{kind:9s} unique={len(values):5d} occurrences={len(hits[kind])}")
    print(f"files scanned: {len(files)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
