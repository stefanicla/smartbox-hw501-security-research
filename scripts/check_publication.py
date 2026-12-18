#!/usr/bin/env python3
"""Check repository links, identifiers, sizes, and forbidden files.

This is a static check, not a substitute for a secret scanner or a manual
review. It intentionally fails on raw firmware, captures, logs, and key material.

Usage:
    python3 scripts/check_publication.py
"""

from __future__ import annotations

import csv
import pathlib
import re
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
FINDINGS = ROOT / "data" / "findings.csv"
MAX_TEXT = 2 * 1024 * 1024
MAX_PDF = 8 * 1024 * 1024

FORBIDDEN_SUFFIXES = {
    ".bin", ".img", ".dump", ".raw", ".pcap", ".pcapng", ".cap",
    ".tlv", ".keychain", ".pem", ".key", ".p12", ".pfx",
}
FORBIDDEN_NAMES = {
    "shadow", "passwd", "boxsettings.ini", "app.log", "bt.log", "dmesg.log",
}
ALLOWED_HIDDEN = {".gitignore", ".gitattributes", ".gitleaks.toml"}

LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$", re.MULTILINE)


def slug(text: str) -> str:
    text = re.sub(r"`", "", text)
    text = re.sub(r"[^\w\s-]", "", text.lower())
    return re.sub(r"[-\s]+", "-", text).strip("-")


def anchors(path: pathlib.Path) -> set[str]:
    result = {""}
    for _, heading in HEADING_RE.findall(path.read_text(encoding="utf-8", errors="replace")):
        result.add(slug(heading))
    return result


def main() -> int:
    errors: list[str] = []
    warnings: list[str] = []

    files = [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts]
    for path in files:
        rel = path.relative_to(ROOT)
        if path.name in ALLOWED_HIDDEN:
            continue
        if path.name.startswith("."):
            errors.append(f"hidden file: {rel}")
        if path.suffix.lower() in FORBIDDEN_SUFFIXES:
            errors.append(f"forbidden file type: {rel}")
        if path.name in FORBIDDEN_NAMES:
            errors.append(f"forbidden file name: {rel}")
        size = path.stat().st_size
        limit = MAX_PDF if path.suffix.lower() == ".pdf" else MAX_TEXT
        if size > limit:
            errors.append(f"oversized file ({size} bytes): {rel}")

    # Markdown links and anchors.
    for path in files:
        if path.suffix.lower() not in {".md", ".mmd"}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for target in LINK_RE.findall(text):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            clean = urllib.parse.unquote(target.split("#", 1)[0])
            if not clean:
                continue
            resolved = (path.parent / clean).resolve()
            if not str(resolved).startswith(str(ROOT.resolve())):
                errors.append(f"{path.relative_to(ROOT)}: link escapes repo: {target}")
                continue
            if not resolved.exists():
                errors.append(f"{path.relative_to(ROOT)}: missing link target: {target}")
                continue
            if "#" in target and resolved.suffix.lower() == ".md":
                anchor = target.split("#", 1)[1]
                if anchor and anchor not in anchors(resolved):
                    errors.append(f"{path.relative_to(ROOT)}: missing anchor: {target}")

    # Findings data and report files.
    if not FINDINGS.is_file():
        errors.append("missing data/findings.csv")
    else:
        rows = list(csv.DictReader(FINDINGS.open(newline="", encoding="utf-8")))
        seen: set[str] = set()
        for row in rows:
            fid = row["public_id"]
            if fid in seen:
                errors.append(f"duplicate finding id: {fid}")
            seen.add(fid)
            report = ROOT / row["public_report"]
            if not report.is_file():
                errors.append(f"{fid}: missing report {row['public_report']}")
            if row.get("cvss_vector") and not row.get("cvss_score"):
                warnings.append(f"{fid}: vector without score")

    # Evidence index paths.
    index = ROOT / "evidence" / "evidence-index.csv"
    if not index.is_file():
        errors.append("missing evidence/evidence-index.csv")
    else:
        for row in csv.DictReader(index.open(newline="", encoding="utf-8")):
            decision = row.get("publication_decision", "")
            target = row.get("sanitized_path", "").strip()
            if decision in {"publish", "publish_redacted"} and target:
                if not (ROOT / target).is_file():
                    errors.append(f"{row.get('evidence_id')}: missing sanitized path {target}")

    # Absolute private paths in text files.
    private_path = re.compile(r"/home/[A-Za-z0-9._-]+/")
    for path in files:
        if path.suffix.lower() not in {".md", ".csv", ".py", ".sh", ".mjs", ".txt", ".svg", ".mmd"}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if private_path.search(text):
            errors.append(f"{path.relative_to(ROOT)}: absolute home path present")

    for warning in warnings:
        print(f"WARN {warning}", file=sys.stderr)
    if errors:
        print("publication check failed:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    print(f"ok: {len(files)} files checked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
