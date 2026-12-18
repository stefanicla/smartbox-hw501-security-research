#!/usr/bin/env python3
"""Validate the identifiers used in the findings and mappings.

Checks:
- every CWE, EMB3D TID/MID/PID, and ISTG identifier in data/findings.csv is in
  the pinned CSV lists under mappings/data/;
- every finding's public report file exists;
- every CVSS v4.0 vector parses (the `cvss` package is used when available,
  otherwise a syntax check is performed).

Usage:
    python3 scripts/check_framework_ids.py

Exit status is non-zero if any identifier is unknown or a report is missing.
"""

from __future__ import annotations

import csv
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "findings.csv"
MAPPINGS = ROOT / "mappings" / "data"

CVSS_RE = re.compile(
    r"^CVSS:4\.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/"
    r"VC:[HLN]/VI:[HLN]/VA:[HLN]/SC:[HLN]/SI:[HLN]/SA:[HLN]$"
)


def read_ids(path: pathlib.Path, column: str = "id") -> set[str]:
    with path.open(newline="", encoding="utf-8") as handle:
        return {row[column].strip() for row in csv.DictReader(handle) if row.get(column)}


def split(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def main() -> int:
    cwe = read_ids(MAPPINGS / "cwe-5.0-ids.csv")
    emb = read_ids(MAPPINGS / "emb3d-2.0.2-ids.csv")
    istg = read_ids(MAPPINGS / "owasp-istg-c760246-ids.csv")

    errors: list[str] = []
    findings = list(csv.DictReader(DATA.open(newline="", encoding="utf-8")))

    try:
        import cvss  # type: ignore

        have_cvss = True
    except Exception:
        cvss = None
        have_cvss = False
        print("note: python `cvss` package not installed; using syntax check only")

    for row in findings:
        fid = row["public_id"]

        for value in [row.get("cwe_primary", ""), *split(row.get("cwe_secondary", ""))]:
            if value and value not in cwe:
                errors.append(f"{fid}: unknown CWE {value}")

        for key in ("emb3d_threats", "emb3d_properties", "emb3d_mitigations"):
            for value in split(row.get(key, "")):
                # Strip parenthetical notes such as "(candidate; no direct mapping)".
                token = value.split(" ")[0].rstrip(",")
                if token.startswith(("TID-", "MID-", "PID-")) and token not in emb:
                    errors.append(f"{fid}: unknown EMB3D identifier {token}")

        for value in split(row.get("istg_tests", "")):
            if value and value not in istg:
                errors.append(f"{fid}: unknown ISTG identifier {value}")

        vector = row.get("cvss_vector", "").strip()
        if vector:
            if not CVSS_RE.match(vector):
                errors.append(f"{fid}: malformed CVSS vector {vector}")
            elif have_cvss:
                try:
                    cvss.CVSS4(vector)
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{fid}: CVSS parser rejected {vector}: {exc}")

        report = ROOT / row.get("public_report", "")
        if not row.get("public_report") or not report.is_file():
            errors.append(f"{fid}: missing report {row.get('public_report')!r}")

    if errors:
        print("framework validation failed:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    print(
        f"ok: {len(findings)} findings; "
        f"{len(cwe)} CWE, {len(emb)} EMB3D, {len(istg)} ISTG identifiers pinned"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
