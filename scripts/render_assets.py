#!/usr/bin/env python3
"""Generate the findings summary charts from data/findings.csv.

The counts are computed from the reviewed findings, not chosen for illustration.

Usage:
    python3 scripts/render_assets.py
"""

from __future__ import annotations

import csv
import html
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "assets" / "charts"

WIDTH = 860
HEIGHT = 380
MARGIN_LEFT = 300
BAR_HEIGHT = 34
GAP = 18


def load() -> list[dict[str, str]]:
    with (ROOT / "data" / "findings.csv").open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def first_label(value: str) -> str:
    value = value.split(";")[0].strip()
    for label in ("Critical", "High", "Medium", "Low"):
        if value.startswith(label):
            return label
    return "Other"


def validation_bucket(value: str) -> str:
    lower = value.lower()
    if lower.startswith("dynamically"):
        return "Dynamically confirmed"
    if "not validated" in lower or "inferred" in lower:
        return "Statically supported / inferred"
    if lower.startswith("statically"):
        return "Statically confirmed"
    if lower.startswith("key material"):
        return "Statically confirmed"
    return "Other"


def bar_chart(title: str, subtitle: str, counts: dict[str, int], order: list[str], path: pathlib.Path) -> None:
    total = sum(counts.values()) or 1
    max_count = max(counts.values()) or 1
    rows = [label for label in order if label in counts]
    height = max(HEIGHT, 130 + len(rows) * (BAR_HEIGHT + GAP))
    width = WIDTH
    bar_max = width - MARGIN_LEFT - 120
    parts = [
        f'<?xml version="1.0" encoding="UTF-8"?>',
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-labelledby="title desc">',
        f'<title id="title">{html.escape(title)}</title>',
        f'<desc id="desc">{html.escape(subtitle)}</desc>',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="32" y="42" font-family="system-ui, sans-serif" font-size="24" font-weight="700" fill="#1f2328">{html.escape(title)}</text>',
        f'<text x="32" y="70" font-family="system-ui, sans-serif" font-size="15" fill="#4b5563">{html.escape(subtitle)}</text>',
    ]
    y = 110
    for label in rows:
        count = counts[label]
        length = 0 if count == 0 else max(6, int(bar_max * count / max_count))
        parts.append(
            f'<text x="32" y="{y + 23}" font-family="system-ui, sans-serif" font-size="16" fill="#1f2328">{html.escape(label)}</text>'
        )
        parts.append(
            f'<rect x="{MARGIN_LEFT}" y="{y}" width="{bar_max}" height="{BAR_HEIGHT}" fill="#e5e7eb" rx="4"/>'
        )
        parts.append(
            f'<rect x="{MARGIN_LEFT}" y="{y}" width="{length}" height="{BAR_HEIGHT}" fill="#374151" rx="4"/>'
        )
        parts.append(
            f'<text x="{MARGIN_LEFT + bar_max + 12}" y="{y + 23}" font-family="system-ui, sans-serif" font-size="16" font-weight="600" fill="#1f2328">{count}</text>'
        )
        y += BAR_HEIGHT + GAP
    parts.append(
        f'<text x="32" y="{height - 28}" font-family="system-ui, sans-serif" font-size="13" fill="#4b5563">'
        f'n = {total} reviewed findings. Counts computed from data/findings.csv. Colour is not the only label.</text>'
    )
    parts.append("</svg>")
    path.write_text("\n".join(parts) + "\n", encoding="utf-8")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    findings = load()
    severity = {label: 0 for label in ("Critical", "High", "Medium", "Low", "Other")}
    validation = {
        label: 0
        for label in (
            "Dynamically confirmed",
            "Statically confirmed",
            "Statically supported / inferred",
            "Other",
        )
    }
    for row in findings:
        severity[first_label(row["technical_severity"])] += 1
        validation[validation_bucket(row["validation_status"])] += 1

    bar_chart(
        "Findings by qualitative severity",
        "Qualitative severity describes the consequence on the adapter; CVSS is reported separately.",
        severity,
        ["Critical", "High", "Medium", "Low", "Other"],
        OUT / "severity-distribution.svg",
    )
    bar_chart(
        "Findings by validation status",
        "Evidence strength, not likelihood. Negative results are listed separately in findings/negative-results.md.",
        validation,
        [
            "Dynamically confirmed",
            "Statically confirmed",
            "Statically supported / inferred",
            "Other",
        ],
        OUT / "validation-status.svg",
    )
    print("wrote", OUT / "severity-distribution.svg")
    print("wrote", OUT / "validation-status.svg")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
