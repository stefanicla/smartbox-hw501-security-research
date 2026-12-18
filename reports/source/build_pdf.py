#!/usr/bin/env python3
"""Build the accessible security-assessment PDF.

The cover and body are printed as one HTML document so Chromium can keep the
tagged structure and document outline. A small running header appears on the
cover; the cover is designed to accommodate it.

Requires:
- Python `markdown` and `pypdf`
- Node.js and Chromium (for print.mjs)
- Poppler `pdfinfo`, `pdffonts`, `pdftotext`

Usage:
    python3 reports/source/build_pdf.py
"""

from __future__ import annotations

import html
import pathlib
import subprocess
import sys

import markdown

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT_PDF = ROOT / "reports" / "security-assessment.pdf"
BODY_MD = HERE / "body.md"
COMBINED_HTML = HERE / "combined.html"
COMBINED_PDF = HERE / "combined.pdf"

TITLE = "SmartBox HW501 — Security Assessment"
AUTHOR = "stefanicla"
SUBJECT = "Accessible security assessment of the SmartBox HW501 wireless CarPlay / Android Auto adapter"
KEYWORDS = "SmartBox, HW501, CarPlay, Android Auto, security assessment, firmware, privacy"

COVER = """<div class="cover">
  <div>
    <div class="kicker">Independent security research</div>
    <h1>Security Assessment of the SmartBox&nbsp;HW501 Wireless CarPlay / Android&nbsp;Auto Adapter</h1>
    <div class="rule"></div>
    <div class="subtitle">What the device does, what was found, what was demonstrated, and what remains untested.</div>
  </div>
  <div class="meta">
    <div><strong>Device:</strong> SmartBox HW501</div>
    <div><strong>Firmware:</strong> OTA v126 / 20250630126</div>
    <div><strong>Assessment:</strong> 28 November 2026</div>
    <div><strong>Publication:</strong> 19 December 2026</div>
    <div><strong>Researcher:</strong> @@AUTHOR@@</div>
  </div>
  <div class="foot">
    Prepared from sanitized evidence. This document is not a product certification.
    See the repository for the technical report, findings, and evidence index.
  </div>
</div>
"""


def body_markdown() -> str:
    md = markdown.Markdown(
        extensions=["extra", "tables", "fenced_code", "sane_lists", "toc"],
        output_format="html5",
    )
    return md.convert(BODY_MD.read_text(encoding="utf-8"))


def combined_html() -> str:
    cover = COVER.replace("@@AUTHOR@@", html.escape(AUTHOR))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>{html.escape(TITLE)}</title>
<meta name="author" content="{html.escape(AUTHOR)}">
<meta name="description" content="{html.escape(SUBJECT)}">
<meta name="keywords" content="{html.escape(KEYWORDS)}">
<link rel="stylesheet" href="styles.css">
<style>
  @page {{ size: A4; }}
  .cover {{ height: auto; min-height: 232mm; break-after: page; }}
  .cover h1 {{ break-before: auto; }}
</style>
</head><body>
{cover}
{body_markdown()}
</body></html>
"""


def run(command: list[str]) -> None:
    print("+", " ".join(command))
    subprocess.run(command, check=True)


def set_metadata(path: pathlib.Path) -> None:
    try:
        from pypdf import PdfReader, PdfWriter
    except Exception as exc:  # noqa: BLE001
        print(f"metadata note: pypdf unavailable: {exc}", file=sys.stderr)
        return
    reader = PdfReader(str(path))
    writer = PdfWriter(clone_from=reader)
    writer.add_metadata(
        {
            "/Title": TITLE,
            "/Author": AUTHOR,
            "/Subject": SUBJECT,
            "/Keywords": KEYWORDS,
            "/Creator": "Chromium via print.mjs",
        }
    )
    tmp = path.with_suffix(".meta.pdf")
    with tmp.open("wb") as handle:
        writer.write(handle)
    tmp.replace(path)


def main() -> int:
    if not BODY_MD.is_file():
        print(f"missing {BODY_MD}", file=sys.stderr)
        return 2

    COMBINED_HTML.write_text(combined_html(), encoding="utf-8")
    run(["node", str(HERE / "print.mjs"), str(COMBINED_HTML), str(COMBINED_PDF), "body"])

    OUT_PDF.parent.mkdir(parents=True, exist_ok=True)
    OUT_PDF.write_bytes(COMBINED_PDF.read_bytes())
    set_metadata(OUT_PDF)

    for command in (["pdfinfo", str(OUT_PDF)], ["pdffonts", str(OUT_PDF)]):
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        for line in result.stdout.splitlines():
            if line.startswith(("Title:", "Author:", "Subject:", "Keywords:", "Pages:", "Page size:", "Tagged:", "name")):
                print(line)

    print("WROTE", OUT_PDF)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
