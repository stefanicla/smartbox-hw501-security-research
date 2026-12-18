# Accessible PDF sources

The PDF is built from `body.md` with a cover, a print stylesheet, and Chromium's
DevTools `Page.printToPDF`. The cover and body are printed as one document so
the tagged structure and outline are preserved.

## Requirements

- Python 3.8+ with `markdown` and `pypdf`
- Node.js 22+
- Chromium (default `/usr/bin/chromium`; override with `CHROME`)
- Poppler: `pdfinfo`, `pdffonts`, `pdftotext`
- The SVG diagrams already exported in `assets/diagrams/`

## Build

```sh
python3 -m venv ../../.venv-pdf
../../.venv-pdf/bin/pip install markdown pypdf
../../.venv-pdf/bin/python build_pdf.py
```

The build writes `reports/security-assessment.pdf` and records the same file in
`reports/source/combined.pdf` as a build intermediate. The public PDF is the one
under `reports/`.

## Sources

| File | Purpose |
|---|---|
| `body.md` | Accessible narrative: executive summary, device, findings, privacy, threat model, framework summary, limitations, recommendations, glossary, references. |
| `styles.css` | A4 print stylesheet. |
| `build_pdf.py` | Markdown → HTML → PDF, metadata, and verification. |
| `print.mjs` | Chromium DevTools printer with tagged PDF and document outline. |
| `diagrams.py` | Inline SVG diagram generator ported from the private assessment. |
| `export_diagrams.py` | Writes the SVG diagrams into `assets/diagrams/`. |

Regenerate the diagrams after editing `diagrams.py`:

```sh
python3 export_diagrams.py
```

## Verify

```sh
pdfinfo reports/security-assessment.pdf
pdftotext -layout reports/security-assessment.pdf - | head
pdffonts reports/security-assessment.pdf
pdfimages -list reports/security-assessment.pdf
sha256sum reports/security-assessment.pdf
```

`pdfinfo` should report `Tagged: yes`, A4, and the title/author metadata. The
document is text-based and tagged where supported; it is not claimed to be
PDF/UA certified.

## After changes

The author metadata in `build_pdf.py` is set to `stefanicla`. After changing
the report, rebuild the PDF, inspect every page visually, and update
`reports/security-assessment.pdf.sha256`.
