# Diagrams

Diagram sources are kept here. Mermaid sources (`.mmd`) are used in GitHub
Markdown; SVG exports are used in the PDF. Do not edit only the exported SVG:
keep the source and regenerate it.

## Required diagrams

| Source | Purpose | Used in |
|---|---|---|
| `system-context.mmd` / `.svg` | Phone, car, adapter, AP, USB, vendor infrastructure | README, device overview, PDF |
| `research-workflow.mmd` / `.svg` | Acquisition → extraction → analysis → validation → evidence → mapping | methodology, PDF |
| `security-exposure.mmd` / `.svg` | Access control → authentication → exposed services → device compromise | README, threat model, PDF |
| `partition-map.svg` | Nine MTD partitions | architecture, firmware analysis, PDF |
| `boot-chain.mmd` / `.svg` | U-Boot → kernel → init → services → recovery | architecture, PDF |
| `update-flow.mmd` / `.svg` | Browser-driven OTA and missing authenticity check | firmware analysis, SBX-2026-02, PDF |
| `getlogs-injection.mmd` / `.svg` | Request → handler → shell → root | SBX-2026-01, PDF |
| `external-communications.mmd` / `.svg` | Static endpoints and observed/unobserved paths | network analysis, PDF |
| `attack-tree.mmd` | Attack paths for getlogs, update, ADB, physical access | threat model, PDF |
| `evidence-pipeline.mmd` | Private original → sanitized excerpt → public index | evidence README, methodology |
| `disclosure-timeline.mmd` | Verified disclosure events only | DISCLOSURE.md, PDF |
| `privacy-data-flow.mmd` | Logs, keys, identifiers, vendor flows | privacy assessment, PDF |

## Style rules

- Use a legend for observed, inferred, and untested relationships.
- Do not rely on color alone; use labels, line styles, or shapes.
- Keep text large enough for a printed A4 page.
- Avoid decorative graphics.
- For SVG, include `<title>` and `<desc>` and `role="img"`.
- For Mermaid, use plain node IDs and short labels; avoid HTML styling that
  disappears in dark mode.

Charts live in `../charts/`; they are generated from `data/findings.csv` by
`scripts/render_assets.py`.
