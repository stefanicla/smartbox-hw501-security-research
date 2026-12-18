# Framework mappings

This directory maps the reviewed findings to five frameworks. The mappings are
analytical aids, not certifications. A mapping says that a finding fits a
framework's definition; it does not prove exploitability, coverage, or
compliance.

## Pinned sources

| Framework | Version / revision | Source | Accessed |
|---|---|---|---|
| MITRE CWE | 5.0 (2026-10-28) | <https://cwe.mitre.org/> | 2026-12-06 |
| MITRE EMB3D | 2.0.2 (2026-06-01); STIX 2.0.1 dataset | <https://emb3d.mitre.org/> | 2026-12-06 |
| CVSS v4.0 | 4.0 (2023-11-01) | <https://www.first.org/cvss/v4.0/> | 2026-12-06 |
| OWASP ISTG | `main` commit `c7602460d234733a235688c8fbeb0f8eb2e472ef`; release v1.0.0 (2024-03-01) | <https://owasp.org/www-project-iot-security-testing-guide/> | 2026-12-06 |
| LINDDUN | GO / PRO / MAESTRO framework description | <https://linddun.org/> | 2026-12-06 |

The EMB3D STIX dataset used for verification is
`emb3d-stix-2.0.1.json`, SHA-256
`3fed4b36a8907cefcfcb2ae051e0dae87bfdb18d23ffa780731e3dda0cebc1d8`.
It is not redistributed in this repository; only the identifiers and short
names needed for the mapping are published in `mappings/data/`.

## Method

1. Start from the technical root cause, not from the consequence. A command
   injection is CWE-78 even if the consequence is credential theft.
2. Use the lowest defensible abstraction level. Prefer a Base CWE over a Class
   or Pillar when the evidence supports it.
3. Assign a framework identifier only when the official definition fits. If no
   identifier fits, write **No defensible mapping**. Do not force a match.
4. Preserve the legacy `F*` and `E*` references so a reader can trace a public
   finding back to the private assessment record.
5. Record confidence:
   - **Direct** — the definition and the evidence align without interpretation.
   - **Candidate** — plausible, but the evidence leaves an important condition
     unverified.
   - **No defensible mapping** — the framework does not describe this weakness.

## Severity is not one number

The findings use two different ideas:

- **Qualitative severity** in the finding header (`Critical`, `High`,
  `Medium`, `Low`) describes the consequence on the adapter. It is a judgement,
  not a standard.
- **CVSS v4.0** is a standardized, conservative score. It deliberately does not
  assume that a compromised adapter compromises the phone or the vehicle. As a
  result, a finding can have a `Critical` consequence on the adapter and a
  `High` CVSS score.

The README and each finding show both. `mappings/cvss-v4.md` explains every
metric choice and every decision not to score.

## Validation

`scripts/check_framework_ids.py` checks that every identifier used in
`data/findings.csv` and the mapping documents appears in the pinned CSV lists in
`mappings/data/`, and that every CVSS vector parses. Run it before publication.

## Files

- `mitre-cwe.md` — root-cause classification.
- `cvss-v4.md` — vectors, scores, and metric rationale.
- `mitre-emb3d.md` — properties, threats, mitigations, residual risk.
- `owasp-istg.md` — assessment coverage matrix.
- `linddun.md` — privacy threat categories.
- `data/` — machine-readable identifier lists used by the validator.
