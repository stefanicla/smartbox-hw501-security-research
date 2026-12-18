# Changelog

All notable changes to this publication are recorded here. The format follows
Keep a Changelog, and the project uses semantic versioning for the publication,
not for the device firmware.

## [1.0.0] — 2026-12-19

### Added

- Initial public research repository for the SmartBox HW501 wireless CarPlay /
  Android Auto adapter.
- Twelve consolidated findings (`SBX-2026-01`…`SBX-2026-12`) with validation
  status, sanitized evidence, CWE, CVSS v4.0, EMB3D, ISTG, and LINDDUN mappings.
- Technical documentation: device overview, architecture, firmware analysis,
  network analysis, privacy assessment, threat model, methodology, AI-assisted
  research, limitations, corrections, and glossary.
- Accessible security assessment PDF and detailed technical report.
- Sanitized evidence index and public-safe reproducibility scripts.
- Framework mappings pinned to CWE 5.0, EMB3D 2.0.2, CVSS v4.0, OWASP ISTG
  `c760246`, and LINDDUN.
- Dual licensing: CC BY 4.0 for documentation and diagrams; MIT for original
  scripts.
- Private disclosure drafts outside the public repository.
- Device and retail packaging photographs, processed, redacted, and stripped of
  EXIF metadata.

### Changed

- Consolidated the 42-entry private ledger into 12 public findings; supporting
  observations, negative results, hypotheses, and methodology notes are
  preserved in a crosswalk.
- Corrected 35 stale or overstated claims from the private working report.
- Finalized public metadata: researcher `stefanicla` and GitHub Security
  Advisories as the security contact.

### Security

- Removed raw firmware, dumps, logs, pcaps, key material, phone identifiers,
  host identifiers, and session logs from the public material.
- Added a pre-publication secret-scanning and link-checking gate.

### Known limitations

- The final firmware flash was not executed.
- ADB was not reachable in the tested configuration.
- Activation on an unlicensed unit was not exercised.
- Full SPI flash, fuse state, and physical UART/FEL/fastboot/recovery paths were
  not tested.
- Photographs cover the adapter exterior, retail packaging, and packaging label;
  no rear-label, port-detail, or PCB photograph is included.

The `v1.0.0` tag and initial commit are published at
<https://github.com/stefanicla/smartbox-hw501-security-research>.
