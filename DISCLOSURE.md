# Disclosure status

This file records only verified events. It does not speculate about vendor
responses, remediation timelines, or CVE assignments.

## Current status

**As of 2026-12-19, no vendor contact, advisory submission, or CVE request has
been made for this research.** The researcher decided to publish as independent
research without prior vendor notification. The repository is published at
<https://github.com/stefanicla/smartbox-hw501-security-research>.

Private disclosure drafts, including full reproduction detail, are kept outside
this repository in `../private-disclosure/` in the private workspace. They are
not part of the public release.

## Verified timeline

| Date | Event | Status |
|---|---|---|
| 2026-11-28 | Security assessment performed on one SmartBox HW501 unit (app OTA v126). | Completed |
| 2026-11-28 | Private technical report and accessible PDF prepared for the device owner. | Completed |
| 2026-09-20 | Independent public reverse-engineering write-up of the HW501 platform (Kacper Serewiś) published. | Noted; no coordination |
| 2026-12-06 | Public repository assembled locally from sanitized material. | Completed |
| 2026-12-18 | Researcher name, GitHub Security Advisories contact, and device photographs added; repository finalized locally. | Completed |
| 2026-12-18 | Decision: publish as independent research without prior vendor notification. | Recorded |
| — | Vendor notification. | Not performed |
| — | CVE request or CNA submission. | Not performed |
| 2026-12-19 | Public repository published on GitHub (`main` branch, tag `v1.0.0`). | Completed |

## What is withheld

The public repository does not contain:

- copy-paste exploit payloads or step-by-step weaponization;
- raw firmware, dumps, logs, pcaps, or key material;
- phone names/MACs, BSSIDs, host identifiers, or device-unique secrets;
- vendor contact details that have not been verified.

The private disclosure package may contain full payloads and reproduction steps.
It is deliberately outside the public repository.

## Decisions and next actions

The researcher decided on 2026-12-18 to publish this research as independent
work without prior vendor notification.

Not yet authorized:

1. Verify the manufacturer's legal identity and security contact.
2. Decide whether to request CVE identifiers from an appropriate CNA.
3. Re-review the public findings against any vendor response.

These actions require the researcher's explicit authorization. This file will be
updated only with verified dates and outcomes.
