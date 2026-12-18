# OWASP IoT Security Testing Guide coverage

The OWASP IoT Security Testing Guide (ISTG) is a test catalog, not a score. This
matrix records which ISTG tests informed which finding. It is a coverage
statement for this assessment, not a claim that the device was tested against
the entire guide.

**Version:** ISTG `main` commit
`c7602460d234733a235688c8fbeb0f8eb2e472ef` (checklist and test catalog),
release v1.0.0 (2024-03-01), accessed 2026-12-06. Only the 30 tests relevant to
the examined components are listed; identifiers and names are pinned in
`mappings/data/owasp-istg-c760246-ids.csv`.

## Status definitions

- **Tested** — exercised against the device or its extracted firmware with
  retained evidence.
- **Partially tested** — a meaningful part was exercised, but a step remains
  static, untested, or blocked by a precondition.
- **Not tested** — identified as relevant, but not exercised.
- **Not applicable** — the component or interface is absent from the examined
  scope.

## Matrix

| Test ID | Test name | Finding | Status | Evidence / note |
|---|---|---|---|---|
| ISTG-DES-AUTHZ-001 | Unauthorized Access to the Data Exchange Service | SBX-2026-01, -03 | Tested | Unauthenticated requests returned 200 for read handlers; log bundle downloadable. |
| ISTG-DES-INFO-001 | Disclosure of Implementation Details | SBX-2026-03 | Tested | Directory listings and error responses exposed server details. |
| ISTG-DES-INFO-002 | Disclosure of Ecosystem Details | SBX-2026-03 | Tested | Web UI and API reveal device model and service structure. |
| ISTG-DES-INFO-003 | Disclosure of User Data | SBX-2026-09 | Tested | Log bundle contains PSK, SSID/BSSID, chip ID, phone name/MAC, link key. |
| ISTG-DES-CONF-001 | Usage of Outdated Software | SBX-2026-10 | Partially tested | Version inventory and CVE range comparison; no exploit. |
| ISTG-DES-SCRT-001 | Access to Confidential Data | SBX-2026-06, -11 | Partially tested | Key material located and classified; values not published. |
| ISTG-DES-CRYPT-001 | Usage of Weak Cryptographic Algorithms | SBX-2026-11 | Partially tested | AES-128-ECB with hardcoded keys; network send not demonstrated. |
| ISTG-DES-INPV-001 | Insufficient Input Validation | SBX-2026-01, -03 | Tested | `datetime` is not neutralized before the shell; CORS/Origin checks absent. |
| ISTG-DES-INPV-002 | Code or Command Injection | SBX-2026-01 | Tested | Benign marker and `/proc/self/status` prove root command execution. |
| ISTG-WRLS-AUTHZ-001 | Unauthorized Access to the Interface | SBX-2026-04 | Tested | AP joined with the product-wide default WPA2 passphrase. |
| ISTG-WRLS-CRYPT-001 | Usage of Weak Cryptographic Algorithms | SBX-2026-04, -11 | Partially tested | WPA2-PSK with a short shared default; no handshake attack performed. |
| ISTG-WRLS-INFO-001 | Disclosure of Implementation Details | SBX-2026-12 | Partially tested | mDNS service names present; TXT values not observed. |
| ISTG-WRLS-INFO-002 | Disclosure of Ecosystem Details | SBX-2026-12 | Partially tested | Service browsing list present; runtime advertisement not fully captured. |
| ISTG-WRLS-INFO-003 | Disclosure of User Data | SBX-2026-09, -12 | Partially tested | Log exposure confirmed; mDNS identifier values unobserved. |
| ISTG-WRLS-INPV-002 | Code or Command Injection | SBX-2026-01 | Tested | The injection is reachable over the wireless interface. |
| ISTG-PROC-AUTHZ-001 | Unauthorized Access to the Processing Unit | SBX-2026-05 | Partially tested | `adbd` root and auth-off default static; ADB not reachable at runtime. |
| ISTG-PROC-AUTHZ-002 | Privilege Escalation | SBX-2026-05, -07, -08 | Partially tested | Root services and unsigned module loading static; no local escalation test. |
| ISTG-MEM-SCRT-001 | Unencrypted Storage of Secrets | SBX-2026-06 | Partially tested | AirPlay seed and BT link keys stored in clear; contents withheld. |
| ISTG-MEM-INFO-004 | Disclosure of User Data | SBX-2026-06 | Partially tested | Phone names/MACs and key structures present; no public reproduction. |
| ISTG-MEM-INFO-005 | Insecure Binary Compilation Options | SBX-2026-08 | Tested | ELF hardening inventory: non-PIE, no canary, partial RELRO. |
| ISTG-FW-CONF-001 | Usage of Outdated Software | SBX-2026-10 | Partially tested | Component versions from strings/build paths; patch levels often unknown. |
| ISTG-FW[INST]-INFO-001 | Disclosure of User Data | SBX-2026-06, -09 | Tested | UDISK keys and log bundle contents confirmed. |
| ISTG-FW[INST]-CRYPT-001 | Insufficient Verification of the Bootloader Signature | SBX-2026-07 | Partially tested | U-Boot/eGON strings and environment show no verified boot; physical boot not exercised. |
| ISTG-FW[UPDT]-AUTHZ-001 | Unauthorized Firmware Update | SBX-2026-02 | Partially tested | Handler accepts chunks without auth; final flash not executed. |
| ISTG-FW[UPDT]-CRYPT-001 | Insufficient Firmware Update Signature | SBX-2026-02 | Partially tested | No signature check found; MD5 only. |
| ISTG-FW[UPDT]-CRYPT-003 | Insecure Transmission of the Firmware Update | SBX-2026-02 | Partially tested | Plain HTTP update path; interception not demonstrated. |
| ISTG-FW[UPDT]-CRYPT-004 | Insufficient Verification of the Firmware Update Signature | SBX-2026-02, -07 | Partially tested | Signature verification absent in the update and boot paths. |
| ISTG-FW[UPDT]-LOGIC-001 | Insufficient Rollback Protection | SBX-2026-02 | Partially tested | No anti-rollback check found; not tested with an older image. |
| ISTG-UI-AUTHZ-001 | Unauthorized Access to the Interface | SBX-2026-03 | Tested | UI/API handlers answer without authentication. |
| ISTG-UI-CONF-001 | Usage of Outdated Software | SBX-2026-10 | Partially tested | Web server version and libraries identified; no exploit. |

## Coverage summary

Of the 30 selected tests:

- **Tested:** 11
- **Partially tested:** 19
- **Not tested:** 0
- **Not applicable:** 0

The denominator is the 30 tests selected for the components actually examined
(data exchange service, firmware, memory, processing unit, wireless interface,
user interface). It is not the full ISTG catalog, and it is not a measure of
device security. A test marked “Tested” means the assessment has evidence for
the test objective in the examined configuration; it does not mean the device
passes.

Tests for I2C, UART, physical debug ports, and other interfaces were not part of
the selected scope. They are not counted as “not tested” in the table above
because they were outside the component selection; the physical-access
limitations are stated in `docs/limitations.md`.
