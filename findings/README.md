# Findings

This directory contains the reviewed findings. It is a consolidation of the
private assessment ledger, not a copy of it.

## Public identifiers

Findings use `SBX-2026-NN`. The year is the assessment year, not the firmware
year. The private ledger used `F1`–`F42`; every public finding preserves its
legacy references so a reader can trace it back.

## Status labels

| Label | Meaning |
|---|---|
| **Dynamically confirmed** | Observed on the device during the assessment. |
| **Statically confirmed** | Proven from extracted code, configuration, or firmware layout; not executed end to end. |
| **Statically supported, not dynamically validated** | The code or configuration supports the conclusion, but an important step was not executed. |
| **Hypothesis** | Plausible from partial evidence; not established. |
| **Negative** | A test looked for something and did not find it. |
| **False positive / withdrawn** | An earlier claim was corrected or withdrawn. |

A status describes evidence, not likelihood. A statically confirmed finding can
be more important than a dynamically confirmed one.

## Severity

The header uses a qualitative severity (`Critical`, `High`, `Medium`, `Low`) for
the consequence on the adapter. CVSS v4.0 is shown separately. CVSS is
deliberately conservative: it does not assume that a compromised adapter
compromises the phone or the vehicle, because that was not demonstrated. See
`../mappings/cvss-v4.md`.

## The twelve findings

| ID | Title | Qualitative severity | CVSS | Validation | Legacy |
|---|---|---|---|---|---|
| [SBX-2026-01](SBX-2026-01-getlogs-command-injection.md) | Unauthenticated root command injection via `/getlogs` | Critical | 8.7 High | Dynamically confirmed | F5 |
| [SBX-2026-02](SBX-2026-02-unsigned-firmware-update.md) | Unauthenticated firmware replacement without signature verification | Critical | 7.7 High | Static; final flash not executed | F3, F17 |
| [SBX-2026-03](SBX-2026-03-unauthenticated-api.md) | Unauthenticated local management API with permissive CORS and no CSRF | High | 8.7 High | Dynamically confirmed | F1, F4, F39 |
| [SBX-2026-04](SBX-2026-04-default-wifi-psk.md) | Shared default WPA2 PSK removes the only access barrier | High | 7.1 High | Dynamically and statically confirmed | F2 |
| [SBX-2026-05](SBX-2026-05-root-adb.md) | Root ADB daemon with authentication disabled by default; access not established | High static / negative runtime | 7.0 High | Static; runtime access not established | F16, F33–F35, F40 |
| [SBX-2026-06](SBX-2026-06-pairing-secrets-cleartext.md) | Long-lived AirPlay and Bluetooth pairing secrets stored in cleartext on writable UDISK | High | 6.8 Medium | Key material confirmed; abuse inferred | F18, F19, F27, F8 |
| [SBX-2026-07](SBX-2026-07-unverified-boot.md) | No verified boot; unsigned modules loadable from a writable overlay | High/Medium | Not scored | Static; persistence untested | F23, F30, F37, F38 |
| [SBX-2026-08](SBX-2026-08-unhardened-kernel.md) | Unhardened kernel and exposed introspection interfaces | Medium/High | Not scored | Statically confirmed | F21, F22, F10 |
| [SBX-2026-09](SBX-2026-09-log-bundle-exposure.md) | Log bundle exposes PSK, network identifiers, and phone data | Medium technical / High privacy | 7.1 High | Dynamically and statically confirmed | F4, F8, F25, F31 |
| [SBX-2026-10](SBX-2026-10-outdated-components.md) | Outdated components with version-in-range CVEs and missing exploit mitigations | Medium | Not scored | Static support; not validated | F9, F28, F29, F10 |
| [SBX-2026-11](SBX-2026-11-hardcoded-keys.md) | Hardcoded Bluetooth/licensing AES keys and predictable local PIN | Medium | Not scored | Keys static; PIN inferred; send not demonstrated | F15, F7, F14 |
| [SBX-2026-12](SBX-2026-12-mdns-disclosure.md) | mDNS advertisement discloses services and identifying TXT keys | Low | Not scored | Static inference; TXT values not observed | F13 |

## Public evidence map

The evidence index carries the full metadata and hashes. This table is a quick
crosswalk from each finding to its sanitized public evidence.

| Finding | Public evidence |
|---|---|
| SBX-2026-01 | E-001, E-002, E-004, E-023 |
| SBX-2026-02 | E-003, E-004, E-008 |
| SBX-2026-03 | E-006, E-023, E-024 |
| SBX-2026-04 | E-003 |
| SBX-2026-05 | E-006, E-014, E-023, E-026, E-028 |
| SBX-2026-06 | E-009, E-010 |
| SBX-2026-07 | E-003, E-005, E-007, E-027 |
| SBX-2026-08 | E-003, E-011, E-012 |
| SBX-2026-09 | E-015, E-018 |
| SBX-2026-10 | E-003, E-004, E-012, E-017 |
| SBX-2026-11 | E-020 |
| SBX-2026-12 | E-013, E-025 |

## Full ledger disposition

No F entry was deleted. Each one is either a public finding, a supporting
observation (`S`), a negative result (`N`), a hypothesis (`H`), or a methodology
note (`M`).

| F | Original claim | Disposition | Public anchor |
|---|---|---|---|
| F1 | Local HTTP API without authentication, session, or CSRF; CORS `*` | Finding | SBX-2026-03 |
| F2 | Default WPA2 PSK, printed in logs | Finding | SBX-2026-04 |
| F3 | Unauthenticated firmware flash | Finding | SBX-2026-02 |
| F4 | Log tar in the web root, downloadable | Finding | SBX-2026-09 (primary), SBX-2026-03 (supporting) |
| F5 | `getlogs` command injection to root | Finding | SBX-2026-01 |
| F6 | Activation/licensing endpoint and JSON data | Supporting | S-01 |
| F7 | Bluetooth auth HTTP endpoint with hardcoded AES | Supporting | S-02 |
| F8 | Phone name/MAC in logs and `boxsettings.ini` | Finding/supporting | SBX-2026-09, SBX-2026-06 |
| F9 | Obsolete components | Finding | SBX-2026-10 |
| F10 | Missing ELF hardening | Supporting | SBX-2026-08, SBX-2026-10 |
| F11 | No telnet/SSH/reverse shell in the app partition | Negative | N-02 |
| F12 | Rootfs/kernel recovered via read-only dump | Methodology | M-01 |
| F13 | mDNS advertises/browses services | Finding | SBX-2026-12 |
| F14 | `blueware` `system()`/`chmod 777` PTY path | Hypothesis | H-02 |
| F15 | Hardcoded AES keys; default PIN | Finding | SBX-2026-11 |
| F16 | `adbd` root, endpoints, no `adb_keys` | Finding | SBX-2026-05 |
| F17 | Recovery `UpdateServer` byte-identical | Finding/supporting | SBX-2026-02 |
| F18 | AirPlay Ed25519 private seed in clear | Finding | SBX-2026-06 |
| F19 | Feasycom TLV real BR/EDR link key | Finding | SBX-2026-06 |
| F20 | Root DES hash; console root in inittab | Supporting | S-03 |
| F21 | Kernel lacks hardening controls | Finding | SBX-2026-08 |
| F22 | `/proc/config.gz`, dmesg, debugfs, io_uring, raw sockets | Finding | SBX-2026-08 |
| F23 | Unsigned modules; `awbase.ko` from writable `/etc` | Finding | SBX-2026-07 |
| F24 | Root console shell configured; serial reachability uncertain | Supporting | S-04 |
| F25 | `app.log` contains PSK/SSID/BSSID/phone data | Finding | SBX-2026-09 |
| F26 | `private.bin` opaque 32-byte value | Hypothesis | H-01 |
| F27 | UDISK writable, no integrity | Finding/supporting | SBX-2026-06, SBX-2026-07 |
| F28 | Rootfs component versions | Finding | SBX-2026-10 |
| F29 | CVE version-in-range, no exploit | Finding | SBX-2026-10 |
| F30 | Persistence surfaces | Finding | SBX-2026-07 |
| F31 | `app.log` statistics | Finding | SBX-2026-09 |
| F32 | Extraction lacks mode/ownership/SUID | Methodology/negative | M-02, N-04 |
| F33 | ADB auth disabled by default | Finding | SBX-2026-05 |
| F34 | `adbd` root, shell `/bin/sh`, services | Finding | SBX-2026-05 |
| F35 | Smartsocket static 5037; closed at runtime | Finding | SBX-2026-05 |
| F36 | Andes toolchain requires a special objdump | Methodology | M-03 |
| F37 | U-Boot env recovery/fastboot, no verify/secure | Finding | SBX-2026-07 |
| F38 | eGON.BT0 FEL/crashdump, no RSA secure boot observed | Finding | SBX-2026-07 |
| F39 | Runtime listeners 80/dynamic/5354; 5037 closed | Supporting | S-05 (primary), SBX-2026-03 (supporting) |
| F40 | ADB not reachable via USB/Wi-Fi | Negative/supporting | N-03, SBX-2026-05 |
| F41 | 240 s idle capture: no autonomous external traffic | Negative | N-01 |
| F42 | Reboot capture: no autonomous external traffic | Negative | N-01 |

## Supporting observations

| ID | Item | Legacy |
|---|---|---|
| S-01 | Activation/licensing endpoint and payload fields | F6 |
| S-02 | Bluetooth auth endpoint and hardcoded-key envelope | F7 |
| S-03 | Root DES hash and console root configuration | F20 |
| S-04 | Serial console configured; reachability uncertain | F24 |
| S-05 | Runtime listeners and closed port 5037 | F39 |

## Negative results and hypotheses

See [negative-results.md](negative-results.md) for N-01…N-04 and H-01…H-04.

## Methodology notes

| ID | Item | Legacy |
|---|---|---|
| M-01 | Read-only dump method through the confirmed RCE | F12 |
| M-02 | Extraction metadata limitations | F32 |
| M-03 | Andes/RISC-V toolchain note | F36 |

## Reading order

1. Start with the README and the accessible PDF.
2. Read `SBX-2026-01` for the anchor finding.
3. Read `SBX-2026-02` and `SBX-2026-03` for the update and API surfaces.
4. Read `SBX-2026-04` for the access precondition.
5. Read `SBX-2026-05`…`SBX-2026-08` for the platform and credential issues.
6. Read `SBX-2026-09`…`SBX-2026-12` for privacy, components, keys, and discovery.
7. Read `negative-results.md` before quoting any absence claim.

## Verification

- Every finding has a CWE, an EMB3D decision, an ISTG decision, a CVSS decision,
  and at least one evidence reference.
- The crosswalk maps every F entry exactly once.
- `scripts/check_framework_ids.py` verifies the identifiers.
- `evidence/evidence-index.csv` maps every public evidence file to a finding and
  a private origin.
