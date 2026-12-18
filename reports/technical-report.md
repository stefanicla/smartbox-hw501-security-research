# SmartBox HW501 — Technical Security Research Report

**Device:** SmartBox HW501 wireless CarPlay / Android Auto adapter
**Application firmware:** OTA v126 (`20250630126`)
**Assessment date:** 2026-11-28
**Publication:** 2026-12-19
**Researcher:** `stefanicla`
**Companion document:** [Accessible security assessment (PDF)](security-assessment.pdf)

> This report is written for security professionals and researchers. It
> summarizes and links to the full finding reports, documentation, evidence
> index, and framework mappings. It does not replace them.

## 1. Executive summary

The adapter is a small Linux computer that bridges a phone to a car's
infotainment unit. It exposes a local Wi-Fi access point, a web UI and HTTP API,
Bluetooth, USB, a firmware update path, and writable storage for pairing data.
The assessment found that the local API is unauthenticated and that a
client-controlled field in the `/getlogs` handler reaches a shell command. The
injected command runs as root. This is the anchor finding: it turns a local web
bug into full control of the adapter.

The update path accepts an unsigned image and verifies only an MD5 value that
travels in the same archive. The final flash was not executed, so this is a
statically confirmed capability, not a demonstrated persistent compromise. The
access point uses a product-wide default WPA2 passphrase; once an attacker is on
the AP, the API and the command injection are reachable without further
credentials.

The adapter stores an AirPlay pairing identity (including a private Ed25519
seed) and Bluetooth link keys in clear on a writable JFS2 filesystem. The keys
are confirmed; impersonation and MITM were inferred, not demonstrated. The
kernel and boot chain lack several hardening and verification mechanisms. No
verified boot was observed; the full SPI flash, fuse state, and physical
FEL/fastboot/recovery paths were not tested.

No phone or vehicle compromise was demonstrated. No intentional backdoor or
autonomous telemetry was found in the app partition or in two short network
observation windows. Those negative results are narrow: the unit was already
licensed, activation was not exercised, and the captures cover 240 seconds plus
a reboot.

## 2. Device, firmware, and threat model

The device is an Allwinner V821 RISC-V RV32 system with 16 MiB SPI NOR flash,
Linux 5.4.220, an OpenWrt/Tina root filesystem, and a SquashFS application
partition. The application firmware was obtained from the vendor's public OTA
service (118 chunks; MD5 verified against the vendor manifest). The rootfs,
kernel, U-Boot, UDISK, and private partition were recovered through read-only
dumps after the `getlogs` path was confirmed.

The main assets are control of the adapter, firmware integrity, the AirPlay
pairing identity, Bluetooth link keys, phone identifiers, and the audio path
between phone and car. The main actors are a nearby Wi-Fi attacker, an
update-path attacker, a physical attacker, a malicious paired device, and the
vendor/backend. See [the threat model](../docs/threat-model.md) for the trust
boundaries and attack trees.

The threat model does not assume that compromise of the adapter compromises the
phone or the vehicle. That distinction drives the conservative CVSS scores.

## 3. Methodology and AI-assisted research

The assessment combined static and dynamic work:

- OTA acquisition, hash verification, SquashFS extraction, ELF analysis,
  strings, cross-references, and decompilation with REA 6.9.0 and Ghidra 12.2.
- A benign `getlogs` validation that wrote a marker in volatile RAM and removed
  it, plus read-only dumps of the rootfs, kernel, U-Boot, UDISK, and private
  partition.
- Passive traffic capture on an isolated AP for 240 seconds, and a reboot
  capture.
- Framework mapping to CWE 5.0, CVSS v4.0, EMB3D 2.0.2, OWASP ISTG, and LINDDUN.

**Validation update (2026-12-06).** A short read-only pass re-checked the API,
runtime processes, USB/ADB state, boot configuration, and mDNS. It confirmed that
the `UpdateServer` process itself is root (PID 195), saw `CPAAProxyEx` on a
dynamic port (34509), found `adbd` absent in the power-adapter boot, and
received no mDNS response. A direct-USB function switch started `adbd` as PID
427 root, but the UDC reported `not attached`; the host saw no device. Results
are E-023–E-028.

The workflow used `deepseek-v4.1-flash` through Claude Code CLI 2.1.337. The
model supported analysis and drafting; the researcher set the scope, authorized
dynamic tests, reviewed the evidence, and is responsible for the published
claims. Analysis tools ran locally; model inference is remote. See
[the AI-assisted research note](../docs/ai-assisted-research.md) and
[the methodology](../docs/methodology.md).

## 4. Architecture and attack surface

The boot chain is U-Boot/eGON → Linux → `/init` → BusyBox init → `rc.final` →
services. The main processes are `UpdateServer` (HTTP on port 80),
`CPAAProxyEx`, `blueware`, `mdnsd`, `adbd`, hostapd, and udhcpd. The app
partition is writable through the update path; `rootfs_data` is a writable JFFS2
overlay; UDISK is writable and holds settings, keys, and logs.

The attack surface that matters is the local AP: HTTP management, the update
handler, the log handler, mDNS, and Bluetooth. The USB ADB interface is present
in the binary but was not reachable in the tested configuration. Physical
interfaces (UART, FEL, fastboot, recovery) were not exercised.

See [the architecture document](../docs/architecture.md) and
[the firmware analysis](../docs/firmware-analysis.md).

## 5. Findings

The full reports are in [`findings/`](../findings/). Each has a plain-English
summary, root cause, preconditions, demonstrated vs inferred impact, validation,
sanitized evidence, remediation, and disclosure status.

| ID | Finding | Qualitative severity | CVSS | Validation |
|---|---|---|---|---|
| [SBX-2026-01](../findings/SBX-2026-01-getlogs-command-injection.md) | Root command injection via `/getlogs` | Critical | 8.7 High | Dynamically confirmed |
| [SBX-2026-02](../findings/SBX-2026-02-unsigned-firmware-update.md) | Unsigned firmware replacement | Critical | 7.7 High | Static; final flash not executed |
| [SBX-2026-03](../findings/SBX-2026-03-unauthenticated-api.md) | Unauthenticated API; CORS `*`; no CSRF | High | 8.7 High | Dynamically confirmed |
| [SBX-2026-04](../findings/SBX-2026-04-default-wifi-psk.md) | Shared default WPA2 passphrase | High | 7.1 High | Dynamically and statically confirmed |
| [SBX-2026-05](../findings/SBX-2026-05-root-adb.md) | Root ADB; auth off by default; access not established | High static / negative runtime | 7.0 High | Static; runtime negative |
| [SBX-2026-06](../findings/SBX-2026-06-pairing-secrets-cleartext.md) | AirPlay/BT pairing secrets in clear on writable UDISK | High | 6.8 Medium | Key material confirmed; abuse inferred |
| [SBX-2026-07](../findings/SBX-2026-07-unverified-boot.md) | No verified boot; unsigned modules from writable overlay | High/Medium | Not scored | Static; persistence untested |
| [SBX-2026-08](../findings/SBX-2026-08-unhardened-kernel.md) | Unhardened kernel; exposed introspection | Medium/High | Not scored | Statically confirmed |
| [SBX-2026-09](../findings/SBX-2026-09-log-bundle-exposure.md) | Log bundle exposes passphrase, identifiers, phone data | Medium technical / High privacy | 7.1 High | Dynamically and statically confirmed |
| [SBX-2026-10](../findings/SBX-2026-10-outdated-components.md) | Outdated components; version-in-range CVEs | Medium | Not scored | Static support; not validated |
| [SBX-2026-11](../findings/SBX-2026-11-hardcoded-keys.md) | Hardcoded AES keys; predictable PIN | Medium | Not scored | Keys static; PIN inferred |
| [SBX-2026-12](../findings/SBX-2026-12-mdns-disclosure.md) | mDNS service and TXT-key disclosure | Low | Not scored | Static inference; values not observed |

### 5.1 The anchor finding

`SBX-2026-01` is the only finding with demonstrated root command execution. The
`getlogs` handler builds a `tar` command through `system()` using the
client-supplied `datetime` field. A benign marker proved execution; a second
command read `/proc/self/status` and returned `Uid: 0 0 0 0`, `Gid: 0 0 0 0`,
and full capabilities. The injected `id` output was not captured, so the proof
is the status output, not an `id` string.

The command runs as the web server's child. The web server's own status was not
separately read. The finding is a missing-input-neutralization bug combined with
the server running as root. It is reachable from the AP; it is not an
internet-remote vulnerability.

### 5.2 The update path

`SBX-2026-02` is statically confirmed. The handler accepts base64 chunks, writes
them to a temporary archive, extracts it, compares an MD5 value supplied in the
same archive, unmounts the app partition, and writes the image with `dd`. No
signature, TLS, hardware/version check, or anti-rollback check was found. The
final flash was not executed. The recovery `UpdateServer` is byte-identical to
the app copy, but recovery-mode exploitation was not triggered.

### 5.3 Credentials and identities

`SBX-2026-04` is the access precondition: one unit was joined with the
product-wide default WPA2 passphrase, and the string is shared in the firmware.
`SBX-2026-06` covers the AirPlay Ed25519 private seed and the Bluetooth link
keys stored in clear on writable UDISK. The key material is confirmed; active
impersonation, MITM, and past-session decryption were not demonstrated.
`SBX-2026-11` covers two hardcoded AES-128 keys and an inferred default PIN; the
HTTP JSON send was not demonstrated.

### 5.4 Platform and privacy

`SBX-2026-07` and `SBX-2026-08` describe the missing verified boot, unsigned
module loading, writable overlay, and kernel hardening gaps. They are
defense-in-depth weaknesses without a demonstrated exploit. `SBX-2026-09`
describes the downloadable log bundle: 305,152 bytes containing `app.log`,
`dmesg.log`, and `bt.log`, with the AP passphrase, SSID/BSSID, chip ID, phone
name/MAC, AUTHREQ frames, and a link key. `SBX-2026-10` lists outdated components
and explains why version-in-range is not proof of exploitability.
`SBX-2026-12` describes mDNS services and TXT keys; runtime values were not
observed.

## 6. Privacy and external communications

The privacy assessment uses LINDDUN categories. The most relevant are Linking,
Identifying, Data Disclosure, and Unawareness. The adapter stores identifiers
and long-lived credentials, and its log bundle is downloadable from the AP. The
UI can upload the bundle; no upload was observed. Static endpoints include the
OTA server, the activation/licensing server, and the Bluetooth authentication
server, all over plain HTTP. Activation was not observed because the unit was
already licensed.

The two capture windows found no autonomous external traffic. This is a narrow
negative result: a quiet four-minute window and a reboot window do not prove the
absence of dormant or conditionally triggered behavior.

See [the privacy assessment](../docs/privacy-assessment.md) and
[the network analysis](../docs/network-analysis.md).

## 7. Framework mapping summary

| Framework | Result |
|---|---|
| CWE 5.0 | Root causes: CWE-78, CWE-494, CWE-306, CWE-1392, CWE-312, CWE-532, CWE-1104, among others. |
| CVSS v4.0 | Seven findings scored; highest 8.7. Five findings not scored because the validated path is insufficient. |
| EMB3D 2.0.2 | Device properties, 23 finding-threat mappings across 19 threats, 34 mitigation identifiers; candidates marked where the model does not fit precisely. |
| OWASP ISTG | 30 selected tests: 11 tested, 19 partially tested, 0 not tested in the selected set. Not a full ISTG run. |
| LINDDUN | Category-level privacy matrix for logs, AirPlay/BT identities, the default PSK, mDNS, and static keys. |

Every identifier is pinned in `mappings/data/`. The mappings are not
certifications. See [`mappings/`](../mappings/).

## 8. Evidence and reproduction

The private workspace keeps the original firmware and dumps with SHA-256
manifests. The public repository publishes:

- firmware and binary hashes;
- sanitized command outputs and structure summaries;
- packet counts and observed/unobserved tables, not raw pcaps;
- the public-safe scripts in [`scripts/`](../scripts/).

The evidence index maps every public item to a finding, a legacy `F*`/`E*`
reference, an opaque `PRIV-###` origin, and a SHA-256. Raw logs, pcaps, keys,
phone identifiers, host identifiers, and session data are withheld. The
305,152-byte log bundle exists in the private project-root evidence; an earlier
note that said it was not retained was scoped to a different directory and is
corrected in [`docs/corrections.md`](../docs/corrections.md).

Reproduction commands:

```sh
python3 scripts/verify_hashes.py evidence/sanitized/hashes/firmware-sha256.txt
python3 scripts/check_framework_ids.py
python3 scripts/check_publication.py
```

## 9. Limitations and corrections

The main untested items are the final firmware flash, activation on an
unlicensed unit, ADB access, full SPI flash and fuse state, UART/FEL/fastboot/
recovery, persistence, the private partition, active AirPlay/Bluetooth abuse,
and CVE exploitability. Photographs cover the adapter exterior, retail packaging,
and packaging label; no rear-label, port-detail, or PCB photograph is included.

The private working report contained 35 stale or overstated claims. They are
listed with their corrections in [`docs/corrections.md`](../docs/corrections.md).
The most important are: the RCE is local to the AP, not internet-remote; the
phone was not compromised; telemetry was not observed; the firmware was not
flashed; ADB was not reached; `private.bin` encryption is unconfirmed; and the
log upload is browser-driven, not automatic.

See [the limitations](../docs/limitations.md).

## 10. Disclosure and conclusion

As of 2026-12-19, no vendor contact, advisory submission, or CVE request has
been made; the researcher decided to publish as independent research without
prior vendor notification. The repository is published at
<https://github.com/stefanicla/smartbox-hw501-security-research>. Private
disclosure drafts, including full reproduction detail, are outside the public
repository. See [`DISCLOSURE.md`](../DISCLOSURE.md).

The device is not malicious on the evidence available. It is exploitable by
design: a shared default passphrase, an unauthenticated local API, a root
command injection, an unsigned update path, and long-lived pairing secrets in
clear. The practical recommendation is to avoid using it with a personal phone
in public, shared, or untrusted environments, to power it off when not in use,
and not to upload logs unless necessary. A vendor fix would require
authentication, input neutralization, signed updates with anti-rollback,
per-device credentials, secure key storage, and a credible patch process.

## Appendix A — Ledger crosswalk

The complete `F1`–`F42` disposition is in
[`findings/README.md`](../findings/README.md). Every private entry is mapped to a
public finding, a supporting observation, a negative result, a hypothesis, or a
methodology note. No entry was deleted.

## Appendix B — Toolchain

| Tool | Version / role |
|---|---|
| Claude Code CLI | 2.1.337; agent interface |
| `deepseek-v4.1-flash` | Underlying model |
| REA MCP | 6.9.0; binary analysis and evidence |
| Ghidra | 12.2 PUBLIC; decompilation |
| capstone | 5.0.x; RISC-V disassembly |
| pyelftools | 0.33; ELF parsing |
| unblob / lz4 / squashfs-tools | Extraction and decompression |
| tcpdump | Passive capture |
| Chromium / Node.js / Ghostscript / Poppler | PDF build and inspection |

## Appendix C — References

- [MITRE CWE 5.0](https://cwe.mitre.org/)
- [MITRE EMB3D 2.0.2](https://emb3d.mitre.org/)
- [FIRST CVSS v4.0](https://www.first.org/cvss/v4.0/)
- [OWASP IoT Security Testing Guide](https://owasp.org/www-project-iot-security-testing-guide/)
- [LINDDUN](https://linddun.org/)
- Kacper Serewiś, "Reverse engineering a cheap CarPlay dongle" (2026-09-20) — <https://kacperserewis.net/blog/reverse-engineering-smartbox-hw501> (independent prior public research on the same platform; not coordinated with this assessment)
