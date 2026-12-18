# SBX-2026-10 — Outdated components with version-in-range CVEs and missing exploit mitigations

## 1. Header

| Field | Value |
|---|---|
| Public ID | `SBX-2026-10` |
| Title | Outdated components with version-in-range CVEs and missing exploit mitigations |
| Qualitative severity | `Medium` |
| CVSS v4.0 | **Not scored.** A version inside a published CVE range is not proof of reachability or exploitability, and no CVE was exploited. See [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md). |
| Validation status | `Statically supported, not validated` |
| Confidence | `Low/Medium` |
| Component | `SHTTPD 1.42, Mongoose 7.8, protobuf 3.14, BTstack vendor, AirPlay SDK, BusyBox 1.33.2, glibc 2.35` |
| Affected version | `app v126 / rootfs 20250829` |
| First seen | `2026-11-28` |
| CWE | Primary `CWE-1104`; secondary `CWE-1395, CWE-693` |
| EMB3D threats (TID) | `TID-202, TID-327 (candidate; no direct mapping)` |
| EMB3D properties (PID) | `PID-312, PID-3122` |
| EMB3D mitigations (MID) | `MID-025, MID-026, MID-027, MID-044, MID-041` |
| ISTG tests | `ISTG-FW-CONF-001, ISTG-DES-CONF-001, ISTG-UI-CONF-001` |
| LINDDUN | None. This is a component and hardening finding, not a privacy data flow. |
| Legacy references | `F9, F28, F29, F10` |
| Supporting evidence IDs | E9, E10, E24 |
| Public report | `findings/SBX-2026-10-outdated-components.md` |

## 2. Plain-English summary

The adapter ships a large set of third-party components, and several of them are
old enough to fall inside published vulnerability ranges. Examples include the
SHTTPD 1.42 web server (circa 2010), Mongoose 7.8 (built without TLS),
protobuf 3.14, a vendor Bluetooth stack derived from BTstack, an Apple AirPlay
SDK, BusyBox 1.33.2, hostapd/wpa_supplicant 2.10-devel, glibc 2.35, and a
Linux 5.4.220 kernel. The binaries are also built with weak exploit mitigations:
the application executables are non-PIE, have no stack canary, use only partial
RELRO, and lack FORTIFY; the kernel configuration omits several modern
mitigations.

Those two facts do not add up to a working exploit. A version string tells you
which code base was used; it does not tell you whether the vulnerable function
is reachable on this device, whether the vendor backported a fix, whether the
configuration enables the vulnerable feature, or whether a public exploit can be
adapted to this RISC-V target. This finding records the component inventory, the
representative CVE ranges, and the reachability questions that remain. No CVE
was exploited, and no end-to-end compromise was demonstrated.

## 3. Why this matters

- **The attack surface is network-facing and plaintext.** SHTTPD serves the
  local management API and the update handler. Mongoose is the HTTP and DNS
  client used by the application, and its TLS support is compiled out. Several
  parsers therefore consume attacker-reachable or on-path-reachable data
  without a transport-security layer.
- **Weak mitigations raise the cost of every memory-safety bug.** Non-PIE
  executables, missing stack canaries, partial RELRO, and a kernel without
  KASLR, W^X, stack protection, FORTIFY, hardened usercopy, LSM, seccomp, or
  user namespaces make control-flow hijacking and post-exploitation easier if a
  parser bug is found.
- **The device is long-lived and hard to patch.** Some components are
  end-of-life, and the vendor fork and SDK patch levels are not embedded. A
  component inventory is the first step toward a patch and lifecycle process.
- **The risk is conditional.** The finding should not be read as "the device is
  exploitable." It should be read as "several components are old, the build is
  weakly hardened, and the reachability work has not been done."

## 4. Technical root cause

The root cause is lifecycle and build hygiene, not a single coding mistake:

1. **Old or end-of-life components.** SHTTPD 1.42 is the last upstream release
   of its line and predates modern hardening. Mongoose 7.8 predates the 7.22
   security release. protobuf 3.14 is an end-of-life branch. BusyBox 1.33.2 is
   a 2021 release. hostapd/wpa_supplicant report `2.10-devel`, a development
   string that does not identify the source snapshot. glibc 2.35 is a 2022
   release. The kernel reports 5.4.220 (2022) although it was rebuilt in 2025.
2. **Vendor forks with unknown patch levels.** The Bluetooth stack reports
   `ZA_NAS_BT01 V2.7.2 20250611` and is built from BTstack source, but the
   upstream base and any vendor backports are not embedded. The AirPlay
   libraries contain `AirPlay/320.17.3` and Apple MFi source names, but the
   numeric SDK version and patch level are not embedded.
3. **Deliberately disabled or absent security features.** Mongoose TLS is
   compiled out (`MG_TLS=none`); `mg_tls_init` returns "TLS is not enabled".
   Neither the app partition nor the rootfs contains OpenSSL/libssl/libcrypto.
   The update path uses MD5 supplied in the same archive as the image, not a
   signature (`SBX-2026-02`).
4. **Weak build hardening.** All 17 unique ELF objects in the app partition are
   stripped. Executables are `ET_EXEC` (non-PIE), have partial RELRO, no stack
   canary, no FORTIFY symbols, and NX. The rootfs is mixed: hostapd and
   wpa_supplicant are PIE with full RELRO, but BusyBox, `adbd`, and
   `UpdateServer` are non-PIE and none of the executables use stack canaries.
5. **Weak kernel hardening.** The kernel configuration lacks KASLR, kernel
   W^X, stack protector, FORTIFY, hardened usercopy, LSM, seccomp, and user
   namespaces; module signing is off. These facts are analysed in
   `SBX-2026-08`; they are repeated here only because they change the impact of
   a component-level memory-safety bug.

CWE-1104 (use of unmaintained third-party components) is the primary mapping.
CWE-1395 (dependency on a vulnerable third-party component) and CWE-693
(protection mechanism failure) are secondary.

### 4.1 Component, version, and CVE assessment

**Reading the table.** "In range?" means the reported version falls inside the
published affected range. "Applicability established?" asks whether this
assessment proved that the vulnerable code is present in the built
configuration, reachable by the relevant attacker, and exploitable on this
device. For almost every row the answer is **No**. CVE identifiers and ranges
are reproduced from the static assessment notes for version-range context; they
are not a claim that a working exploit exists.

| Component | Version / evidence | Representative CVE / issue | In range? | Applicability established? | Reachability note |
|---|---|---|---|---|---|
| SHTTPD (`UpdateServer`) | 1.42; literal `1.42`, source path `shttpd-1.42/src/io_dir.c`, `_shttpd_put_dir` | CVE-2011-2900 — stack buffer overflow in `_shttpd_put_dir` via HTTP PUT | Yes (unpatched 1.42) | **No** | `UpdateServer` listens on AP port 80. The PUT handler is compiled in, but `put_auth`, `.htpasswd`, and the runtime configuration are unknown. A public exploit would need RISC-V adaptation. |
| SHTTPD (`UpdateServer`) | 1.42; SSL capability string but no `libssl`/`libcrypto` dependency and no `SSL_*` imports | No TLS backend linked; management and OTA traffic is plaintext HTTP | Not a CVE range; design issue | Confirmed at code level | An on-path attacker on the AP or LAN can read or modify management and update traffic. No TLS library is present in the app or rootfs. |
| Mongoose (`libMSNUtils.so`) | 7.8; literal `7.8` and `Mongoose v.%s`; used as a client (`mg_http_connect`, `mg_send`) | CVE-2026-52056 — `skip_chunk` off-by-one OOB read in chunked HTTP CRLF handling | Yes (< 7.22) | **No** | Needs an attacker-controlled or on-path plaintext HTTP response with chunked encoding. The application uses the Mongoose client path; no server or WebSocket entry point was found. |
| Mongoose (`libMSNUtils.so`) | 7.8; DNS resolver strings (`udp://223.5.5.5:53`, `mg_sendnsreq`) | CVE-2026-52064 — sequential DNS transaction ID enables response injection | Yes (< 7.22) | **No** | DNS spoofing could redirect plaintext activation or OTA endpoints. No DNSSEC and no TLS mitigation. The race was not attempted. |
| Mongoose TLS | 7.8; `mg_tls_init` calls `mg_error("TLS is not enabled")` | CVE-2026-11404, CVE-2026-5246, CVE-2026-2968 — TLS-code issues | **No** (`MG_TLS=none`) | No — not applicable | TLS code is not compiled in; there is no `libssl` or mbedTLS dependency. |
| protobuf C++ lite | 3.14.0; build path in `CPAAProxyEx`; MessageSet symbols in `libprotobuf-lite.so` | CVE-2022-1941 — MessageSet parsing OOM / memory exhaustion | Yes (< 3.18.3) | **No** | MessageSet code is present, but no application-level MessageSet schema was found. If the schema uses ordinary messages, the issue is not reachable. |
| BTstack vendor fork (`blueware`) | `ZA_NAS_BT01 V2.7.2 20250611`; upstream base and backports unknown | CVE-2026-28526 / 28527 / 28528 — AVRCP Controller/Target OOB reads (< 1.8.1) | Likely yes (vendor backport unknown) | **No** | Requires a paired or adjacent Bluetooth Classic peer and crafted AVRCP `VENDOR_DEPENDENT` responses. Not tested. |
| BTstack vendor fork (`blueware`) | Same; A2DP/AVDTP source paths present | CVE-2026-93015 — A2DP SEP discovery OOB write (through 1.8.2) | Likely yes (backport unknown) | **No** | Requires a bonded peer and an AVDTP DISCOVER response with excessive endpoints. Not tested. |
| Apple AirPlay SDK (`libAirPlay.so`) | `AirPlay/320.17.3`; exact SDK version not embedded | CVE-2025-24132 — stack buffer overflow, zero-click RCE on AirPlay/CarPlay receivers | **Unknown** — firmware 2025-06-30 postdates Apple's 2025-04-29 SDK fix, but the vendor patch level is unknown | **No** | Local Wi-Fi/AirPlay reachability. The iAP2 pairing flow can plausibly yield Wi-Fi credentials, but that path was not confirmed on this device. This is the highest-priority component to validate. |
| Apple AirPlay SDK (`libAirPlay.so`) | Same | CVE-2025-30422 — integer/buffer overflow in the AirPlay SDK | **Unknown** (same SDK) | **No** | Same precondition and same patch-status unknown as CVE-2025-24132. |
| BusyBox | 1.33.2 (2025-03-01 build) | CVE-2022-48174 — `ash` stack overflow (through 1.36.1) | Yes | **No** | `ash` is `/bin/sh`. A local shell or an application that passes attacker data to `system()`/`popen()` is the relevant precondition. Root is already available through other paths, so incremental impact is limited. |
| BusyBox | 1.33.2 | CVE-2021-42378 … 42386 — `awk` use-after-free family (published range 1.16–1.33.1) | **Borderline:** 1.33.2 is outside the published range, but the source notes record the same `awk` code as 1.33.1 | **No** | `awk` is present, but no boot script or service passes attacker-controlled data to `awk`. Incremental impact is low. |
| hostapd / wpa_supplicant | 2.10-devel; exact snapshot not embedded | CVE-2023-52160 — PEAP Phase-2 bypass (through 2.10) | Version range yes | **No — not applicable to current configuration** | The AP is WPA2-PSK only (`wpa=2`, `wpa_key_mgmt=WPA-PSK`, `rsn_pairwise=CCMP`, `auth_algs=1`); no EAP, SAE, RADIUS, or WPS is enabled. Re-evaluate if the configuration changes. |
| glibc | 2.35 | CVE-2023-4911 — "Looney Tunables" (2.34–2.38) | Yes | **No** | Needs a SUID binary and a local shell. The mode-preserving Squashfs listings show no SUID/SGID entries, but ownership/UID-GID and unlisted directories remain unknown (see `N-04`). No unprivileged context was observed. |
| Linux kernel | 5.4.220 (built 2025-09-09) | CVE-2024-1086 (nf_tables UAF, fixed in 5.4.269) and CVE-2023-0386 (overlayfs `copy_up`) as examples | Candidate only (vendor backports unknown) | **No** | Kernel configuration lacks user namespaces, LSM, and seccomp; no unprivileged local context was observed. Kernel hardening is analysed in `SBX-2026-08`. |
| Other libraries | LVGL 8.3.1, FDK AAC (2.0.x-era, exact unknown), x264 (approximately core 164), WebRTC AEC (legacy) | No applicable CVE established; x264 CVE-2025-25467 is disputed/withdrawn and encoder-only | n/a | **No** | Local UI or audio processing; reachability with attacker-controlled media was not proven. |

### 4.2 Missing exploit mitigations

| Area | Observation | Consequence |
|---|---|---|
| App executables | `ET_EXEC` non-PIE, no stack canary, partial RELRO, no FORTIFY, stripped | A memory-safety defect is more likely to become control-flow hijack or a crash. |
| App libraries | `ET_DYN` PIC, partial RELRO, no canary, no FORTIFY | Same, for parser code in shared libraries. |
| Rootfs executables | hostapd and wpa_supplicant are PIE with full RELRO; BusyBox, `adbd`, and `UpdateServer` are non-PIE; no canaries | Mixed. The network-facing `UpdateServer` is non-PIE with partial RELRO. |
| Kernel | No KASLR, W^X, stack protector, FORTIFY, hardened usercopy, LSM, seccomp, or user namespaces; module signing off | Weakens exploit mitigation and post-exploitation containment (see `SBX-2026-08`). |
| Transport | No TLS on the local API or OTA; no OpenSSL in app or rootfs; MD5-only update integrity | An on-path attacker can reach parser code and tamper with update metadata (`SBX-2026-02`). |
| Modules | Unsigned `awbase.ko` loaded from writable `/etc`; unsigned `8733bs.ko` | Boot-time code execution if write access is obtained (see `SBX-2026-07`). |

## 5. Preconditions and attack path

There is no single attack path in this finding. The table below records the
preconditions that would have to hold for a component CVE to matter:

| Component class | Precondition for the vulnerable code to be reachable | Established? |
|---|---|---|
| SHTTPD | AP client reaches port 80, the PUT handler is enabled, and PUT authentication is absent or bypassable | No: handler is compiled in, runtime configuration unknown |
| Mongoose HTTP | Attacker controls or intercepts a plaintext HTTP response and can force chunked encoding | No: no interception test |
| Mongoose DNS | Attacker can spoof or race plaintext DNS for an activation/OTA hostname | No: no DNS attack test |
| BTstack | Attacker is a paired or adjacent Bluetooth Classic peer and can send crafted AVRCP/A2DP responses | No: no Bluetooth fuzzing or exploit test |
| AirPlay SDK | Attacker reaches the AirPlay/CarPlay receiver over the local Wi-Fi link; SDK is unpatched | No: patch status unknown; no exploit test |
| BusyBox / glibc / kernel | Attacker has a local shell or an unprivileged context and a reachable vulnerable path | No: no unprivileged context observed; SUID ownership unknown |

**No end-to-end attack path is demonstrated.** The finding is a risk inventory
and a validation plan, not a proof of compromise.

## 6. Practical consequences

### Demonstrated

- The component versions and build paths are present in the extracted
  binaries: SHTTPD 1.42, Mongoose 7.8, protobuf 3.14.0, BTstack vendor
  `ZA_NAS_BT01 V2.7.2`, AirPlay `AirPlay/320.17.3`, BusyBox 1.33.2,
  hostapd/wpa_supplicant 2.10-devel, glibc 2.35, and Linux 5.4.220.
- Mongoose TLS is compiled out; the app and rootfs contain no OpenSSL.
- The app executables and the network-facing `UpdateServer` have the hardening
  gaps listed above.
- The kernel configuration lacks the mitigations listed above.

### Inferred or not demonstrated

- **CVE reachability and exploitability.** No CVE was exploited. A version in a
  range does not prove that the vulnerable function is present, enabled,
  reachable, or exploitable on RISC-V.
- **Vendor patch level.** The BTstack upstream base, the AirPlay SDK build, the
  hostapd/wpa snapshot, the adbd baseline, and the glibc/kernel patch level are
  unknown. Vendors commonly backport fixes without changing version strings.
- **AirPlay SDK patch status.** The firmware date postdates Apple's published
  fix, so a patched SDK is possible. The assessment did not establish whether
  the fix is present. This is the highest-priority validation item.
- **No device, phone, or vehicle compromise.** None was demonstrated.

## 7. Validation method and status

- **Static inventory:** `file`, `strings`, `readelf`, and build-path analysis of
  the app partition and rootfs; version strings and source paths were recorded.
- **CVE comparison:** the reported versions were compared with published
  affected ranges in the static assessment notes. No exploit was run.
- **Hardening checks:** ELF type, PIE, RELRO/BIND_NOW, stack canary, FORTIFY,
  NX, and kernel configuration were inspected.
- **No dynamic validation:** no component was fuzzed, no CVE was exploited, and
  no reachability test was performed.

**Status:** statically supported, not validated. Confidence: low/medium,
depending on the component. The version evidence is high confidence; the
applicability is low confidence.

## 8. Sanitized evidence

Public references:

- [`../docs/network-analysis.md`](../docs/network-analysis.md) — listeners,
  HTTP surface, and transport security.
- [`../data/findings.csv`](../data/findings.csv) — `SBX-2026-10` row and
  mapping fields.
- [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md) — CWE-1104, CWE-1395,
  CWE-693.
- [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md) — TID-202 and
  TID-327 as candidates.
- [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md) — ISTG configuration
  tests.
- [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md) — why this finding is not
  scored.

The underlying component notes and firmware are private workspace material and
are not published. Only version strings, build paths, CVE identifiers, and
hardening observations are reproduced here. No binary, key, or raw log is
included.

Legacy identifiers are preserved for traceability: **F9** (obsolete components),
**F28** (rootfs components and versions), **F29** (version-in-range CVEs, no
exploit proof), **F10** (missing ELF hardening). Supporting evidence IDs:
**E9** (component/CVE notes), **E10** (ELF hardening), **E24** (BusyBox,
wpa_supplicant, glibc versions).

## 9. Remediation

### Immediate

- Determine the AirPlay SDK patch level first. If the SDK predates Apple's
  2025-04-29 fix, treat CVE-2025-24132 and CVE-2025-30422 as high-priority
  and update the SDK.
- Confirm the BTstack upstream base and whether the 2026 AVRCP/A2DP fixes are
  backported into `ZA_NAS_BT01 V2.7.2`.
- Confirm the SHTTPD runtime configuration: whether PUT is enabled, whether
  `put_auth`/`.htpasswd` is used, and whether directory listing or CGI is on.
- Replace or upgrade Mongoose 7.8 and enable a supported TLS path, or terminate
  TLS in front of the client where possible.

### Short-term

- Build the app and rootfs with PIE, stack canaries, full RELRO, and FORTIFY.
- Enable the kernel mitigations listed in `SBX-2026-08`.
- Remove or disable unused components and handlers: directory listing, CGI,
  unused protobuf MessageSet paths, unused AirPlay/BT profiles, and any
  debugging or test tools.
- Add signature verification and anti-rollback to the update path
  (`SBX-2026-02`); MD5 in the same archive is not an authenticity control.
- Track vendor advisories and apply security updates on a defined schedule.

### Long-term

- Maintain a software bill of materials with pinned versions and patch status.
- Adopt a component lifecycle and end-of-life policy; do not ship unsupported
  branches.
- Add parser fuzzing for SHTTPD, Mongoose, protobuf, BTstack, and the AirPlay
  stack.
- Require reproducible builds and record the exact source snapshots for vendor
  forks.
- Establish a vendor security-contact and coordinated-disclosure process.

## 10. Disclosure status

No CVE was assigned to this finding, and no CVE was exploited. The CVE
identifiers in the table are third-party references used for version-range
context. The available evidence does not record a vendor notification date or
response; none should be inferred.

## 11. References

Framework and repository references:

- [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md)
- [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md)
- [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md)
- [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md)
- [`../docs/network-analysis.md`](../docs/network-analysis.md)
- [`../data/findings.csv`](../data/findings.csv),
  [`../data/references.csv`](../data/references.csv)
- `REF-CWE`, `REF-EMB3D`, `REF-CVSS4`, `REF-ISTG` in
  [`../data/references.csv`](../data/references.csv)

Third-party advisory sources consulted during the static assessment
(2026-11-28, as recorded in the source notes):

- SHTTPD CVE-2011-2900: <https://nvd.nist.gov/vuln/detail/CVE-2011-2900>;
  <https://github.com/advisories/GHSA-3jhp-7x6r-7792>
- Mongoose 7.22 release and advisories:
  <https://github.com/cesanta/mongoose/releases/tag/7.22>;
  <https://security-tracker.debian.org/tracker/CVE-2026-52056>;
  <https://github.com/cesanta/mongoose/security/advisories>
- protobuf CVE-2022-1941: <https://nvd.nist.gov/vuln/detail/CVE-2022-1941>;
  <https://github.com/advisories/GHSA-8gq9-2x98-w8hf>
- BTstack CVE-2026-93015: <https://github.com/advisories/GHSA-8JFQ-VH53-XQF3>;
  CVE-2026-28526 / 28527 / 28528:
  <https://www.openadvisories.org/vendor/bluekitchen/btstack>;
  <https://osv.dev/vulnerability/CVE-2026-28526>
- AirPlay CVE-2025-24132 and CVE-2025-30422:
  <https://support.apple.com/en-us/122403>;
  <https://nvd.nist.gov/vuln/detail/CVE-2025-24132>;
  <https://nvd.nist.gov/vuln/detail/CVE-2025-30422>;
  <https://www.oligo.security/blog/airborne>
- BusyBox CVE-2022-48174:
  <https://ubuntu.com/security/CVE-2022-48174>;
  <https://busybox.net/news.html>
- hostapd/wpa_supplicant advisories: <https://www.w1.fi/security/>;
  <https://nvd.nist.gov/vuln/detail/cve-2023-52160>
- glibc CVE-2023-4911: <https://ubuntu.com/security/CVE-2023-4911>
- Linux CVE-2024-1086: <https://nvd.nist.gov/vuln/detail/cve-2024-1086>

## 12. Change history

| Date | Change |
|---|---|
| 2026-12-06 | Initial public version. Component inventory, representative CVE ranges, and hardening gaps recorded without claiming reachability or exploitability. |
