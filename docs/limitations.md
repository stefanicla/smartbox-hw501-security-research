# Limitations — SmartBox HW501

This assessment has deliberate boundaries. Some are scope decisions, some are missing evidence, and some are unresolved version questions. This document states them directly so that a reader does not mistake a bounded result for a complete one.

The most important distinction is between:

- **What was observed**: the `getlogs` command injection as root, the unauthenticated local API, the exposed pairing material, and the negative ADB and traffic results.
- **What was inferred**: end-to-end firmware replacement, persistence, impersonation, and CVE reachability.
- **What was not tested**: activation on an unlicensed unit, a real flash, ADB access, UART, FEL/fastboot/recovery, persistence, the private partition, and vendor retention.

## 1. Untested items

| Untested item | Why it was not tested | What would close it |
|---|---|---|
| Activation on a genuinely unlicensed unit | The test unit was already licensed (`license status:1`). Removing the licence or obtaining an unlicensed unit was not authorized. | Obtain an unlicensed unit or a vendor-authorized de-licensing path; run it in an isolated lab and capture boot traffic, logs, and the activation exchange. |
| End-to-end firmware flash | The update logic is clear statically, but executing it would overwrite the app partition. The final flash was out of scope, and no verified recovery path had been demonstrated. | Use a sacrificial unit and first establish a recovery path (for example, test UART or FEL before flashing). Then flash a signed, known test image, confirm the device boots, and verify that rollback and recovery work. |
| ADB access | The USB gadget `18d1:4ee1` did not enumerate within 60 seconds; `adb devices` was empty; port 5037 was closed. The runtime authentication variable fetch returned 404. | Try other data cables, ports, hosts, USB modes, and boot timings. Run an authorized negative control with authentication enabled and a known recovery path. |
| UART / serial console | No physical UART access or test was performed. The runtime `console=` is empty, and the kernel logged that it could not open an initial console. | Locate the UART pads, use a level shifter, capture the boot log, and test whether the `inittab` root respawn is reachable. |
| FEL, fastboot, and recovery | The interfaces appear in U-Boot strings and environment (`boot_recovery`, `boot_fastboot`, FEL/crashdump strings in eGON.BT0), but they were not exercised. | Use Allwinner FEL tooling on a sacrificial unit; verify recovery and fastboot entry, and document whether they are protected. |
| Persistence | The writable overlay, unsigned modules, and modifiable `/etc` are static observations. No persistence test was run. | On a sacrificial unit, write a benign marker into the overlay or an unsigned module, reboot, verify it survives, and then restore the device. |
| Private partition (`private.bin`) | The partition contains 32 high-entropy bytes followed by `0xFF` filler. Its purpose is unknown; no key or provisioning documentation was available. Decryption was not attempted. | Obtain vendor provisioning documentation or secure-element access; run controlled experiments on a sacrificial unit. Do not brute-force a device secret. |
| Vendor retention of uploaded logs | The vendor's servers, retention policy, and access controls are outside the device. No upload was observed or authorized. | Vendor transparency request or legal process; a consented upload capture with server-side data-retention disclosure. |

Additional behaviours that were not demonstrated end to end:

- Phone or vehicle compromise. The findings concern data stored on the dongle; no phone or vehicle was compromised.
- AirPlay receiver impersonation or Bluetooth phone impersonation. The key material is confirmed; the abuse is inferred.
- mDNS TXT values. The keys are present in the binary; the actual values were not observed.
- `factoryreset`, `setupp2p`, `updateboxsettings`, and `uploadappdatas`/`requestupdate` as live requests. The handlers are static evidence; only the read-only and `getlogs` endpoints were exercised.
- CVE exploitation. No CVE was exploited, and no exploit was written.
- Kernel exploitation. The kernel is unhardened, but no kernel exploit was attempted.
- Radio fuzzing. The Wi-Fi and Bluetooth drivers were not fuzzed.
- Vendor server security. The assessment covers the device's requests and endpoints, not the vendor's infrastructure.

## 2. Version uncertainty

| Component | What is known | What is uncertain | What would close it |
|---|---|---|---|
| Apple AirPlay SDK (`libAirPlay`, `libAirPlaySupport`) | Apple MFi-derived receiver code; string `AirPlay/320.17.3`; firmware date 2025-06-30 | The exact SDK build and patch level. The firmware postdates Apple's April 2025 fix, but vendor backports or omissions are unknown. CVE-2025-24132 and CVE-2025-30422 status is unknown. | Vendor SBOM or build metadata; binary comparison against fixed SDK versions; an authorized runtime version query. |
| BTstack vendor fork (`blueware`) | `ZA_NAS_BT01 V2.7.2 20250611`; BTstack source paths | The upstream base and whether 2026 AVRCP/A2DP fixes were backported. CVE-2026-28526/28527/28528 and CVE-2026-93015 are plausible, not proven. | Vendor source or SBOM; binary diff against upstream versions; targeted protocol fuzzing. |
| hostapd / wpa_supplicant | `2.10-devel`; runtime AP is WPA2-PSK only | The exact source snapshot, commit date, and backport state. `-devel` is not a release tag. | Exact source commit or build ID; configuration review if EAP, SAE, RADIUS, or WPS is enabled later. |
| adbd | Vendor/AOSP-derived; no version string; root daemon; `ADB_AUTH_ENABLE` default off in the binary | The AOSP baseline, the runtime authentication state, and whether the daemon starts in a given USB mode. The 2026-12-06 power-adapter boot had no `adbd`; the 2026-11-28 USB boot observed PID 226 root. A 2026-12-06 direct-USB function switch started `adbd` PID 427 root, but the UDC reported `not attached`; the host saw no device. The environment fetch returned 404. | Binary diff against known AOSP adbd; capture `ADB_AUTH_ENABLE` at runtime; repeat on a known data port; vendor source. |
| Linux kernel | 5.4.220, built 2025-09-09, RISC-V RV32; embedded IKCONFIG analysed | The vendor patch level. The version string predates the build by years; a vendor can cherry-pick fixes without changing the version string. | Vendor patch list or SBOM; binary diff against stable 5.4.y; targeted CVE checks. |
| glibc | 2.35 | The distribution patch level and whether specific stable fixes were applied. | Vendor package list or SBOM; binary version comparison. |
| Rootfs build date | Vendor build `tina.masnuo.20250829.041049` (2025-08-29) | It is not the kernel build date (2025-09-09), and it is not the forced runtime clock (2025-09-09 13:12:32). The three must not be conflated. | Build metadata; vendor release notes. |

A related version caveat: the `nds32le` string in ELF `.comment` sections is a vendor toolchain naming artifact. The binaries are RISC-V; `readelf -h` reports `Machine: RISC-V`. The tag should not be read as an architecture claim.

## 3. Scope and configuration limits

- **One firmware build.** The app image is OTA v126 (`20250630126`); the rootfs build is `20250829`. A different build, region, or hardware revision may differ.
- **One hardware unit.** The device was a single owned unit. Unit-to-unit variation in partitions, calibration data, or vendor provisioning was not assessed.
- **Runtime configuration.** The AP was WPA2-PSK. The hostapd configuration also contains `wpa_pairwise=TKIP` alongside `rsn_pairwise=CCMP`; `wpa=2` still restricts the AP to WPA2. If the configuration changes, the Wi-Fi CVE conclusions must be re-evaluated.
- **No firmware modification.** No persistent setting, module, or partition was written. Persistence is a static inference.
- **No third-party targets.** No phone, vehicle, or third-party accessory was tested.
- **No vendor infrastructure testing.** The vendor OTA, activation, and Bluetooth auth servers were not probed beyond what the device itself would do. Their ownership, security, and retention practices are unknown.

## 4. Evidence gaps

The evidence base is sufficient for the published findings but incomplete in specific, documentable ways:

1. **`04-evidence` is empty.** REA evidence identifiers are cited in the findings ledger, but no materialized REA bundles are present. A reader cannot re-inspect the decompiler evidence without re-running REA against the hashed binaries.
2. **Missing hash manifests.** Most dynamic packages have no local SHA-256 manifest; only the traffic and reboot captures do. Original dumps and the app image have verified manifests.
3. **ADB runtime environment missing.** `adbd_env.txt` contains `Error: 404` in two packages. The runtime `ADB_AUTH_ENABLE` value was never captured; authentication-off is a static conclusion.
4. **Empty or missing outputs.** `rea_id.txt` is 0 bytes (the `id` output was not saved; the root proof is `/proc/self/status`). The first ADB run produced an empty `adb-devices.txt`. The traffic setup `route.txt` and pre-capture `conn.txt` were never retained.
5. **Probe path drift.** Several live probe files cited by early notes lived in the project tree, not inside the audit directory, so the old relative paths were dead. Some of those probe files exist; the notes should be read with their citations, not the dead paths.
6. **dmesg copy mismatch.** `01-extracted/udisk/logs/dmesg.log` is 0 bytes, while `03-dynamic/device-logs/dmesg.log` is 24,131 bytes. The populated copy is the one used for runtime statements.
7. **Empty indicator files are inconclusive.** The `susp`, `shellapi`, `privkey`, and `aws_akid` scans produced no hits, yet `UpdateServer` imports `system` and `popen`. Those empty files are not proof of absence.
8. **No on-device ownership data.** The SquashFS listings preserve modes but not owners. UID/GID, capabilities, and unlisted directories remain unknown.
9. **The 305,152-byte log archive.** An early note scoped to the audit directory said the downloaded log archive was absent. The archive exists in the project tree outside the audit directory (`logs.tar`, 305,152 bytes) and its size is verifiable there. This reconciles the earlier note with the retained artifact: the note's scope was the audit directory, not the wider project tree. Its contents were not republished or re-verified in this documentation because they contain the AP PSK, network identifiers, and phone data. This is a provenance correction, not a new finding.
10. **No vendor SBOM or source.** Version and patch conclusions rest on embedded strings, build paths, and binary structure.
11. **No full physical image of every partition.** The app, rootfs, boot, environment, UDISK, and private partitions were obtained. The assessment does not claim a complete raw flash image of the entire device.

## 5. Legal and ethical limits

- Testing was performed on an owned device, in a controlled lab with an isolated test AP, with the owner as operator and supervisor.
- No destructive web endpoint (factory reset or P2P reconfiguration) was invoked. The `getlogs` test used benign markers; the dumps were read-only; the reboot was a controlled, authorized action; cleanup was verified.
- These documents do not reproduce firmware images, raw key material, personal identifiers, or packet captures. They describe mechanisms and evidence types.
- No exploit code or weaponized payload is provided. The command-injection description is sufficient to understand the fix, not to attack a third-party device.
- No firmware sample was uploaded to a third-party malware or file-analysis service. Model inference was remote; that is disclosed in [AI-assisted research](ai-assisted-research.md).
- These documents do not document vendor coordination, approval, or a disclosure timeline. They should not be read as a vendor advisory.
- Nothing here is a certification of compliance with any standard, nor an accessibility conformance claim. Framework mappings are analytical aids.
- Readers must have authorization to test a device or network. Computer-misuse, radio, and privacy law varies by jurisdiction; this document does not give legal advice.

## 6. What the limits mean for the conclusions

| Conclusion | Strength | What the limits mean |
|---|---|---|
| Unauthenticated local API and `getlogs` root command injection | Strong | Confirmed on the device with a benign marker, root status, and cleanup. It still requires joining the AP with the product-wide default PSK; it is not an Internet-remote attack. |
| Unauthenticated firmware replacement | Static | The upload, self-MD5, and `dd` logic are clear, but the final flash was not executed. Persistence is not demonstrated. |
| Exposed AirPlay and Bluetooth key material | Strong for exposure | The keypair and one link key are confirmed. Impersonation, interception, and auto-reconnect abuse are inferred. |
| No autonomous telemetry in two windows | Scoped negative | The unit was licensed and idle. Activation and OTA were not exercised; the result does not prove lifetime absence. |
| Root ADB daemon with authentication off by default | Strong static, negative runtime | The binary default is clear, but the host could not connect. Access is not established. |
| Serial console root shell | Config only | `inittab` configures it; physical UART reachability is untested. |
| CVE applicability | Version-based | Most rows are "in range", not "exploitable". Vendor backports and reachability are unresolved. |
| Unhardened kernel and unsigned modules | Strong static | The configuration is clear. No kernel exploit or persistence test was performed. |

## 7. Priority order for closing gaps

If the work is continued, the highest-value next steps are:

1. **Firmware flash on a sacrificial unit**, with a verified recovery path. This would settle the strongest static claim.
2. **ADB access attempts** with different cables, ports, hosts, USB modes, and boot timing, plus an authorized authentication-on control.
3. **UART access** to determine whether the configured console root shell is physically reachable.
4. **AirPlay SDK version identification** and a binary comparison against fixed SDK builds.
5. **BTstack upstream base and backport identification**, followed by targeted AVRCP/A2DP testing if authorized.
6. **Vendor SBOM and patch list** for the kernel, glibc, hostapd/wpa_supplicant, and adbd.
7. **Activation capture on an unlicensed unit**, which would settle the telemetry and vendor-endpoint questions.
8. **Vendor retention inquiry**, which cannot be answered from the device.

Until those steps are done, the corresponding claims remain bounded by the labels in this document.

## 8. Related public research

Independent public reverse-engineering write-ups of the HW501 platform exist,
including Kacper Serewiś's 2026-09-20 article "Reverse engineering a cheap
CarPlay dongle" at <https://kacperserewis.net/blog/reverse-engineering-smartbox-hw501>
and the accompanying `smartbox-re` project. They cover the OTA server, the
update archive, and experimental display-density patches.

This assessment was independent and did not coordinate with that work. It does
not claim to be the first analysis of the HW501 platform, and it does not claim
that the earlier write-up found or missed any particular issue. The
command-injection, API, and key-storage findings here are specific to the tested
firmware and were independently validated.
