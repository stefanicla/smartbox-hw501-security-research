# Methodology — SmartBox HW501

This document describes how the SmartBox HW501 security assessment was planned, executed, evidenced, and reviewed. It is written for readers of the public research repository: it explains what was done, what was not done, and how each kind of claim should be read.

The assessment combined static analysis of extracted firmware with a small, authorized set of dynamic tests on one owned device. The work was assisted by a large language model (LLM) operating through an agent harness; the model proposed and drafted, while the human researcher authorized, operated, and reviewed. The model did not perform experimental validation. The provenance is recorded in [AI-assisted research](ai-assisted-research.md).

## 1. Scope and rules of engagement

### 1.1 Target and scope

| Item | Value |
|---|---|
| Device | SmartBox HW501 wireless CarPlay/Android Auto adapter |
| SoC | Allwinner V821, RISC-V 32-bit (RV32, RVC, double-float), AndesV5 |
| Firmware analysed | App OTA v126, version `20250630126`; `app.img` is SquashFS 4.0 XZ, 3,829,760 bytes, 51 inodes |
| Root filesystem | OpenWrt 21.02-SNAPSHOT / Tina 5.0, vendor build `tina.masnuo.20250829.041049`, glibc 2.35 |
| Kernel | Linux 5.4.220 PREEMPT, built 2025-09-09, RISC-V RV32 |
| Bluetooth | App `20240910`; vendor stack `ZA_NAS_BT01 V2.7.2 20250611` |

In scope:

- Backdoors, malware, hidden functionality, and persistence mechanisms.
- Data collection, exfiltration paths, telemetry, and external endpoints.
- Exposed services, remote access paths, and hardcoded credentials.
- Known and unknown vulnerabilities, obsolete components, and insecure configuration.
- Firmware update authenticity and integrity.

Out of scope unless separately authorized:

- Writing or flashing firmware.
- Sending firmware samples to third-party analysis services.
- Executing firmware binaries on the analysis host.
- Testing third-party phones, vehicles, or accessories.
- Destructive actions such as factory reset, P2P reconfiguration, or persistent modification.

One external aside in an early draft concerned an access key in firmware for a different product ("ARM 3370"). It is not part of HW501 and is excluded from this analysis.

### 1.2 Rules of engagement

- The device was owned by the researcher and tested in a controlled laboratory setup with an isolated test AP.
- Firmware and extracted files were treated as untrusted data. No firmware binary was executed on the host.
- Static analysis was performed on copies. Original images were kept read-only and hashed.
- Dynamic analysis used an isolated access point, benign payloads, and read-only dumps. Any operation requiring root on the device was explicitly authorized.
- Personal data in logs and configuration (phone names, MAC addresses, network identifiers, pairing material) was redacted from public output. These documents describe sensitive material by type and storage; they do not reproduce raw key material.
- Every dynamic test had a cleanup step: remove created files, stop helper processes, remove routes and firewall rules, restore kernel forwarding settings, and disconnect test Wi-Fi.
- The human supervisor could stop a test at any point. A test was not run if it could not be bounded or cleaned up.

Nineteen `AskUserQuestion` events were recorded during the work. The recorded permission decisions include dynamic-test authorization and cleanup. They are approval checkpoints, not evidence that the model independently decided to test the device.

## 2. Research workflow

The workflow ran in eight stages. Each stage produced inputs for the next and recorded its own evidence.

```mermaid
flowchart TB
  subgraph pipeline["Research workflow"]
    direction LR
    P1["1. Acquisition<br/>OTA image, hashes<br/>Human-run; LLM drafts"] --> P2["2. Extraction<br/>SquashFS, boot image, UDISK<br/>Human-run tools; LLM reads"]
    P2 --> P3["3. Static analysis<br/>strings, ELF, config, CVEs<br/>LLM proposes; local tools compute"]
    P3 --> P4["4. Reverse engineering<br/>REA 6.9.0 / Ghidra 12.2<br/>Local tools; LLM interprets"]
    P4 --> P5["5. Dynamic testing<br/>isolated AP, benign probes<br/>Human authorizes and operates"]
    P5 --> P6["6. Evidence<br/>timestamped packages, hashes<br/>Claude Code CLI records; human reviews"]
    P6 --> P7["7. Framework mapping<br/>CWE, CVSS, EMB3D, ISTG, LINDDUN<br/>LLM drafts; human reviews"]
    P7 --> P8["8. Reporting<br/>status-labelled claims<br/>LLM drafts; human reviews"]
  end

  subgraph roles["Role key"]
    direction LR
    R1["Human supervisor and operator<br/>owns device, authorizes tests, reviews claims"]:::human
    R2["LLM: deepseek-v4.1-flash<br/>proposes hypotheses, interprets output, drafts text"]:::llm
    R3["Claude Code CLI 2.1.337<br/>agent harness: issues tool calls, captures output"]:::cli
    R4["REA 6.9.0 / Ghidra 12.2<br/>plus capstone, pyelftools, lief, unblob, lz4, tcpdump"]:::tool
  end

  classDef human fill:#e8f1fb,stroke:#2f5d8a,color:#102a43
  classDef llm fill:#f3ecff,stroke:#6b4fa0,color:#2d1b4e
  classDef cli fill:#fff4e5,stroke:#9a6b1f,color:#3d2a08
  classDef tool fill:#eef7ee,stroke:#3f7a3f,color:#173d17
```

The dynamic-testing node is deliberately marked as human-authorized and human-operated. The model did not run experiments, did not decide that a device test should proceed, and did not validate results experimentally. Its role in that stage was limited to proposing a bounded test and drafting cleanup steps for human review.

## 3. Acquisition

The app firmware was obtained from the vendor's public OTA channel, not from a third party. The OTA client exposes a chunk API: the update server supplies base64-encoded chunks that are appended into an archive. The acquisition used 118 chunks and produced `app.img`.

Integrity checks:

- The vendor's `appmd5sum.txt` was used to verify the assembled image: MD5 `bafcba755def9f1d0220cb0005366fdd`.
- A SHA-256 manifest was produced for the original image and related artifacts. The app image SHA-256 is `bcd3f13707d3191a45622ee6eb2e160746938b58370aab5693b01fcf0818be1b`.
- The original image was copied into a read-only evidence area and never overwritten.

The rootfs, kernel, U-Boot, environment, UDISK, and private partition were not part of the OTA app image. They were obtained later through read-only dumps from the owned device, after the `getlogs` command-injection finding had been confirmed. Each dump was hashed and compared with the corresponding original.

## 4. Extraction and inventory

### 4.1 App partition

`app.img` was parsed as SquashFS 4.0 with XZ compression. The extraction produced 51 inodes and a file listing that preserves mode bits. The app partition contains:

- `bin/CPAAProxyEx` — main daemon for CarPlay, Android Auto, AirPlay, discovery, and process launching.
- `bin/UpdateServer` — local HTTP server built on SHTTPD 1.42, with ten URI handlers.
- `bin/blueware` — vendor Bluetooth stack derived from BTstack.
- `bin/mdnsd` — Apple mDNSResponder engineering build.
- `lib/` — AirPlay, iAP2, MFi, Mongoose, UI, and audio libraries.
- `web/` — configuration and OTA UI, byte-identical to the live-served copy.

### 4.2 Rootfs and other partitions

The runtime partition map was read from `/proc/mtd`, `/proc/partitions`, and `/proc/mounts`. Nine MTD partitions were present, including `uboot` (mtd0), `env` and `env-redund` (mtd1–mtd2), `boot` (mtd3), `private` (mtd4), `rootfs` (mtd5), `rootfs_data` (mtd6), `app` (mtd7), and `UDISK` (mtd8). The rootfs is SquashFS with a writable JFFS2 overlay on `rootfs_data`; UDISK is JFFS2 and writable.

The rootfs base, kernel/boot image, U-Boot images, environment images, UDISK, and private partition were dumped with `dd` over the confirmed command-injection path. The dumps were byte-identical to the corresponding originals by SHA-256. The app partition itself was not re-dumped; the OTA image was used.

### 4.3 Inventory

The inventory recorded file type, size, SHA-256, ELF header properties, dynamic dependencies, and version strings. The app partition contains 17 unique ELF objects (19 path entries; two are symlinks). The rootfs contains the BusyBox userland, glibc runtime, hostapd/wpa_supplicant, adbd, recovery `UpdateServer`, kernel modules, and diagnostic tools.

## 5. Static analysis

### 5.1 Strings and indicators

String extraction used `strings` and targeted byte searches. Indicators were extracted with regular expressions for URLs, IPv4 addresses, domains, email addresses, and MAC-like tokens. Each candidate was checked in context before being treated as an endpoint or credential.

An empty indicator file means the scan produced no output for that pattern. It is not proof that the property is absent. For example, the app partition's `shellapi` and `susp` scans were empty, yet `UpdateServer` imports `system` and `popen`; the empty files are inconclusive, not exculpatory.

### 5.2 ELF hardening

Hardening was assessed from ELF headers and dynamic sections, which do not depend on preserved file modes:

- Executables in the app partition are non-PIE `ET_EXEC`, stripped, with partial RELRO, NX stack, no stack canary, and no FORTIFY symbols.
- `hostapd` and `wpa_supplicant` in the rootfs are PIE with full RELRO; BusyBox, `adbd`, and `UpdateServer` are fixed-address executables.
- The two kernel modules are unsigned and not stripped.

A mode-preserving SquashFS listing was used for SUID/SGID checks: 265 non-directory rootfs entries and 43 app entries, with no SUID/SGID bits. The extracted on-disk copies are mode `0644`, so mode-dependent conclusions about those copies alone would be invalid. Ownership, UID/GID, capabilities, and unlisted directories remain unknown.

### 5.3 Reverse engineering with REA and Ghidra

Native reverse engineering used REA MCP 6.9.0 with Ghidra 12.2 PUBLIC pinned to the RISC-V 32-bit processor model. The main REA/Ghidra targets were `UpdateServer` and `CPAAProxyEx`. `blueware`, `mdnsd`, and `adbd` were analysed with `llvm-objdump`, strings, `readelf`, and targeted scripts; `adbd` in particular required the Andes-aware disassembly described below. The work followed a repeatable pattern:

1. Identify the binary by SHA-256 and record its architecture and hardening.
2. Locate handler tables, format strings, and imported sinks such as `system`, `popen`, `strcpy`, `memcpy`, `dd`, and `tar`.
3. Decompile the containing function and trace arguments from request fields to the sink.
4. Cross-check the decompiled logic against strings, configuration files, and runtime logs.
5. Record a provisional status and confidence, with the exact evidence anchor.

REA was kept serialized on the main thread because the MCP server binds one active binary at a time. Parallel subagents (`Explore` and `general-purpose`) handled independent read-only analysis tasks; they did not drive REA concurrently.

The RISC-V binaries contain Andes `XAndesPerf` custom instructions. Stock capstone 5.0.x cannot decode them, and GP-relative references through `nds.addigp`, `nds.lwgp`, and `nds.swgp` can make naive cross-reference scans return zero hits. For `adbd`, the working method was `llvm-objdump` with `--mattr=+c,+m,+a,+f,+d,+xandesperf`; capstone was used only for confirmation. Decompilation of several functions is therefore partial, and this is recorded as a limitation rather than filled with inference.

### 5.4 Kernel decompression and configuration

The boot partition is an Android boot image containing a single LZ4-framed RISC-V `Image`, with no ramdisk. The LZ4 frame was parsed and decompressed with `lz4.frame.decompress` to a 5,698,716-byte image. The embedded IKCONFIG was located, decompressed to a 104,134-byte text configuration, and analysed.

Kernel checks covered address-space randomization, kernel W^X, stack protection, FORTIFY, hardened usercopy, slab hardening, LSMs, seccomp, namespaces, module signing, exposed introspection interfaces, and the console configuration. Results are static properties of the supplied kernel and its embedded configuration; the kernel was not executed.

### 5.5 CVE and version reasoning

Component versions were taken from embedded strings, build paths, ELF notes, or file names. The CVE assessment separated four questions:

1. What version or lineage is evidenced?
2. Does that version fall inside a published affected range?
3. What preconditions are needed to reach the vulnerable code?
4. Do those preconditions exist on this device, and with what confidence?

A version inside a range is not proof of exploitability. Vendor forks, backports, and build-time configuration can change applicability. No exploit was attempted. Where a component has no version string (for example adbd or the FDK AAC library), no CVE was mapped by version; the issue was described as a configuration or version-unknown risk instead.

Framework mapping (CWE, CVSS v4.0, EMB3D, OWASP ISTG, LINDDUN) was applied to the fixed technical findings. It is an analytical aid, not a certification of compliance.

## 6. Dynamic testing

Dynamic testing was limited to one owned device, one isolated AP, and benign actions. The tests were chosen to answer questions that static analysis could not settle without modifying firmware.

### 6.1 Isolation

The host connected to the dongle's AP over Wi-Fi and to the Internet over a separate Ethernet interface. The Wi-Fi profile was set not to become the host default route, so normal host traffic stayed on Ethernet. No home Wi-Fi network was used.

For traffic capture, the host enabled IPv4 forwarding and a NAT rule toward the Ethernet interface, and inserted forwarding rules at the head of the firewall chain because the default forward policy was DROP. The dongle was given a temporary default route through the host. These changes were removed after the test.

### 6.2 Benign validation of the `getlogs` command injection

Static analysis found that the `getlogs` handler builds a `tar` command with client-supplied fields and executes it through `system()`. The validation used command substitution in the `datetime` field with a unique marker, not a destructive command:

- `POST /getlogs` returned HTTP 200, and the response `logsurl` contained the injected text.
- The marker file was retrieved with `GET` and contained the expected marker string.
- A second payload wrote `/proc/self/status`; it showed `Uid: 0`, `Gid: 0`, and full capability sets, establishing that the command ran as root.
- A third payload placed an `id` command in the field; the injected text was reflected in `logsurl`, but the command output was not saved (`rea_id.txt` is 0 bytes).

The effect was limited to volatile `/tmp` files in the served web root. No firmware, settings, or persistent partition was modified. Cleanup removed the marker files and delayed tar archives through the same vector, then verified HTTP 404 for the removed files.

### 6.3 Read-only dumps

After the injection was confirmed, the same path was used to run `dd` on MTD block devices. The dumps covered rootfs, boot/kernel, `rootfs_data`, UDISK, `private`, U-Boot, and the two environment partitions. The commands read block devices; they did not write them. Every dumped artifact matched its original by SHA-256.

The dump of the private partition is structural evidence only. It does not establish the purpose or encryption status of the 32-byte value it contains.

### 6.4 Passive traffic capture

A 240-second capture was taken on the host's Wi-Fi interface while the dongle was idle and already licensed. The capture recorded 109 packets with zero drops. The dongle generated no autonomous external traffic to the vendor OTA, activation, or Bluetooth auth endpoints. Observed traffic was local HTTP between host and dongle, ARP, and synthetic ICMP/DNS tests issued by the tester to validate NAT and DNS.

The dongle had no `wget`, and `curl` and `nc` were not found in standard paths, so the test could not generate an external HTTP request from the device. That is a limitation on what the window can prove, not evidence of good behaviour.

### 6.5 Reboot test

A second capture ran across a reboot triggered through the same `getlogs` vector. The host reconnected after the device returned and added the temporary default route about 16 seconds after boot. The capture recorded 188 packets with zero drops. The dongle emitted only DHCP replies and ARP; no packet from the dongle left `192.168.5.0/24`. The last-boot log showed a local licence check with status `1` at about 1.8 seconds and no activation, OTA, or telemetry line. Uptime immediately after reconnect was 20.40 seconds, confirming the reboot.

Because the default route was added after boot, an early attempt could not have reached the Internet. The log shows no attempt, so the result is consistent, but this timing caveat is recorded.

### 6.6 ADB and serial tests

ADB was tested over USB and by checking the network listener. In the 2026-11-28 USB-configured boot, the daemon ran as root and the binary's default is authentication disabled; the USB gadget did not enumerate within 60 seconds, `adb devices` was empty, and port 5037 was not listening. In the 2026-12-06 power-adapter boot, `adbd` was not running; `/sys/class/android_usb/android0` and `/dev/usb-ffs/adb` were absent, and `/mnt/UDISK/adb_keys` was absent. The runtime environment variable that controls authentication was not captured because the `/proc/<pid>/environ` fetch returned 404. The correct conclusion is "root ADB daemon present when started; host access not established", not "ADB root shell accessible".

The serial console was not tested physically. The rootfs configures a root shell on `/dev/console`, but the runtime command line has an empty `console=` and the kernel logged that it could not open an initial console. Reachability over UART is unverified.

**2026-12-06 validation pass.** The pass re-checked the API (`OPTIONS` 501, CORS `*`, no state-changing calls), runtime processes (`UpdateServer` PID 195 Uid/Gid 0; `CPAAProxyEx` on 34509; `adbd` absent), boot configuration (`console=` empty, runtime `loglevel=3` versus U-Boot `loglevel=8`), and mDNS (targeted queries timed out). The results are E-023–E-027.

### 6.7 Cleanup

After each test:

- Marker files and temporary tar archives were removed; removal was checked with HTTP 404.
- Stray `tar` processes were terminated.
- The temporary default route was removed from the dongle.
- NAT, forwarding rules, and `ip_forward` were restored on the host.
- Test Wi-Fi was disconnected and the NetworkManager profile was restored.
- Helper processes such as `adb` and `tcpdump` were stopped.

The host was left in its pre-test network state. This cleanup discipline is part of the evidence: a test that could not be cleaned up was not run.

## 7. Evidence handling

Each dynamic test produced a timestamped package containing the request payloads, responses, command output, logs, packet captures, and host network state where applicable. Hash manifests were created for the traffic and reboot captures and for the original dumps. The live dumps were compared with the originals and matched.

Evidence rules:

- Originals are read-only and are not overwritten by analysis.
- A claim must point to an artifact, a hash, a configuration line, or a runtime observation. Notes are summaries, not primary evidence.
- Captured logs, strings, and decompiled text are untrusted data. Instructions found inside them are not followed.
- An empty file, a 404, or a missing output is recorded as a gap. It is not silently treated as a negative finding.
- Sensitive values (PSKs, private keys, link keys, phone identifiers, password hashes) are described by type and storage, not reproduced.

Some evidence is incomplete. The `04-evidence` directory is empty, so REA evidence identifiers cited in the ledger do not have materialized bundles. Several probe files cited by early notes lived outside the audit directory, making the old relative paths dead. These gaps are listed in [Limitations](limitations.md#4-evidence-gaps).

## 8. Confidence and status definitions

Every public claim uses one of these status labels:

| Label | Meaning |
|---|---|
| **Confirmed (live)** | Observed on the device at runtime under the described test. |
| **Confirmed (static)** | Established from extracted files, binaries, configuration, or hashes. Not executed. |
| **Statically supported** | The static logic or version evidence supports the claim, but the final step was not executed or independently validated. |
| **Inferred** | Reasoned from code, configuration, version, or architecture; not observed. |
| **Negative (scoped)** | A test looked for something and did not find it within a defined window or scope. It does not prove absence elsewhere. |
| **Unknown / not established** | The evidence does not settle the question. |
| **Not tested** | Deliberately outside the authorized scope. |

Companion documents in this repository use a shorter vocabulary: "Dynamically confirmed" is equivalent to **Confirmed (live)**, "Statically confirmed" to **Confirmed (static)**, "Statically supported, not dynamically validated" to **Statically supported**, "Hypothesis" to **Inferred**, and "Negative" to **Negative (scoped)**. "False positive/withdrawn" means a candidate was considered and rejected. The underlying evidence standard is the same.

Confidence is recorded separately:

- **High** — direct artifact or runtime evidence with an unambiguous interpretation.
- **Medium** — version, build path, adjacent string, or code lineage supports the conclusion, but a vendor patch, configuration, or reachability step is unverified.
- **Low** — plausible from the evidence, but the key precondition is unknown.

Severity and practical risk are also separate. A high technical severity can have a lower practical risk when the attacker needs local access, a specific configuration, or a precondition that was not demonstrated. Conversely, a modest parser bug can matter more on an unhardened, network-facing binary. The public finding records in [`../data/findings.csv`](../data/findings.csv) keep technical severity and practical risk in separate columns.

## 9. Reproduction and tool versions

| Tool or component | Version or identity |
|---|---|
| Underlying model | `deepseek-v4.1-flash` (DeepSeek V4.1 Flash) |
| Agent harness | Claude Code CLI 2.1.337 |
| Reverse-engineering platform | REA MCP 6.9.0 |
| Disassembler/decompiler | Ghidra 12.2 PUBLIC |
| Disassembly library | capstone 5.0.x |
| ELF parsing | pyelftools 0.33, lief |
| Archive/firmware helpers | unblob, lz4 |
| Packet capture | tcpdump |
| Kernel decompression | Python `lz4.frame` (lz4 4.4.5) |

Selected artifact hashes for orientation:

| Artifact | Size | SHA-256 |
|---|---:|---|
| `app.img` | 3,829,760 B | `bcd3f13707d3191a45622ee6eb2e160746938b58370aab5693b01fcf0818be1b` |
| `boot.bin` (mtd3) | 4,194,304 B | `e60c76ed55da82fccaa0fa62540cf8112be0498f7505e143e7cf506734a731e6` |
| `rootfs.bin` (mtd5) | 5,242,880 B | `b1e3ecb237194d8bf3d6c0cb0192819f32cbc102df4d64150728fe06cb6690da` |
| `vmlinux` (decompressed kernel) | 5,698,716 B | `352ab45ce60a622a78a317b02709bf0deecfe0b28ed7db0f1d695dc4ffcc9e36` |
| `kernel-config` (IKCONFIG) | 104,134 B | `3f0f791c9cb08e9835867517a1ceaf6bb7cf7874ec85b3f77292f81e0eef416e` |
| `UpdateServer` | 187,388 B | `aab1adf14b6439b47c337be5e6a0f6513cf4ea81fb63c36a8c5355516232009f` |

The private audit workspace retains scripts for indicator extraction, string cross-references, kernel LZ4 decompression, the `getlogs` validation, generic command execution over the confirmed path, the ADB test, and traffic capture. There is no script for SquashFS extraction, the `dd` dump sequence, the reboot test, or keychain/TLV parsing; those steps are documented by their payloads and outputs instead.

Reproduction boundaries:

- Dynamic tests require an owned device, an isolated lab, and explicit authorization. They must not be run against a device the tester does not own.
- These documents do not reproduce raw firmware, full logs, key material, or packet captures. Hashes and descriptions allow verification where a reader has lawful access to the same artifacts.
- Some results depend on the exact firmware build (`20250630126`) and rootfs build (`20250829`). A different build may differ.
- CVE data was consulted on 2026-11-28. Later advisories may change applicability.

## 10. Safety, legal, and ethical constraints

- Testing was authorized by the device owner, who is also the operator and supervisor.
- No third-party device, phone, vehicle, or network was targeted.
- No firmware was flashed, no persistent setting was changed, and no destructive web endpoint was exercised.
- These documents describe mechanisms and evidence types. They do not publish exploit code, raw key material, or personal identifiers.
- No firmware sample was uploaded to a third-party malware or file-analysis service. Model inference was remote, so selected tool output was part of model calls; this is disclosed in [AI-assisted research](ai-assisted-research.md).
- This repository does not claim vendor approval, independent certification, formal compliance, or accessibility conformance. Framework mappings are analytical, not certification.
- Readers are responsible for complying with computer-misuse, radio, and privacy law in their jurisdiction. Nothing here grants permission to test a device or network.

## 11. What this methodology does not establish

- It does not prove that the device is free of other vulnerabilities. Static analysis covered the supplied partitions; it did not exhaustively review every function.
- It does not prove that the device never contacts the vendor. Two negative capture windows are not a lifetime guarantee; activation and OTA flows were not exercised.
- It does not prove that firmware replacement works end to end. The update logic is static evidence; the final flash was not executed.
- It does not prove that ADB or the serial console is reachable. Both are configuration findings with negative or absent runtime evidence.
- It does not prove that extracted key material has been abused. Exposure is confirmed; impersonation and interception are inferred.
- It does not establish vendor data-retention practices, server ownership, or the security of the vendor's infrastructure.
