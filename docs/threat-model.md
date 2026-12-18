# Threat model — SmartBox HW501

Scope: threats against the SmartBox HW501 wireless CarPlay/Android Auto adapter in its normal operating configuration and in the configurations that were examined during the audit.

Firmware analysed: app OTA v126 (`20250630126`), rootfs vendor build `tina.masnuo.20250829.041049`, Linux 5.4.220. Findings use the public IDs `SBX-2026-01` … `SBX-2026-12`; legacy `F*` and `E*` references are preserved in parentheses. Finding records are in [`../data/findings.csv`](../data/findings.csv); framework references are in [`../data/references.csv`](../data/references.csv).

Related documents: [Architecture](architecture.md), [Network analysis](network-analysis.md), [Privacy assessment](privacy-assessment.md), [Limitations](limitations.md).

## Status vocabulary

| Label | Meaning in this document |
|---|---|
| **Dynamically confirmed** | Observed on the device at runtime. |
| **Statically confirmed** | Established from extracted firmware, binaries, scripts or configuration. |
| **Statically supported, not dynamically validated** | The code or configuration indicates the behaviour, but no runtime observation proves it. |
| **Hypothesis** | A reasoned inference that has not been demonstrated. |
| **Negative** | A test looked for the behaviour and did not find it. |
| **False positive/withdrawn** | Considered during the audit and rejected or withdrawn. |

A threat-model entry describes what an actor could do if the stated preconditions hold. It is not a claim that the action was performed. The evidence status is recorded per path.

---

## 1. System model

The adapter is a small Linux computer with three external interfaces:

- a **Wi-Fi access point** (`smartBox-32B0`, 5 GHz channel 36, `192.168.5.1/24`, WPA2-PSK with a product-wide default key);
- a **USB device/OTG port** used for CarPlay/Android Auto and for an ADB gadget;
- a **Bluetooth radio** running a vendor Bluetooth stack with iAP2, Android Auto accessory protocol (AAP), HiCar, HFP and AVRCP support.

Internally, `CPAAProxyEx` is the main daemon. `UpdateServer` serves the configuration and OTA web UI on port 80. `blueware` is the Bluetooth stack. `mdnsd` advertises discovery services. `adbd` provides an ADB daemon that runs as root when the USB ADB function is started. The writable `UDISK` partition stores logs, settings, the AirPlay keychain and the Bluetooth pairing cache.

The device has no verified boot: the U-Boot environment contains `boot_normal`, `boot_recovery` and `boot_fastboot` but no `verify`/`secure` variable, and the kernel modules are unsigned. The kernel lacks KASLR, kernel W^X, stack protector, FORTIFY, hardened usercopy, LSM, seccomp and user namespaces.

---

## 2. Assets

| Asset | Why it matters | Where it lives | Protection observed |
|---|---|---|---|
| Device control | Root command execution allows reading data, changing settings, rebooting, dumping flash and staging firmware | `UpdateServer` (root child), `adbd`, console | None on the HTTP path beyond AP association |
| Firmware integrity | Modified firmware persists across reboots and can change all device behaviour | `app` partition, `rootfs_data` overlay, U-Boot environment | No signature check on update; no verified boot; unsigned modules |
| AirPlay receiver identity | A complete Ed25519 keypair lets an attacker sign as the receiver and impersonate it toward paired controllers | `UDISK/Keychains/default.keychain` | Plaintext file on a writable partition |
| Bluetooth link keys and bonds | Link keys allow authentication as a paired phone, link-key derivation for new connections, and abuse of the adapter's auto-reconnect behaviour | `UDISK/feasycom/*.tlv`, `bt.log` | Plaintext file; no integrity protection |
| Phone data | Phone name, Bluetooth MAC, last Android Auto address and connection history identify the user's phone and its pairing history | `app.log`, `bt.log`, `boxsettings.ini`, Bluetooth cache | Readable by any AP client through `getlogs` |
| Car link / in-vehicle session | Control of the adapter can affect the CarPlay/Android Auto session (availability, displayed content, audio). No vehicle-bus access was demonstrated | USB link to the phone/head unit, `CPAAProxyEx` | Same as device control |
| User-entered vehicle data | Brand, model, year and problem description can identify the vehicle or owner when linked to phone data | `getlogs` flow, `app.log` | No authentication; plaintext upload path (not observed) |
| Availability | The adapter can be reset, moved to P2P mode, or made to drop clients | `factoryreset`, `setupp2p`, `updateboxsettings` | No authentication or rate limit |
| Vendor update and activation channel | Controls what firmware the device runs and whether it is licensed | `43.138.184.52`, `124.222.149.224`, `49.234.37.233` | Plain HTTP; no TLS; no firmware signature |

---

## 3. Actors

| Actor | Access | Capability | Motivation | In scope |
|---|---|---|---|---|
| **Nearby Wi-Fi attacker** | Within radio range of the AP; knows or guesses the product-wide default PSK | Join the AP; use every unauthenticated HTTP handler; exploit the confirmed `/getlogs` command injection; download logs; change settings; reset the device; move it to P2P mode; stage a firmware update | Data theft, persistence, vehicle access, disruption | Yes |
| **On-path / update attacker** | Controls a network path between the adapter or its browser UI and the vendor HTTP servers; can also spoof DNS | Serve malicious OTA metadata or firmware chunks; observe or modify activation and log uploads; inject content into the update UI | Persistence, fraud, data collection | Yes |
| **Physical attacker** | Brief or prolonged possession of the adapter; USB, UART, SPI flash, FEL/fastboot/recovery | Root shell if ADB or UART is reachable; read or rewrite flash; extract the AirPlay identity and Bluetooth keys; clone the device; modify the boot chain | Key extraction, cloning, persistent compromise | Yes |
| **Malicious paired device** | Bluetooth proximity; can pair or attempt to pair; can act as a phone or head unit | Exercise iAP2/AAP flows; exploit Bluetooth-stack parsers; impersonate a phone if a link key is known; attempt to request Wi-Fi configuration through the accessory protocol (design weakness; the device-specific path was not confirmed) | Obtain the AP credentials, reach the AirPlay stack, or disrupt the session | Yes |
| **Vendor / backend** | Operates the OTA, activation and Bluetooth-auth servers | Can supply firmware through the unsigned update path; observe uploaded logs and device identifiers; change activation state | Legitimate operation; compelled disclosure; server compromise | Yes, as a trust assumption |
| **Remote Internet attacker without AP access** | No direct route to the adapter's services | None found; would need to compromise the vendor server or gain an on-path position | Opportunistic | Bounded: no direct exposure found |

The "remote Internet attacker" row is included to bound the model. The confirmed services are on the AP interface; no port-forward or NAT exposure was found. An Internet attacker cannot reach `/getlogs` directly.

---

## 4. Trust boundaries

| Boundary | What crosses it | Control observed | Assessment |
|---|---|---|---|
| **Radio / AP** | HTTP, DHCP, mDNS, ARP | WPA2-PSK with a product-wide default | Weak: the key is public in firmware and logs; it is the only gate |
| **HTTP API** | Ten unauthenticated handlers, including state-changing and command-executing ones | None: no login, session, CSRF token or Origin check; CORS `*` | Absent |
| **USB** | ADB gadget, CarPlay/Android Auto, AOA | ADB daemon runs as root; auth disabled by default in the binary | High impact if the gadget enumerates; not reached in the test |
| **Bluetooth** | Pairing, iAP2, AAP, HFP, AVRCP | Pairing/link keys; static-key module authentication | Weak: link keys stored in plaintext; module auth uses a shared hard-coded key |
| **Internet / vendor** | OTA, activation, log upload, Bluetooth auth | Plain HTTP to IP literals; no TLS; no firmware signature; MD5 from the same archive | Absent |
| **Physical / debug** | UART, FEL, fastboot, recovery, SPI flash | No verified boot; console root shell configured in `inittab`; interfaces present but not exercised | Weak, subject to physical access |
| **Storage** | Logs, settings, keychain, Bluetooth cache | Plaintext JFFS2, writable at runtime, no integrity protection | Absent |
| **Vehicle link** | CarPlay/Android Auto session | Adapter controls the link; no vehicle-bus access demonstrated | Depends on device control |

```mermaid
flowchart TB
  subgraph RADIO["Radio boundary"]
    WC["Wi-Fi client"]
  end
  subgraph ADAPTER["Adapter"]
    AP["AP and UpdateServer :80"]
    APP["CPAAProxyEx and blueware"]
    UD[("UDISK plaintext")]
    AD["adbd root"]
  end
  subgraph USB["USB boundary"]
    HOST["USB host"]
  end
  subgraph LINK["Paired-device boundary"]
    PHONE["Phone or head unit"]
  end
  subgraph NET["Internet boundary"]
    VEND["Vendor HTTP servers"]
  end
  WC -->|"WPA2-PSK only"| AP
  HOST -->|"USB gadget"| AD
  PHONE -->|"Bluetooth and AirPlay"| APP
  AP --> APP
  APP --> UD
  APP -.->|"plain HTTP, no TLS"| VEND
```

---

## 5. Preconditions

| Attack path | Precondition | Evidence status |
|---|---|---|
| Join the AP | Radio range and knowledge of the default PSK | Dynamically confirmed: the AP accepted the default key |
| Use the unauthenticated API | AP association | Dynamically confirmed: handlers returned 200 without credentials |
| Exploit `/getlogs` command injection | AP association; `datetime` reaches the `tar` command | Dynamically confirmed: marker written and retrieved; child ran as UID/GID 0 |
| Flash arbitrary firmware over the AP | AP association; ability to POST chunks and call `/requestupdate` | Statically confirmed logic; final `dd` not executed |
| Exploit the update channel from the network | Control of the plain-HTTP OTA path or DNS; user initiates an update | Statically supported, not dynamically validated |
| Reach ADB over USB | USB gadget enumerates `18d1:4ee1`; host speaks ADB | **Negative** in the test: no enumeration within 60 s, `adb devices` empty |
| Reach ADB over TCP | Port 5037 listening and reachable | **Negative** at runtime: port 5037 closed |
| Use a root console over UART | Physical UART access; console selected at boot | Statically confirmed configuration; runtime not validated: `inittab` configures a root respawn, but `console=` is empty and the kernel logged "unable to open an initial console" |
| Use FEL/fastboot/recovery | Physical access; interface responds | Statically supported, not dynamically validated: strings and environment variables show the interfaces exist, but they were not exercised |
| Impersonate the AirPlay receiver | Extract the Ed25519 private seed (root, RCE, or physical access); a controller that trusts the public key | Key extraction confirmed; impersonation inferred, not demonstrated |
| Impersonate a paired phone | Extract a link key and the phone's Bluetooth address; be in radio range | Link key confirmed in the cache and in `bt.log`; abuse inferred, not demonstrated |
| Exploit Bluetooth-stack or AirPlay parsers | Radio proximity and a paired or connectable peer; a vulnerable parser version | Version-in-range only; no exploit attempted; patch status unknown |
| Obtain phone Wi-Fi credentials through iAP2 | Pair as a phone; exercise the accessory Wi-Fi configuration request | Design weakness described in public research; device-specific path not confirmed |

---

## 6. Attack trees

### 6.1 Root command execution via `/getlogs`

```mermaid
flowchart TD
  G["Goal: root command execution"]
  A["Gain AP access"]
  B["Send crafted /getlogs request"]
  C["datetime reaches tar command"]
  D["system() executes as root"]
  E["Read/write files, dump flash, reboot"]
  G -->|"AND"| A
  G -->|"AND"| B
  A --> A1["Know default PSK or be an existing AP client"]
  B --> B1["Value contains shell substitution"]
  B1 --> C
  C --> D
  D --> E
```

Status: the full path from AP association to root marker creation was **Dynamically confirmed** (SBX-2026-01; F5; E5). The post-exploitation steps were limited to read-only dumps and benign markers during the audit; the same root context could read the keychain and Bluetooth cache, which were in fact dumped and parsed.

### 6.2 Firmware replacement

```mermaid
flowchart TD
  U["Goal: persistent firmware replacement"]
  A["AP access"]
  B["Stage archive via /uploadappdatas"]
  C["Trigger /requestupdate"]
  D["tar -xvf"]
  E["MD5 from same archive"]
  F["dd to /dev/by-name/app"]
  X["On-path HTTP attacker"]
  Y["Serve malicious chunk to browser"]
  U -->|"AND"| A
  U -->|"AND"| B
  U -->|"AND"| C
  B --> B1["Base64 chunks appended"]
  C --> D
  C --> E
  C --> F
  U -->|"OR"| X
  X --> Y
```

Status: the handler logic is **Statically confirmed**, including the self-supplied MD5 and the `dd` to the app partition. The final flash was **not executed**. The on-path variant is **Statically supported, not dynamically validated** (SBX-2026-02; F3; F17).

The update path has no signature, no TLS, no hardware/version check and no downgrade check in the observed strings. A crafted archive with an arbitrary `app.img` and a matching `appmd5sum.txt` would pass the checks shown in the binary. The same server exists in the recovery path, where `checkapp.sh` starts a byte-identical `UpdateServer`.

### 6.3 ADB

```mermaid
flowchart TD
  A["Goal: root shell over ADB"]
  B["Reach adbd"]
  C["USB gadget enumerates 18d1:4ee1"]
  D["TCP 5037 reachable"]
  E["ADB_AUTH_ENABLE unset"]
  F["A_CNXN accepted"]
  G["/bin/sh as root"]
  A --> B
  B -->|"OR"| C
  B -->|"OR"| D
  C --> E
  D --> E
  E --> F
  F --> G
```

Status: ADB authentication is disabled by default in the binary (`ADB_AUTH_ENABLE` unset; the flag is zero-initialised and no script or app sets it), and `adb_shell` executes `/bin/sh` without dropping privileges. In the 2026-11-28 USB-configured boot, `adbd` ran as PID 226 root, but the USB gadget did not enumerate within 60 s, `adb devices` was empty, and port 5037 was closed. In the 2026-12-06 power-adapter boot, `adbd` was not running and the USB gadget sysfs and `/dev/usb-ffs/adb` were absent. A direct-USB function switch in the 2026-12-06 session started `adbd` as PID 427 root, but the UDC reported `not attached` and the host saw no device. Runtime `ADB_AUTH_ENABLE` was never captured because the environment read returned 404. The correct conclusion is: **root ADB daemon present when started; host access not established** (SBX-2026-05; F16/F33/F34/F40).

### 6.4 Physical and UART

```mermaid
flowchart TD
  P["Goal: physical compromise"]
  U["UART console"]
  F["FEL, fastboot or recovery"]
  S["SPI flash access"]
  R["Root shell if console reachable"]
  B["Boot chain modification"]
  K["Key and firmware extraction"]
  P -->|"OR"| U
  P -->|"OR"| F
  P -->|"OR"| S
  U --> R
  F --> B
  S --> K
```

Status: `inittab` configures `/dev/console::respawn:-/bin/sh`, but the runtime command line has `console=` empty and the kernel logged "unable to open an initial console". UART reachability is therefore unverified. `boot_normal`, `boot_recovery`, `boot_fastboot`, FEL strings and `selinux=0` are present; the interfaces were not exercised. The SPI flash contains the app, rootfs, UDISK and `private` partitions; physical access would expose them (SBX-2026-07; F20/F23/F24/F30/F37/F38).

### 6.5 Bluetooth and AirPlay

```mermaid
flowchart TD
  B["Goal: impersonate receiver or phone"]
  A["Extract AirPlay Ed25519 seed"]
  L["Extract BT link key and phone MAC"]
  X["Exploit BT or AirPlay parser"]
  I["Sign as receiver"]
  P["Authenticate as phone"]
  M["Memory corruption"]
  B -->|"OR"| A
  B -->|"OR"| L
  B -->|"OR"| X
  A --> I
  L --> P
  X --> M
```

Status: the AirPlay private seed and at least one real BR/EDR link key are **Statically confirmed** in plaintext on UDISK, and the link key matches `bt.log`. Impersonation and auto-reconnect abuse are **Hypothesis** / inferred, not demonstrated. The Bluetooth-stack and AirPlay parser branches are version-in-range only: BTstack and AirPlay SDK patch levels are unknown, and no exploit was attempted (SBX-2026-06; F18/F19).

The Bluetooth module authentication observed at boot (`APPAUTH` → `AUTHREQ` → `AUTHRSP`) is a module/host handshake, not phone pairing. It uses a hard-coded shared AES key. An attacker with the firmware and the shared key can compute a response; the exact verification arithmetic was not fully recovered. The practical impact is clone/authentication abuse, not phone impersonation by itself (SBX-2026-11; F15).

---

## 7. Risk ranking

Ranking is by practical risk in the normal operating configuration, not by CVSS score alone. A high CVSS finding that was not reachable ranks below a lower-scored finding that was demonstrated end to end.

| Rank | ID | Path | Practical impact | Technical severity | Status | CVSS 4.0 |
|---:|---|---|---|---|---|---|
| 1 | SBX-2026-01 | `/getlogs` command injection | Anyone on the AP can run commands as root: read data, dump flash, reboot, stage changes | Critical | **Dynamically confirmed** | 8.7 |
| 2 | SBX-2026-02 | Unsigned firmware replacement | A crafted update can replace the app partition and persist | Critical | **Statically confirmed**; final flash not executed | 7.7 |
| 3 | SBX-2026-04 | Product-wide default WPA2 PSK | The AP is joinable with a known default, making ranks 1, 2 and 4 reachable | High | **Dynamically confirmed; Statically confirmed** | 7.1 |
| 4 | SBX-2026-03 | Unauthenticated local API with CORS `*` and no CSRF | Configuration and logs are readable or writable; staging surface for the injection | High | **Dynamically confirmed** | 8.7 |
| 5 | SBX-2026-06 | AirPlay and Bluetooth secrets in cleartext on writable UDISK | AirPlay identity and BT link keys extractable with root or physical access; impersonation inferred | High storage / medium abuse | Key material confirmed; abuse inferred | 6.8 |
| 6 | SBX-2026-09 | Log bundle exposes PSK, network identifiers and phone data | Any AP client can download identifiers, the AP key and a link key | Medium technical / high privacy | **Dynamically confirmed; Statically confirmed** | 7.1 |
| 7 | SBX-2026-07 | No verified boot; unsigned modules from writable overlay | An attacker with write access can persist through the overlay or bootloader environment | High/medium | **Statically confirmed**; persistence untested | — |
| 8 | SBX-2026-08 | Unhardened kernel and exposed introspection | Weakens exploit mitigation; `/proc/config.gz` and dmesg are exposed; no standalone kernel exploit demonstrated | Medium/high | **Statically confirmed** | — |
| 9 | SBX-2026-05 | Root ADB daemon with auth disabled by default | If ADB becomes reachable, it gives an unauthenticated root shell | High static / negative runtime | **Statically confirmed**; access not established | 7.0 |
| 10 | SBX-2026-11 | Hard-coded Bluetooth/licensing AES keys and predictable local PIN | Shared keys and an inferred default PIN could enable cross-unit cloning or authentication abuse | Medium | Keys statically confirmed; PIN inferred; network send not demonstrated | — |
| 11 | SBX-2026-10 | Outdated components with version-in-range CVEs | Reachability and patch levels were not established; no CVE was exploited | Medium | **Statically supported, not dynamically validated** | — |
| 12 | SBX-2026-12 | mDNS advertisement discloses services and identifying TXT keys | Local observers may learn the model, services and potentially device identifiers | Low | Statically supported, not dynamically validated; TXT values not observed | — |

Why this order:

- **SBX-2026-01** is first because it was demonstrated end to end: join the AP, send one request, execute as root. It does not depend on a parser bug, a race, or a user action.
- **SBX-2026-02** is second because the impact is persistent and the logic is clear, but the final flash step was deliberately not executed. A successful update would survive reboots and could change every other behaviour.
- **SBX-2026-04** is the gate. Without the default PSK, ranks 1, 2 and 4 require a stronger position. With it, they are available to anyone in radio range.
- **SBX-2026-03** is the surface that exposes settings, logs and state-changing actions. It is the staging point for rank 1.
- **SBX-2026-06** and **SBX-2026-09** are data-exposure findings. Their impact depends on what the attacker does with the identity and identifiers; the extraction path is confirmed, the abuse is not.
- **SBX-2026-07** and **SBX-2026-08** are enablers. They matter after an attacker has code execution or write access, and they make persistence and exploitation easier.
- **SBX-2026-05** has high impact but was not reachable in the tested configuration. It ranks below the confirmed network paths but above the lower-impact findings because a different USB mode or configuration could expose it.
- **SBX-2026-11**, **SBX-2026-10** and **SBX-2026-12** are lower because their practical exploitation was not established: the PIN is inferred, the CVEs are version-in-range only, and the mDNS values were not observed.

---

## 8. EMB3D mapping

EMB3D is MITRE's threat model for embedded devices. The identifiers below are taken from the project's mapping data ([`../data/findings.csv`](../data/findings.csv)) and the EMB3D 2.0.2 identifier catalog in [`../mappings/data/emb3d-2.0.2-ids.csv`](../mappings/data/emb3d-2.0.2-ids.csv). A threat ID (TID) identifies a threat category, an attack-property ID (PID) identifies a property an attacker can target, and a mitigation ID (MID) identifies a mitigation category. Official threat names are shown in parentheses. A mapping indicates relevance, not proof of exploitability; findings without a defensible mapping in the verified subset are marked accordingly.

| Finding | EMB3D threat IDs (official names) | Attack properties (PID) | Mitigations (MID) | Mapping note |
|---|---|---|---|---|
| SBX-2026-01 | TID-310 (Remotely Accessible Unauthenticated Services); TID-204 (Untrusted Programs Can Access Privileged OS Functions) | PID-331, PID-311, PID-33 | MID-018, MID-038 | Direct: an unauthenticated HTTP request reaches a root shell. |
| SBX-2026-02 | TID-211 (Device Allows Unauthenticated Firmware Installation); TID-213 (Faulty FW/SW Update Integrity Verification); TID-215 (Unencrypted SW/FW Updates); TID-216 (Firmware Update Rollbacks Allowed) | PID-27, PID-271 | MID-026, MID-030, MID-041 | Direct for unauthenticated install, integrity verification and plaintext update. TID-216 is a candidate: no anti-rollback check was found, but no older image was tested. |
| SBX-2026-03 | TID-310 (Remotely Accessible Unauthenticated Services); TID-322 (Cross Site Request Forgery) | PID-331, PID-311, PID-33 | MID-018, MID-038 | Direct: unauthenticated API with CORS `*` and no CSRF defence. |
| SBX-2026-04 | TID-311 (Default Credentials) | PID-33 | MID-043, MID-018 | Direct: product-wide default WPA2 PSK. |
| SBX-2026-05 | TID-310 (Remotely Accessible Unauthenticated Services); TID-224 (Excessive Access via Software Diagnostic Features) | PID-22, PID-331, PID-33 | MID-018, MID-039, MID-057, MID-058 | Capability is direct: root ADB daemon and debug interfaces. TID-310 reachability is a candidate because ADB did not enumerate and port 5037 was closed. |
| SBX-2026-06 | TID-329 (Improper Password Storage) | — | — | Threat mapping only. The finding is cleartext long-lived key storage; no PID/MID is asserted in the verified subset. |
| SBX-2026-07 | TID-201 (Inadequate Bootloader Protection and Verification); TID-203 (Malicious OS Kernel Driver/Module Installable) | PID-21, PID-231, PID-271 | MID-026, MID-030 | Direct: no verified boot and unsigned modules loadable from a writable overlay. |
| SBX-2026-08 | TID-206 (Memory Management Protections Subverted); TID-219 (OS/Kernel Privilege Escalation); TID-224 (Excessive Access via Software Diagnostic Features) | PID-23, PID-2322, PID-22 | MID-039 | Direct for missing kernel mitigations and exposed introspection. TID-219 is a candidate: no unprivileged local context or kernel exploit was demonstrated. |
| SBX-2026-09 | TID-226 (Device leaks security information in logs) | PID-28 | MID-084, MID-018 | Direct: log bundle exposes PSK, identifiers and a link key. |
| SBX-2026-10 | — | — | — | **No defensible mapping in the verified subset.** The project data lists candidate threat IDs, but the finding is version-in-range only and no reachability was shown. |
| SBX-2026-11 | TID-328 (Hardcoded Credentials); TID-311 (Default Credentials) | PID-33 | MID-043 | Direct: hard-coded AES keys and an inferred default PIN. |
| SBX-2026-12 | — | PID-41, PID-33 | MID-018 | **Partial mapping only.** The project data listed TID-310 as a candidate for mDNS disclosure; it is not asserted here because the finding is informational and the TXT values were not observed. |

The mapping is intentionally conservative. EMB3D identifiers were not invented or extrapolated for findings that lacked a defensible match. The full project data contains a broader candidate list, including identifiers outside the verified set used here.

---

## 9. What this threat model does not claim

- **It does not claim an Internet-remote RCE.** The confirmed injection is reachable by a client on the adapter's AP. No port-forward or NAT exposure was found.
- **It does not claim the phone is compromised.** The findings concern data stored on the adapter and credentials relating to the phone. No phone compromise was demonstrated.
- **It does not claim telemetry was observed.** Two capture windows (240 s idle and a reboot) showed no autonomous external traffic. That is a negative result for those windows, not proof of absence in all states.
- **It does not claim firmware was flashed.** The update logic is statically confirmed; the final `dd` was not executed.
- **It does not claim ADB is accessible.** The daemon is root and auth-off by default in the binary, but it did not enumerate over USB and port 5037 was closed.
- **It does not claim a serial console gives root.** `inittab` configures a root respawn, but the console was not selected at boot and UART reachability was not verified.
- **It does not claim `private.bin` is encrypted.** It is 32 high-entropy bytes followed by `0xFF` filler; its purpose is unknown.
- **It does not claim the device phones home.** OTA and log upload are browser-driven; activation is device-initiated but was not exercised.
- **It does not claim the Bluetooth authentication JSON was sent.** The builder and HTTP client exist; the dispatched runtime frame is the local AUTHREQ.
- **It does not claim a root password was cracked.** The hash was not cracked with a common list, and the console path does not use it.
- **It does not claim mDNS leaks the serial number.** The TXT keys exist; the values were not observed.
- **It does not claim a specific CVE is exploitable.** Component versions are in range for several CVEs, but patch levels and reachability were not established.

---

## 10. Out of scope

- Phone operating-system, phone app, CarPlay or Android Auto client compromise.
- Head-unit firmware, vehicle networks, CAN bus, or vehicle safety systems. No vehicle-bus access was demonstrated.
- Vendor backend internals, server hardening, database access control, log retention and onward sharing.
- Cellular, telematics or cloud account security.
- Radio jamming, physical-layer denial of service, or Bluetooth fuzzing.
- Supply-chain, counterfeit hardware, or factory provisioning integrity.
- Other products, firmware versions or hardware revisions. The conclusions apply to the analysed firmware.
- Legal or regulatory compliance conclusions.
- Exploit development, destructive testing, or a real activation on an unlicensed unit.
- Full firmware flash, FEL/fastboot/recovery exercise, P2P mode, or UART console access.

---

## 11. Assumptions and limits

- The attacker knows the product-wide default PSK. This is realistic: it is in the firmware and in the logs, and it is shared across units.
- The adapter is powered and its AP is active, as in normal in-vehicle use.
- No additional network ACL, client isolation or monitoring is in place beyond what was observed.
- The vendor servers are reachable when the adapter or its browser UI has Internet access.
- The dynamic evidence comes from one unit on one firmware version. Component patch levels, mDNS values, vendor retention and the final flash path remain unknown.
- The threat model describes capability and preconditions. It does not assert that any actor performed the action, and it does not estimate attacker resources beyond the access described.
