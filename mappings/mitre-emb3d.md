# MITRE EMB3D mapping

EMB3D is a threat model for embedded devices. It connects three things:

- **Device properties (PID)** — hardware and software features the device has,
  such as a bootloader, a web service, or a writable module loader.
- **Threats (TID)** — actions an attacker can take against those features.
- **Mitigations (MID)** — technical controls that reduce the threat.

The model is useful here because the adapter is a small Linux device with a
bootloader, an update path, a web API, wireless interfaces, and writable
storage. Those are exactly the properties EMB3D describes.

**Version:** EMB3D 2.0.2 (2026-06-01). The content is unchanged from the STIX
2.0.1 dataset; verification used `emb3d-stix-2.0.1.json` (SHA-256
`3fed4b36a8907cefcfcb2ae051e0dae87bfdb18d23ffa780731e3dda0cebc1d8`). Only the
identifiers and short names used below are published in
`mappings/data/emb3d-2.0.2-ids.csv`.

## Device properties present

| PID | Property | Evidence on this device | Confidence |
|---|---|---|---|
| PID-11 | Device includes a microprocessor | Allwinner V821, RISC-V RV32 | Direct |
| PID-12 | Device includes memory/storage external to the CPU | SPI NOR flash, RAM, UDISK partition | Direct |
| PID-14 | External peripheral interconnects (USB, serial) | USB gadget and UART0 earlyprintk | Direct for USB; candidate for UART reachability |
| PID-15 | Hardware access port (UART, JTAG) | UART0 earlyprintk in the kernel command line; physical reachability not verified | Candidate |
| PID-21 | Device includes a bootloader | U-Boot/eGON.BT0 in mtd0 | Direct |
| PID-22 | Device includes debugging capabilities | dmesg, `/proc/config.gz`, debugfs, ADB, FEL/fastboot/recovery strings | Direct for software interfaces; physical interfaces untested |
| PID-23 | Device includes an OS/kernel | Linux 5.4.220 | Direct |
| PID-231 | Loadable OS drivers/modules | `8733bs.ko`, `awbase.ko` | Direct |
| PID-232 | Separate users/processes with different access | Services run as root; no unprivileged application user observed | Direct |
| PID-2321 | Lacks an access enforcement/privilege mechanism | Local API has no authentication; services run as root | Direct |
| PID-2322 | Memory management model with protections | MMU present; kernel hardening options absent | Direct |
| PID-25 | Software/hardware root of trust | No verified boot or hardware root of trust observed; fuse state not read | Candidate |
| PID-27 | Firmware/software update support | App partition update through the local API and OTA chunks | Direct |
| PID-271 | Firmware not cryptographically checked for integrity | MD5 only, supplied in the same archive; no signature | Direct |
| PID-273 | Unencrypted firmware updates | Plain HTTP update path | Direct |
| PID-274 | User firmware version selection | Update flow has no verified anti-rollback check | Candidate |
| PID-28 | Stores system event logs | `app.log`, `dmesg.log` | Direct |
| PID-34 | Stores application event logs | `app.log`, `bt.log` | Direct |
| PID-31 | Application-level software running | `UpdateServer`, `CPAAProxyEx`, `blueware`, `mdnsd` | Direct |
| PID-311 | Web/HTTP application | Local management UI and API on port 80 | Direct |
| PID-312 | Programming languages and libraries | C/C++ ELF binaries and shared libraries | Direct |
| PID-3122 | Manual memory management languages | C/C++ binaries | Direct |
| PID-33 | Interactive applications, services, or UI | Web UI, API, Bluetooth services | Direct |
| PID-331 | Unauthenticated services | `/getboxinfos`, `/getboxsettings`, `/getlogs`, update handlers | Direct |
| PID-332 | Authenticated services | WPA2 AP and Bluetooth pairing | Direct |
| PID-3321 | Passwords used for authentication | AP passphrase, local PIN | Direct |
| PID-3322 | Cryptographic authentication mechanisms | AirPlay pairing identity, Bluetooth link keys | Direct |
| PID-41 | Exposes remote network services | HTTP on port 80, mDNS, Bluetooth | Direct |
| PID-411 | Remote services can send/receive/view/modify sensitive data | Settings, logs, update chunks | Direct |
| PID-4111 | Lacks message authentication | Local HTTP API has no authentication | Direct |
| PID-4112 | Lacks message encryption | Local HTTP API and OTA/activation use plain HTTP | Direct |
| PID-4113 | Cryptographic functions for sensitive data | AES in the Bluetooth/licensing path, Ed25519 AirPlay identity | Direct |

## Threat mapping

| Finding | TID | Threat | Applicability | Confidence | Mitigations missing | Validation / residual risk |
|---|---|---|---|---|---|---|
| `SBX-2026-01` | TID-310 | Remotely Accessible Unauthenticated Services | The `/getlogs` handler accepts unauthenticated requests from the AP and passes a client field to `tar` through a shell. | Direct | MID-018, MID-038, MID-071, MID-078 | Dynamically confirmed root command execution. Residual risk: high on the adapter. |
| `SBX-2026-01` | TID-204 | Untrusted Programs Can Access Privileged OS Functions | The injected command runs as the web server's user (root) and can call privileged OS functions. | Direct | MID-012, MID-018 | Confirmed by `/proc/self/status` Uid/Gid 0. |
| `SBX-2026-02` | TID-211 | Device Allows Unauthenticated Firmware Installation | The update handler accepts chunks and flashes an image without authentication. | Direct for the code path; final flash not executed | MID-026, MID-041 | Static confirmation. Residual risk: persistent arbitrary code if the path is exercised. |
| `SBX-2026-02` | TID-213 | Faulty FW/SW Update Integrity Verification | The MD5 value is supplied in the same archive as the image; there is no signature check. | Direct | MID-026, MID-041 | Static confirmation. |
| `SBX-2026-02` | TID-215 | Unencrypted SW/FW Updates | Update chunks and the download path use plain HTTP. | Direct | MID-035 | Static confirmation; network interception not demonstrated. |
| `SBX-2026-02` | TID-216 | Firmware Update Rollbacks Allowed | No anti-rollback check was found. | Candidate | MID-030 | Not tested against a crafted older image. |
| `SBX-2026-03` | TID-310 | Remotely Accessible Unauthenticated Services | All management handlers answer without credentials; CORS is `*`. | Direct | MID-018, MID-038, MID-083 | Dynamically confirmed read access; state-changing handlers not exercised. |
| `SBX-2026-03` | TID-322 | Cross Site Request Forgery | No CSRF token, no Origin check, and form-encoded POSTs. | Direct for components; end-to-end browser CSRF not run | MID-073, MID-074 | Static plus API evidence. Residual risk: browser on the AP can issue requests. |
| `SBX-2026-04` | TID-311 | Default Credentials | The AP uses a product-wide default WPA2 passphrase. | Direct | MID-043, MID-033 | Confirmed by joining the AP. |
| `SBX-2026-05` | TID-310 | Remotely Accessible Unauthenticated Services | `adbd` has RSA authentication disabled by default and listens on a smartsocket path in the binary. | Candidate: ADB was not reachable in the tested configuration | MID-018 | Static default confirmed; runtime access negative. |
| `SBX-2026-05` | TID-224 | Excessive Access via Software Diagnostic Features | ADB is a privileged diagnostic interface with a root shell. | Candidate for reachability; direct for capability | MID-039, MID-057, MID-058 | Runtime USB enumeration failed; 5037 closed. |
| `SBX-2026-06` | TID-329 | Improper Password Storage | AirPlay and Bluetooth long-term secrets are stored in clear on a writable filesystem. | Direct for storage; abuse inferred | MID-028, MID-049, MID-054 | Key material parsed; impersonation not demonstrated. |
| `SBX-2026-06` | TID-108 | ROM/NVRAM Data Extraction or Modification | The pairing secrets are on removable/writable UDISK and can be copied or replaced. | Direct for storage access; extraction requires root/physical access | MID-028, MID-054 | UDISK dump obtained through the confirmed RCE. |
| `SBX-2026-07` | TID-201 | Inadequate Bootloader Protection and Verification | U-Boot environment has no `verify`/`secure` variable; eGON strings show FEL/crashdump and software SHA. | Direct for missing verification; hardware fuse state unknown | MID-001, MID-002 | Not exercised physically. |
| `SBX-2026-07` | TID-203 | Malicious OS Kernel Driver/Module Installable | `awbase.ko` is unsigned and loaded from a writable overlay. | Direct for the module path; persistence not tested | MID-009, MID-010 | Static confirmation. Residual risk: boot-time code execution. |
| `SBX-2026-08` | TID-206 | Memory Management Protections Subverted | Kernel lacks KASLR/W^X/stack protector/FORTIFY and other mitigations. | Direct for the configuration; no exploit demonstrated | MID-004, MID-086 | Static confirmation. |
| `SBX-2026-08` | TID-219 | OS/Kernel Privilege Escalation | The kernel and userland run with weak hardening; services run as root. | Candidate: no unprivileged local context observed | MID-004, MID-012 | Not demonstrated. |
| `SBX-2026-08` | TID-224 | Excessive Access via Software Diagnostic Features | `dmesg`, `/proc/config.gz`, debugfs, io_uring and raw sockets are available. | Direct for the configuration | MID-039 | Static confirmation. |
| `SBX-2026-09` | TID-226 | Device leaks security information in logs | The downloadable bundle contains the AP passphrase, SSID/BSSID, chip ID, phone name/MAC and a Bluetooth link key. | Direct | MID-084, MID-017 | Confirmed by inspecting the bundle. Vendor retention unknown. |
| `SBX-2026-10` | TID-202 / TID-327 | Exploitable System Network Stack Component / Out of Bounds Memory Access | Several components are version-in-range for published CVEs, but reachability and patch level are unknown. | Candidate; no direct defensible mapping | MID-025, MID-026, MID-027, MID-044 | Not validated; no CVE exploited. |
| `SBX-2026-11` | TID-328 | Hardcoded Credentials | Two AES-128 keys are embedded and shared between components. | Direct for the keys; network send not demonstrated | MID-033, MID-044 | Static confirmation. |
| `SBX-2026-11` | TID-311 | Default Credentials | The local PIN defaults to a predictable value when `LOCAL_PIN` is empty. | Candidate: inferred, not observed at runtime | MID-043 | Not confirmed. |
| `SBX-2026-12` | TID-310 | Remotely Accessible Unauthenticated Services | mDNS advertises CarPlay/AirPlay services and TXT keys on the local link. | Candidate; no direct threat for discovery-only disclosure | MID-016, MID-079, MID-083 | TXT values not observed. |

## Mitigations

| MID | Mitigation | Observed? | Gap / finding |
|---|---|---|---|
| MID-001 / MID-002 | Bootloader authentication | No | SBX-2026-07 |
| MID-004 | Memory hardening against code injection | Partial: NX, but no canary, PIE, or full RELRO | SBX-2026-08 |
| MID-009 | Runtime system integrity checking | No | SBX-2026-07 |
| MID-010 | No runtime OS driver loading | No: unsigned `awbase.ko` is loaded | SBX-2026-07 |
| MID-012 | OS-based access control | Partial: Unix permissions exist, but services run as root | SBX-2026-01, -08 |
| MID-013 | Process/thread memory segmentation | Present via MMU | — |
| MID-016 | Least functionality | No: debug and diagnostic interfaces remain available | SBX-2026-12 |
| MID-017 | Security-relevant auditing and logging | Partial: logs exist, but they leak secrets | SBX-2026-09 |
| MID-018 | Require authentication for privileged functions | No | SBX-2026-01, -03, -05 |
| MID-025 | End-of-life management | No: several components are outdated | SBX-2026-10 |
| MID-026 | Secure firmware update | Partial: MD5 only, no signature | SBX-2026-02, -07 |
| MID-027 | Validated cryptographic libraries | Partial: crypto present, but keys are hardcoded | SBX-2026-10, -11 |
| MID-028 | Hardware-backed key storage | No | SBX-2026-06 |
| MID-030 | Firmware rollback protections | No | SBX-2026-02 |
| MID-033 | Unique factory preinstalled secret keys | No: shared keys and default PSK | SBX-2026-04, -11 |
| MID-035 | Encrypt network traffic | No: local API, OTA and activation are plain HTTP | SBX-2026-02, -09 |
| MID-038 | Authenticate administrative actions | No | SBX-2026-01, -03 |
| MID-039 | Restrict software diagnostic functions | No: ADB, dmesg and debugfs are available | SBX-2026-05, -08 |
| MID-041 | Cryptographically signed vendor programs | No | SBX-2026-02 |
| MID-043 | Manage default login credentials | No: product-wide default PSK and PIN | SBX-2026-04, -11 |
| MID-044 | Strong cryptographic algorithms and protocols | Partial: AES-128 is strong, but ECB and hardcoded keys are not | SBX-2026-10, -11 |
| MID-049 | Secure password storage | No: keys and hashes are stored without adequate protection | SBX-2026-06 |
| MID-054 | Encrypt and authenticate non-volatile storage | No: UDISK is writable and integrity-free | SBX-2026-06 |
| MID-057 / MID-058 | Disable debug ports / readout protection | Not observed | SBX-2026-05, -07 |
| MID-071 | Sanitize and escape user data for web applications | No: `datetime` reaches a shell command | SBX-2026-01 |
| MID-073 | Secure HTTP session management | No sessions at all | SBX-2026-03 |
| MID-074 | CSRF mitigations | No | SBX-2026-03 |
| MID-078 | HTTP request/response validation | No | SBX-2026-01, -03 |
| MID-079 | Remove undocumented network functionality | No: hidden handlers and services are present | SBX-2026-12 |
| MID-083 | Network firewall/ACL | No: services are reachable from the AP | SBX-2026-03, -12 |
| MID-084 | Restrict sensitive data from logs | No | SBX-2026-09 |
| MID-086 | Hardware enforcement of memory access | Partial: MMU present, but kernel mitigations absent | SBX-2026-08 |

## Where EMB3D does not fit

Privacy harms are not a direct EMB3D category. The log and pairing-secret
findings are mapped through the security threats above and through LINDDUN in
`linddun.md`. The mDNS finding is a discovery/information-disclosure issue;
TID-310 is a candidate, not a precise match. The outdated-component finding has
no single EMB3D threat; TID-202 and TID-327 are candidates, and the more honest
mapping is CWE-1104 plus the ISTG configuration tests.
