# Executive summary

The SmartBox HW501 is a small wireless adapter that lets a phone use CarPlay or
Android Auto with a car's infotainment unit. It is a Linux computer in a USB
stick: it runs a Wi-Fi access point, a web interface, Bluetooth, and a firmware
update path, and it stores the pairing identities that let it act as the phone's
bridge to the car.

This assessment found that the adapter is **exploitable by design**, not merely
misconfigured. The most important problem is a command injection in the local
log-download feature. Anyone who joins the adapter's Wi-Fi access point can send
a crafted request that runs a command as **root** on the device. The access
point uses a product-wide default WPA2 passphrase, so the network is not a
meaningful barrier.

The update path is also unauthenticated: the code accepts a firmware image
without a cryptographic signature and verifies only an MD5 value that travels in
the same archive. The final flash was **not executed** during the assessment, so
this is a statically confirmed capability, not a demonstrated persistent
compromise.

The adapter stores an AirPlay pairing identity, including a private Ed25519 key,
and Bluetooth link keys in clear on a writable filesystem. The key material is
confirmed. Active impersonation, machine-in-the-middle attacks, and decryption
of past sessions were not demonstrated.

No phone or vehicle compromise was demonstrated. No intentional backdoor or
autonomous telemetry was found in the app partition or in two short observation
windows. Those negative results are narrow: the tested unit was already
licensed, activation was not exercised, and the captures cover four minutes of
idle traffic plus a reboot.

> **Direct answer.** Do not use this adapter with a personal phone in public,
> shared, or untrusted environments. If you keep it, power it off when it is not
> in use, do not upload its logs unless necessary, and treat it as untrusted
> infrastructure.

# Contents

- [Executive summary](#executive-summary)
- [The device in one page](#the-device-in-one-page)
- [How it works](#how-it-works)
- [What was tested](#what-was-tested)
- [What was found](#what-was-found)
- [Privacy assessment](#privacy-assessment)
- [Threat model](#threat-model)
- [Framework mapping summary](#framework-mapping-summary)
- [Practical consequences](#practical-consequences)
- [Assessment coverage and limitations](#assessment-coverage-and-limitations)
- [Recommendations](#recommendations)
- [Glossary](#glossary)
- [References](#references)
- [Disclosure status](#disclosure-status)

# The device in one page

| Field | Value |
|---|---|
| Device | SmartBox HW501 wireless CarPlay / Android Auto adapter |
| Access point | `smartBox-32B0`, 5 GHz, `192.168.5.1/24` |
| Processor | Allwinner V821, RISC-V 32-bit |
| Operating system | Linux 5.4.220; OpenWrt/Tina root filesystem |
| Application firmware | OTA v126, version `20250630126` |
| Bluetooth | Vendor stack `ZA_NAS_BT01 V2.7.2 20250611` |
| Flash | 16 MiB SPI NOR, nine partitions |
| Assessment | One unit, 2026-11-28 |

The application firmware was downloaded from the vendor's public OTA service
and verified against the vendor's MD5 manifest. The base root filesystem,
kernel, bootloader, settings partition, and private partition were recovered
with read-only dumps after the command injection was confirmed.

![System context](../../assets/diagrams/system-context.svg)

*Figure 1. The adapter sits between the phone and the car, exposes a local
access point, and talks to vendor infrastructure over plain HTTP. Solid lines
are observed or directly evidenced; dotted lines are inferred or static-only.*

# How it works

The phone connects wirelessly. The adapter bridges the session to the car's head
unit over USB. A local web interface and HTTP API handle setup, status, logs, and
updates. The adapter also keeps long-lived pairing data: an AirPlay receiver
identity and Bluetooth link keys for phones that have paired with it.

The boot chain is U-Boot/eGON → Linux → `/init` → BusyBox init → `rc.final` →
services. The main services are `UpdateServer` (HTTP on port 80), `CPAAProxyEx`
(the CarPlay/Android Auto bridge), `blueware` (Bluetooth), `mdnsd` (service
discovery), and `adbd` (Android Debug Bridge). The app partition is writable
through the update path; the settings overlay and the UDISK partition are also
writable.

![Partition map](../../assets/diagrams/partition-map.svg)

*Figure 2. The nine flash partitions. The application partition is updated over
the network; UDISK holds settings, keys, and logs.*

# What was tested

The assessment combined static and dynamic work:

- **Static:** OTA acquisition, SquashFS extraction, ELF analysis, strings and
  cross-references, decompilation with REA and Ghidra, kernel configuration, and
  component version analysis.
- **Dynamic:** a benign `getlogs` request that wrote a marker in volatile RAM
  and removed it; read-only dumps of the rootfs, kernel, bootloader, UDISK, and
  private partition; a 240-second passive traffic capture; and a reboot capture.
- **2026-12-06 validation pass:** a short read-only re-check of the API,
  runtime processes, USB/ADB state, boot configuration, and mDNS.
- **Not tested:** the final firmware flash; activation on an unlicensed unit;
  ADB access; full SPI flash and fuse state; UART, FEL, fastboot, and recovery;
  persistence; active AirPlay/Bluetooth impersonation; and CVE exploitability.

The dynamic work was authorized and confined to an isolated laboratory network.
The device was not modified persistently. The final flash was deliberately not
executed because it would have changed the unit under test.

# What was found

The private assessment produced 42 ledger entries. Many shared a root cause or
were supporting evidence. They are consolidated into twelve findings. The
qualitative severity describes the consequence on the adapter; the CVSS v4.0
score is a separate, conservative measure.

| ID | Finding | Severity | CVSS | Validation |
|---|---|---|---|---|
| SBX-2026-01 | Root command injection via `/getlogs` | Critical | 8.7 High | Dynamically confirmed |
| SBX-2026-02 | Unsigned firmware replacement | Critical | 7.7 High | Static; final flash not executed |
| SBX-2026-03 | Unauthenticated API; permissive CORS; no CSRF | High | 8.7 High | Dynamically confirmed |
| SBX-2026-04 | Shared default WPA2 passphrase | High | 7.1 High | Dynamically and statically confirmed |
| SBX-2026-05 | Root ADB, authentication off; access not established | High static / negative runtime | 7.0 High | Static; runtime negative |
| SBX-2026-06 | AirPlay/BT pairing secrets in clear on writable UDISK | High | 6.8 Medium | Key material confirmed; abuse inferred |
| SBX-2026-07 | No verified boot; unsigned modules from writable overlay | High/Medium | Not scored | Static; persistence untested |
| SBX-2026-08 | Unhardened kernel; exposed introspection | Medium/High | Not scored | Statically confirmed |
| SBX-2026-09 | Log bundle exposes passphrase, identifiers, phone data | Medium technical / High privacy | 7.1 High | Dynamically and statically confirmed |
| SBX-2026-10 | Outdated components; version-in-range CVEs | Medium | Not scored | Static support; not validated |
| SBX-2026-11 | Hardcoded AES keys; predictable PIN | Medium | Not scored | Keys static; PIN inferred |
| SBX-2026-12 | mDNS service and TXT-key disclosure | Low | Not scored | Static inference; values not observed |

A targeted mDNS query during the validation pass did not receive an adapter
response, so SBX-2026-12 remains statically inferred rather than a confirmed
serial-number leak.

![Findings by severity](../../assets/charts/severity-distribution.svg)

*Figure 3. Distribution of the twelve reviewed findings by qualitative severity.
The counts are computed from the published data, not illustrative.*

![Findings by validation status](../../assets/charts/validation-status.svg)

*Figure 4. Evidence strength, not likelihood. Negative results are listed
separately in the repository.*

## The anchor finding: command execution as root

The `/getlogs` feature builds a `tar` command with a client-supplied `datetime`
value and runs it through `system()`. The value is not sanitized. A request can
therefore contain a shell command substitution, which the shell executes before
running `tar`. The web server runs as root, so the injected command runs as
root.

The assessment used a benign marker to prove execution, then read
`/proc/self/status`. It returned `Uid: 0 0 0 0`, `Gid: 0 0 0 0`, and full
capabilities. The injected `id` output was not captured, so the proof is the
status output, not an `id` string. The command ran as the web server's child;
the server's own status was not separately read.

![Getlogs injection path](../../assets/diagrams/getlogs-injection.svg)

*Figure 5. The request reaches the log handler, the unsanitized value reaches the
shell, and the command runs with the web server's root credentials.*

This is a local-network vulnerability: an attacker must join the access point,
which is protected by a product-wide default passphrase. It is not reachable
from the internet in the tested configuration. Once on the AP, no further
credential is required. The practical consequence is full control of the
adapter, including its keys, logs, settings, and update path. Persistence, phone
compromise, and vehicle compromise were not demonstrated.

## The update path: unsigned replacement

The update handler accepts base64 chunks, writes them to a temporary archive,
extracts it, compares an MD5 value supplied in the same archive, unmounts the
app partition, and writes the image with `dd`. No signature check, TLS
validation, hardware/version check, or anti-rollback check was found.

![Update flow](../../assets/diagrams/update-flow.svg)

*Figure 6. The browser-driven update flow. The missing control is a signature
that the device verifies independently of the archive.*

The final flash was not executed. The finding is confirmed from the code path
and the live API, but the last step was deliberately left untested. The
recovery `UpdateServer` is byte-identical to the app copy; recovery mode was not
triggered. Treat this as a persistent-code capability, not as a demonstrated
compromise.

## Access and credentials

The access point uses a product-wide default WPA2 passphrase. One unit was
joined with it, and the same string is shared in the firmware. The AP is on
whenever the device is powered, so "not in use" and "not exposed" are not the
same thing.

The adapter stores two kinds of long-lived secrets in clear on the writable
UDISK partition:

- an AirPlay pairing identity, including a 32-byte Ed25519 private seed;
- Bluetooth link keys and bond records for paired phones.

The files are readable and writable without integrity protection. The key
material is confirmed; impersonation and machine-in-the-middle attacks are
inferred from what the keys enable, not observed. The identity substitution and
bond injection paths were not exercised.

## ADB: present but not reached

The `adbd` binary and startup path are present. In the earlier USB-configured
boot it ran as root (PID 226), and its RSA host authentication is disabled by
default because the enabling flag is never set. In the 2026-12-06 power-adapter
boot, `adbd` was not running; the USB gadget sysfs and `/dev/usb-ffs/adb` were
absent. A direct-USB function switch in the 2026-12-06 session started `adbd`
as root (PID 427), but the USB controller reported `not attached` and the host
saw no device; a re-attach on another port still reported `not attached`. In the USB host test, the gadget did not enumerate, `adb devices`
was empty, and port 5037 was not listening. The runtime environment that would
confirm the flag was not captured.

The correct statement is: **root ADB daemon present when started; host access
not established.** A different USB mode, firmware version, or configuration
could change that.

## Logs and privacy

The log-download feature creates a 305,152-byte archive in the served web root.
It contains `app.log`, `dmesg.log`, and `bt.log`. The log contains the AP
passphrase, SSID/BSSID, chip ID, phone Bluetooth name and address, and AUTHREQ
frames; `bt.log` contains a link key. Anyone on the AP can download the archive.

The web UI can upload the bundle to a vendor endpoint. No upload was observed;
the upload is browser-driven, not automatic. Vendor retention is unknown.

![External communications](../../assets/diagrams/external-communications.svg)

*Figure 7. Static endpoints and the paths that were observed or not observed.
The two capture windows found no autonomous external traffic.*

## Platform and boot integrity

The kernel is built with several hardening options absent: no KASLR, no W^X, no
stack protector, no FORTIFY, no hardened usercopy, no LSM, no seccomp, and no
user namespaces. `/proc/config.gz` and dmesg are unrestricted, and debugfs,
io_uring, and raw packet sockets are available. These are defense-in-depth
gaps; no standalone kernel exploit was demonstrated.

No verified boot was observed. The U-Boot environment has normal, recovery, and
fastboot boot commands, no `verify` or `secure` variable, and `selinux=0`. The
eGON strings mention FEL, crashdump, and a software SHA, not RSA verification.
`awbase.ko` is unsigned and loaded from a writable overlay. The full SPI flash
and fuse state were not read, and FEL/fastboot/recovery were not exercised.
"no secure boot observed" is an absence finding, not a statement that the
hardware fuse cannot be provisioned. The 2026-12-06 runtime check confirmed
`console=` empty and `loglevel=3`, while the U-Boot environment says `loglevel=8`.

![Boot chain](../../assets/diagrams/boot-chain.svg)

*Figure 8. The boot chain and the writable surfaces that could support
persistence. Persistence itself was not tested.*

# Privacy assessment

The device collects and stores more than it needs to bridge a phone:

- the AP passphrase, SSID, and BSSID;
- a chip identifier;
- the paired phone's Bluetooth name and address;
- an AirPlay receiver identity and Bluetooth link keys;
- optional vehicle details entered in the log form.

The log bundle is downloadable from the AP and can be uploaded by the user. The
static activation and Bluetooth-authentication endpoints also carry device
identifiers. No activation request was observed because the unit was already
licensed; no Bluetooth authentication JSON was observed.

Using LINDDUN categories, the main threats are **Linking**, **Identifying**,
**Data Disclosure**, and **Unawareness**. MAC addresses and phone names can link
records to a person; the log bundle discloses them; the user may not know that
the bundle contains keys; and the retention and legal basis are not documented.

# Threat model

The main assets are control of the adapter, firmware integrity, the AirPlay
identity, Bluetooth link keys, phone identifiers, and the audio path between
phone and car. The main actors are:

- a nearby Wi-Fi attacker who knows or guesses the default passphrase;
- an attacker who can influence the update path;
- a physical attacker with USB or hardware access;
- a malicious or compromised paired device;
- the vendor or backend infrastructure.

The confirmed path is the nearby Wi-Fi attacker → AP → unauthenticated API →
`/getlogs` → root. The update path is a second capability. The physical path
and the Bluetooth/AirPlay impersonation paths are plausible but untested. The
phone and vehicle are downstream assets; compromise of the adapter does not
automatically prove compromise of either.

# Framework mapping summary

| Framework | What it says here |
|---|---|
| CWE 5.0 | Root causes: command injection (CWE-78), unsigned code (CWE-494), missing authentication (CWE-306), default credentials (CWE-1392), cleartext storage (CWE-312), sensitive data in logs (CWE-532), outdated components (CWE-1104). |
| CVSS v4.0 | Seven findings scored. Highest 8.7. Five not scored because the validated path is insufficient. Subsequent-system impact is `N` because phone/vehicle compromise was not demonstrated. |
| EMB3D 2.0.2 | Device properties, 23 finding-threat mappings across 19 threats, 34 mitigation identifiers. Candidate mappings are marked; privacy findings are mapped through LINDDUN. |
| OWASP ISTG | 30 selected tests: 11 tested, 19 partially tested. This is a coverage statement, not a security score or a full ISTG run. |
| LINDDUN | Category-level privacy matrix for logs, pairing identities, the default passphrase, mDNS, and static keys. |

Every identifier is pinned in the repository's `mappings/data/` files. The
mappings are analytical aids, not certifications.

# Practical consequences

**On an exposed network, the adapter is not a trust boundary.** A nearby
attacker who joins the AP can reach the unauthenticated API and the root command
injection. The default passphrase is the only barrier, and it is shared.

**The update path is a persistence capability.** An unsigned image can replace
the app partition if the attacker can drive the update handler. The final write
was not executed, so this is a capability, not an observed compromise.

**The adapter holds identities, not just audio.** The AirPlay private seed and
Bluetooth link keys are long-lived. If the adapter is compromised or physically
accessed, those identities can be copied. Impersonation was not demonstrated,
but the design does not prevent it.

**The phone and vehicle are not proven compromised.** No phone compromise, audio
interception, or vehicle-bus access was demonstrated. A compromised adapter
sits in the audio path, which is why the design weaknesses matter.

**The negative results are narrow.** No intentional backdoor or autonomous
telemetry was found in the app partition or in two short capture windows. The
unit was already licensed, so activation was not exercised. A quiet four-minute
window does not prove the absence of dormant behavior.

# Assessment coverage and limitations

The assessment is a sample, not a proof about every unit and firmware version.
The main limits are:

- the final firmware flash was not executed;
- ADB was not reached in the tested configuration;
- activation on an unlicensed unit was not exercised;
- full SPI flash, fuse state, UART, FEL, fastboot, and recovery were not tested;
- persistence, active AirPlay/Bluetooth abuse, and CVE exploitability were not
  demonstrated;
- the traffic captures are short and were taken on an isolated lab network;
- the private partition's 32-byte value was not decoded;
- vendor retention and handling were not assessed.

The private working report contained 35 stale or overstated claims. They are
listed with corrections in the repository. The most important corrections are:
the RCE is local to the AP, not internet-remote; the phone was not compromised;
telemetry was not observed; the firmware was not flashed; ADB was not reached;
`private.bin` encryption is unconfirmed; and the log upload is browser-driven,
not automatic.

# Recommendations

For the researcher or vendor:

1. Add authentication and authorization to every management handler.
2. Neutralize client input before it reaches a shell; remove `system()` from the
   log path.
3. Sign firmware updates and verify the signature on the device, independently
   of the archive; add anti-rollback.
4. Give each unit a unique AP passphrase and a unique pairing identity.
5. Store pairing secrets in a secure element or TEE, or encrypt them with a
   device-bound key.
6. Redact secrets and phone identifiers from logs before storage and upload.
7. Add CSRF protection and remove the wildcard CORS policy.
8. Disable ADB authentication bypass by default, or remove ADB from production
   firmware.
9. Enable the available kernel and bootloader hardening mechanisms.
10. Publish a security contact, a patch history, and a retention policy.

For a user who keeps the device:

- power it off when it is not in use;
- do not use it in public, shared, or rental cars;
- do not upload logs unless necessary;
- remove the adapter's network from the phone's saved networks when not in use;
- update only from a trusted network and verify the vendor's published checksum;
- before resale, remove Bluetooth pairings and perform a factory reset, while
  recognizing it is not a secure erase.

# Glossary

**Access point (AP).** The Wi-Fi network the adapter creates for the phone and
the management UI.

**Command injection.** A flaw where untrusted input is interpreted as a shell
command.

**CORS.** A browser policy that controls which origins may read a response.
`Access-Control-Allow-Origin: *` allows any origin.

**CSRF.** Cross-Site Request Forgery: a browser is tricked into sending a
state-changing request to a site where the user is authenticated.

**CVSS.** A standardized severity score. CVSS v4.0 is used here.

**CWE.** A catalog of software weakness types.

**Ed25519.** A public-key signature algorithm. The private seed is the secret
half of an AirPlay pairing identity.

**EMB3D.** MITRE's threat model for embedded devices, linking device properties
to threats and mitigations.

**Firmware.** The software stored on the device's flash.

**ISTG.** The OWASP IoT Security Testing Guide, a catalog of test cases.

**JFFS2 / SquashFS.** Filesystems used on the device. JFFS2 is writable;
SquashFS is read-only and compressed.

**LINDDUN.** A privacy threat-modeling framework.

**mDNS.** Multicast DNS, used to advertise services on a local network.

**MTD.** Memory Technology Device: a Linux abstraction for raw flash partitions.

**OTA.** Over-the-air update.

**PSK.** Pre-shared key: the WPA2 passphrase for the access point.

**Root.** The superuser account with full control of the device.

**Secure boot.** A boot process that verifies each stage's signature before
execution.

**TLV.** Tag-Length-Value encoding, used for the Bluetooth cache records.

# References

- MITRE CWE 5.0 — <https://cwe.mitre.org/>
- MITRE EMB3D 2.0.2 — <https://emb3d.mitre.org/>
- FIRST CVSS v4.0 — <https://www.first.org/cvss/v4.0/>
- OWASP IoT Security Testing Guide — <https://owasp.org/www-project-iot-security-testing-guide/>
- LINDDUN — <https://linddun.org/>

# Disclosure status

As of 2026-12-19, no vendor contact, advisory submission, or CVE request has
been made. The researcher decided to publish as independent research without
prior vendor notification. The repository is published at
<https://github.com/stefanicla/smartbox-hw501-security-research>. Private
disclosure drafts, including full reproduction detail, are kept outside the
public repository. See `DISCLOSURE.md` for the verified timeline.
