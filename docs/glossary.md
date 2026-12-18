# Glossary — SmartBox HW501

Plain-English definitions for terms used in this repository. Where a term has a specific meaning on this device, that meaning is stated.

## A

### AOA (Android Open Accessory)

A USB protocol mode used by Android Auto. The adapter switches its USB gadget identity so that a phone or head unit sees an accessory rather than a generic device. The switch timing is recorded in the boot logs; the "about 10 seconds" figure in an early draft was approximate.

### AP (Access Point)

A device that creates a Wi-Fi network and lets clients join it. On this adapter, the Wi-Fi interface runs `hostapd` and acts as an AP at `192.168.5.1/24`. "The AP" is also used for the network itself. Joining the AP is the precondition for reaching the local HTTP API.

### AirPlay

Apple's protocol for wireless audio, video, and screen streaming. An AirPlay receiver advertises itself on the local network using mDNS/Bonjour and pairs with controllers using long-term identity keys. This device implements an AirPlay/CarPlay receiver in `libAirPlay` and related libraries.

## B

### BR/EDR link key

A Bluetooth Classic (Basic Rate / Enhanced Data Rate) pairing key. It is a shared 16-byte value established when two devices bond, and it is used to authenticate and encrypt the link later. If an attacker obtains the link key and the phone's Bluetooth address, they may be able to impersonate the phone or the adapter for future connections. One real link key was found in the adapter's Bluetooth cache; the impersonation impact is inferred, not demonstrated.

### Bootloader

The early-stage code that initializes hardware and loads the kernel. On this device the bootloader is U-Boot, with an Allwinner eGON.BT0 stage in the `uboot` MTD partition.

## C

### CORS (Cross-Origin Resource Sharing)

A browser security mechanism that controls whether a web page from one origin can read a response from another origin. A server that returns `Access-Control-Allow-Origin: *` lets any origin read its responses. On a local device API with no authentication, this widens the impact of a malicious page loaded by a user on the same network.

### CSRF (Cross-Site Request Forgery)

An attack in which a malicious web page causes the victim's browser to send a state-changing request to another site or device. Defenses include unpredictable tokens and Origin/Referer checks. The adapter's local API has no token and no Origin check, so it has no CSRF defense; whether a given browser request succeeds depends on the request type and the browser's rules.

### CVE (Common Vulnerabilities and Exposures)

A stable identifier for a publicly known vulnerability. "The component version falls in the CVE's affected range" is not the same as "the device is exploitable": the vulnerable code must be reachable, the configuration must allow it, and no vendor backport may have fixed it.

### CVSS (Common Vulnerability Scoring System)

A framework for expressing technical severity. This repository uses CVSS v4.0 vectors where a score is given. The score is a structured severity estimate under stated assumptions; it is not proof that an exploit exists or that the practical risk is high. Technical severity and practical risk are kept separate in the findings data.

### CWE (Common Weakness Enumeration)

A taxonomy of weakness classes, such as CWE-78 (OS command injection) or CWE-306 (missing authentication for a critical function). A CWE mapping describes the kind of weakness; it does not by itself describe a specific exploit.

## E

### Ed25519

A digital signature scheme in the EdDSA family, built on Curve25519. A keypair has a 32-byte public key and a 32-byte private seed. The adapter's AirPlay pairing identity stores both halves in a keychain file, with the private seed in clear text. The keypair was confirmed mathematically: the stored private seed derives the stored public key.

### EMB3D

A MITRE threat model for embedded devices. It provides threat IDs, device properties, and mitigations. Mappings in this repository are analytical aids, not a certification that every threat applies or is mitigated.

## I

### iAP2 (iPod Accessory Protocol 2)

Apple's protocol for communication between an accessory and a phone, used by CarPlay. The accessory side is implemented in `libiAP2Link`. A design observation in the source material is that iAP2 authentication is one-way: the phone authenticates the accessory, but the accessory does not authenticate the phone. That is a protocol design concern; a device-specific credential-exchange exploit was not demonstrated.

### ISTG (OWASP IoT Security Testing Guide)

A testing guide for IoT devices, with test identifiers for areas such as authentication, input validation, firmware, and wireless security. Mappings here are analytical, not a claim of complete test coverage.

## J

### JFFS2

A writable filesystem designed for raw flash memory. It provides wear leveling and is used on this device for the `rootfs_data` overlay and the `UDISK` partition. It does not provide integrity protection by itself.

## K

### KASLR (Kernel Address Space Layout Randomization)

A mitigation that randomizes where the kernel is loaded in memory, making some exploits harder. The analysed kernel does not have it: the option is absent on this RISC-V 5.4 tree and the runtime log shows no kernel offset.

## L

### LINDDUN

A privacy threat modeling framework. Its categories are Linkability, Identifiability, Non-repudiation, Detectability, Disclosure of information, Unawareness, and Non-compliance. Mappings in this repository are analytical aids, not a privacy certification.

## M

### mDNS

Multicast DNS, also known as Bonjour or DNS-Based Service Discovery. Devices advertise services such as `_airplay._tcp` and `_carplay-ctrl._tcp` on the local link, with SRV, A/AAAA, and TXT records. mDNS is unauthenticated; any host on the link can query it. On this device the TXT *keys* are present in the binary, but the actual TXT *values* were not observed.

### MTD

Memory Technology Device: the Linux subsystem for raw flash memory. An MTD partition is addressed through `/dev/mtdN` (character device) or `/dev/mtdblockN` (block view). This device reports nine MTD partitions, `mtd0` through `mtd8`; `mtd0` is the U-Boot partition and is not listed in the kernel `partitions=` command line.

## O

### OTA (Over-The-Air update)

A firmware update delivered over a network. On this device the update is browser-driven: the UI downloads firmware chunks from the vendor over plain HTTP and posts them to the local `UpdateServer`, which stages them and writes the app partition. The device itself was not observed initiating an OTA check.

## P

### PIE (Position-Independent Executable)

An executable that can be loaded at a randomized address. Most app-partition executables here are non-PIE `ET_EXEC`; only `hostapd` and `wpa_supplicant` in the rootfs are PIE.

### PSK

Pre-Shared Key: the password used in WPA2-Personal Wi-Fi. All clients of the AP share it. On this product the factory default is a short numeric value that is the same across units and is also printed in the device log. It is the only credential gate to the local API; it is not a per-device secret. The configuration also contains a TKIP pairwise line alongside CCMP, but `wpa=2` still restricts the AP to WPA2.

## R

### RCE (Remote Code Execution)

Execution of attacker-controlled code or commands on a target. In this repository, "remote" for the confirmed `getlogs` finding means adjacent: the attacker must first join the adapter's Wi-Fi AP. It does not mean reachable over the Internet.

### RELRO (Relocation Read-Only)

A binary hardening feature that makes some relocation tables read-only after loading. "Partial RELRO" leaves lazy binding writable; "full RELRO" uses immediate binding (`BIND_NOW`). Several app executables have partial RELRO.

### Rootfs (root filesystem)

The filesystem mounted as `/`. Here it is a read-only SquashFS image with a writable JFFS2 overlay on `rootfs_data`; `/etc` is part of the overlay and is therefore modifiable at runtime.

## S

### Secure boot

A chain of cryptographic verification in which each boot stage verifies the next (boot ROM → bootloader → kernel → firmware). "No secure boot was observed" means no `verify`/`secure` variable or signature check was found in the analysed environment and strings; it is an absence inference, not an exhaustive proof that no verification exists off-string.

### SquashFS

A read-only, compressed Linux filesystem. Both the root filesystem and the app partition use SquashFS 4.0; the app image uses XZ compression.

## T

### TLV

Type-Length-Value: a simple binary encoding in which each record has a type, a length, and a value. The Bluetooth cache uses `BTL` records and separate `SMER`/`SMIR` records. TLV parsing is how the link-key material was located.

## U

### UID/GID (User ID / Group ID)

Numeric identities used by Linux permissions. UID 0 and GID 0 mean root. A process status showing `Uid: 0` and `Gid: 0` is direct evidence that the process runs as root.

### UART (Universal Asynchronous Receiver/Transmitter)

A serial hardware interface. The device's kernel command line enables early boot output on a UART, and `inittab` configures a root shell on `/dev/console`, but the runtime `console=` is empty and physical UART reachability was not tested.

## W

### W^X (Write xor Execute)

A memory-protection policy in which a page cannot be both writable and executable at the same time. Kernel W^X protects kernel text and read-only data from modification. The analysed kernel does not enforce it; the runtime log states that the architecture has no kernel memory protection.

## Additional terms

### FEL

An Allwinner boot-ROM mode that exposes a USB recovery/loading interface. FEL strings and crashdump paths are present in the bootloader, but FEL was not exercised.

### Fastboot

An Android bootloader protocol for flashing or booting images over USB. The U-Boot environment contains a `boot_fastboot` entry, but fastboot was not exercised.

### Recovery

A boot mode that starts a minimal environment for repair or reinstallation. The environment has `boot_recovery`, and `checkapp.sh` can start a recovery AP with a byte-identical `UpdateServer`, but recovery mode was not exercised end to end.

### TEE / secure element

A protected execution or key-storage environment. The private partition may be related to provisioning, but no secure-element access was available and the purpose of the 32-byte value is unknown.

## How to read the status labels

Status labels describe the evidence, not the severity.

| Label | What it means | What it does not mean |
|---|---|---|
| **Confirmed (live)** | Observed on the device at runtime in the described test. | That the behaviour occurs in every configuration or firmware build. |
| **Confirmed (static)** | Established from extracted files, binaries, configuration, or hashes. | That the code path was executed. |
| **Statically supported** | Static logic or version evidence supports the claim, but a final step (for example, a flash) was not executed or independently validated. | That the end-to-end effect was demonstrated. |
| **Inferred** | Reasoned from code, configuration, version, or architecture. | That it was observed. |
| **Negative (scoped)** | A test looked for something and did not find it within a defined window or scope. | That it is absent everywhere or forever. |
| **Unknown / not established** | The evidence does not settle the question. | That the answer is "no". |
| **Not tested** | Deliberately outside the authorized scope. | That the item is safe or unsafe. |

Companion documents use a shorter vocabulary: **Dynamically confirmed** = Confirmed (live); **Statically confirmed** = Confirmed (static); **Statically supported, not dynamically validated** = Statically supported; **Hypothesis** = Inferred; **Negative** = Negative (scoped); **False positive/withdrawn** = a candidate that was considered and rejected.

Confidence is a separate judgement:

- **High** — direct artifact or runtime evidence with an unambiguous interpretation.
- **Medium** — version, build path, adjacent string, or code lineage supports the conclusion, but a vendor patch, configuration, or reachability step is unverified.
- **Low** — plausible from the evidence, but the key precondition is unknown.

Other reading rules:

- **Technical severity vs practical risk.** A finding can be technically severe but practically limited by preconditions. The findings data keeps both columns.
- **Version-in-range is not exploit proof.** A component version inside a CVE's affected range is a candidate, not a demonstrated exploit.
- **Confirmed structure is not confirmed purpose.** For `private.bin`, the 32-byte structure is confirmed; what it is for, and whether it is encrypted, is unknown.
- **An empty file is a gap.** A zero-byte output or a 404 does not establish absence unless the test was designed as a scoped negative.
- **A public finding ID is a stable reference.** `SBX-2026-01` through `SBX-2026-12` identify the public findings; their validation status and confidence are recorded in [`../data/findings.csv`](../data/findings.csv).
